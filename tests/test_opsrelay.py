"""Comprehensive Unit & WebSocket E2E Tests for OpsRelay (Twilio Track 1 Voice AI Agent)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from fastapi.testclient import TestClient

from opsrelay.server import create_app
from opsrelay.sre_cluster import INCIDENT_CATALOG, SREClusterSimulator
from opsrelay.twilio_protocol import compute_twilio_signature, verify_twilio_signature


class TestOpsRelayCoreAndSafetyGate(unittest.TestCase):
    def test_twilio_signature_hmac_sha1(self) -> None:
        url = "https://opsrelay.example.com/twiml/voice?incident_id=INC-4092"
        params = {"CallSid": "CA900", "From": "+15551112222"}
        token = "opsrelay_secret_tok"
        sig = compute_twilio_signature(url, params, token)
        self.assertTrue(verify_twilio_signature(url, params, sig, token))
        self.assertFalse(verify_twilio_signature(url, params, "bad_sig", token))

    def test_all_three_incidents_and_pin_3_strike_lockout(self) -> None:
        for iid in INCIDENT_CATALOG:
            sim = SREClusterSimulator(incident_id=iid, static_pin="8392")
            diff_msg, _ = sim.inspect_deploy_diff()
            self.assertTrue(len(diff_msg) > 20)
            mit_msg, tel = sim.apply_reversible_mitigation()
            self.assertEqual(tel["status"], "MITIGATED")
            self.assertLess(tel["error_rate_pct"], sim.state.initial_error_rate_pct)

            # Arm safety gate & verify 3 wrong PINs lock out safely without mutating prod
            sim.request_irreversible_action()
            self.assertIsNotNone(sim.state.pending_gate)
            for wrong in ("1111", "2222", "3333"):
                ok, _, _ = sim.verify_and_execute_pin(wrong)
                self.assertFalse(ok)
            self.assertIsNone(sim.state.pending_gate)
            self.assertEqual(sim.state.status, "MITIGATED")

            # Re-arm and confirm with correct PIN -> RESOLVED (5xx=0.18%)
            sim.request_irreversible_action()
            ok_good, msg_good, tel_good = sim.verify_and_execute_pin("8392")
            self.assertTrue(ok_good)
            self.assertIn("0.18", msg_good)
            self.assertEqual(tel_good["status"], "RESOLVED")
            self.assertTrue(tel_good["has_postmortem"])


class TestOpsRelayServerAndConversationRelayE2E(unittest.TestCase):
    def test_twiml_routes_and_signature_enforcement(self) -> None:
        old_v = os.environ.get("TWILIO_VALIDATE_SIGNATURE")
        old_t = os.environ.get("TWILIO_AUTH_TOKEN")
        old_p = os.environ.get("PUBLIC_BASE_URL")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app = create_app(db_path=Path(tmp) / "routes.db", static_pin="8392")
                client = TestClient(app)

                self.assertEqual(client.get("/health").status_code, 200)
                self.assertIn("OPSRELAY", client.get("/").text)
                self.assertEqual(len(client.get("/api/incidents").json()["incidents"]), 3)

                r_cr = client.post("/twiml/voice?incident_id=INC-4092", data={"CallSid": "CA1", "From": "+15550001"})
                self.assertEqual(r_cr.status_code, 200)
                self.assertIn("<ConversationRelay", r_cr.text)
                self.assertIn('dtmfDetection="true"', r_cr.text)
                self.assertIn('interruptible="true"', r_cr.text)

                r_ms = client.post("/twiml/voice?mode=stream", data={"CallSid": "CA2", "From": "+15550001"})
                self.assertEqual(r_ms.status_code, 200)
                self.assertIn("<Stream", r_ms.text)

                # Enable signature enforcement
                os.environ["TWILIO_VALIDATE_SIGNATURE"] = "true"
                os.environ["TWILIO_AUTH_TOKEN"] = "tok_999"
                os.environ["PUBLIC_BASE_URL"] = "https://opsrelay.test"
                form = {"CallSid": "CA3", "From": "+15550001"}
                self.assertEqual(client.post("/twiml/voice?incident_id=INC-4092", data=form, headers={"X-Twilio-Signature": "wrong"}).status_code, 403)
                sig = compute_twilio_signature("https://opsrelay.test/twiml/voice?incident_id=INC-4092", form, "tok_999")
                self.assertEqual(client.post("/twiml/voice?incident_id=INC-4092", data=form, headers={"X-Twilio-Signature": sig}).status_code, 200)
        finally:
            for k, v in (("TWILIO_VALIDATE_SIGNATURE", old_v), ("TWILIO_AUTH_TOKEN", old_t), ("PUBLIC_BASE_URL", old_p)):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_full_p1_incident_bridge_barge_in_and_dtmf_pin_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(db_path=Path(tmp) / "e2e.db", static_pin="8392")
            client = TestClient(app)

            def recv_reply(ws) -> str:
                chunks = []
                while True:
                    msg = json.loads(ws.receive_text())
                    if msg["type"] == "text":
                        chunks.append(msg["token"])
                        if msg.get("last"):
                            return "".join(chunks)

            with client.websocket_connect("/ws/twilio?incident_id=INC-4092") as ws:
                ws.send_text(json.dumps({
                    "type": "setup",
                    "callSid": "CA_SRE_E2E",
                    "from": "+15557778888",
                    "customParameters": {"incidentId": "INC-4092", "sendGreetingOverWs": True},
                }))
                greeting = recv_reply(ws)
                self.assertIn("INC-4092", greeting)
                self.assertIn("checkout-api", greeting)

                # Simulate on-call engineer barging in mid-alert
                ws.send_text(json.dumps({
                    "type": "interrupt",
                    "utteranceUntilInterrupt": "OpsRelay P1 Alert INC-4092 on checkout-api",
                }))
                ws.send_text(json.dumps({"type": "prompt", "voicePrompt": "Inspect deploy diff and tail error logs"}))
                diag = recv_reply(ws)
                self.assertIn("Copy—cutting off", diag)
                self.assertIn("a9f31c", diag)
                self.assertIn("too many clients", diag)

                # Reversible canary mitigation by voice
                ws.send_text(json.dumps({"type": "prompt", "voicePrompt": "Apply canary traffic shift mitigation"}))
                mit = recv_reply(ws)
                self.assertIn("Reversible mitigation", mit)

                # Stage irreversible rollback -> arms 4-digit DTMF PIN gate (8392)
                ws.send_text(json.dumps({"type": "prompt", "voicePrompt": "Stage rollback to previous stable version"}))
                armed = recv_reply(ws)
                self.assertIn("8 3 9 2", armed)

                # Verbal "yes confirm" MUST NOT bypass DTMF PIN gate!
                ws.send_text(json.dumps({"type": "prompt", "voicePrompt": "Yes confirm execute rollback now"}))
                blocked = recv_reply(ws)
                self.assertIn("cannot bypass", blocked)

                # Punch exact 4-digit PIN (8-3-9-2) on phone keypad -> executes rollback & resolves incident!
                for d in "8392":
                    ws.send_text(json.dumps({"type": "dtmf", "digit": d}))
                    res = recv_reply(ws)
                self.assertIn("PIN verified", res)
                self.assertIn("0.18 percent", res)

            # Verify post-mortem & audit trail persisted in SQLite (with hashed operator, zero raw phone!)
            pms = client.get("/api/postmortems").json()["postmortems"]
            self.assertEqual(len(pms), 1)
            self.assertEqual(pms[0]["status"], "RESOLVED")
            self.assertAlmostEqual(pms[0]["error_rate_after"], 0.18, places=2)
            self.assertIn("DB_POOL_MAX: 48", pms[0]["markdown_body"])

            raw_db = (Path(tmp) / "e2e.db").read_bytes()
            self.assertNotIn(b"+15557778888", raw_db)


if __name__ == "__main__":
    unittest.main()
