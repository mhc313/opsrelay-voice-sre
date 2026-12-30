"""FastAPI Real-Time Server for OpsRelay (Twilio ConversationRelay + Incident War-Room Hub)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from opsrelay.audit_store import IncidentAuditStore, utc_now
from opsrelay.sre_cluster import INCIDENT_CATALOG, SREClusterSimulator
from opsrelay.twilio_protocol import (
    build_conversation_relay_twiml,
    build_media_streams_twiml,
    http_to_ws_url,
    send_postmortem_sms,
    trigger_outbound_p1_page,
    verify_twilio_signature,
)
from opsrelay.voice_sre_brain import VoiceSREBrain, build_p1_alert_greeting


STATIC_DIR = Path(__file__).parent / "static"


class PageCallRequest(BaseModel):
    to_number: str


class WarRoomHub:
    """Broadcasts live Prometheus metrics, deploy diffs, DTMF PIN gates, and call transcripts."""

    def __init__(self) -> None:
        self.clients: Set[WebSocket] = set()
        self.latest: Dict[str, Any] = {"event": "standby", "message": "OpsRelay SRE Bridge ready."}

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.add(ws)
        await ws.send_text(json.dumps(self.latest, ensure_ascii=False))

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        self.latest = payload
        msg = json.dumps(payload, ensure_ascii=False)
        dead: List[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


def create_app(db_path: Optional[Path] = None, static_pin: Optional[str] = None) -> FastAPI:
    app = FastAPI(title="OpsRelay — Voice-First SRE Incident Commander Hotline", version="0.1.0")
    store = IncidentAuditStore(db_path=db_path)
    hub = WarRoomHub()
    active_bridges: Dict[str, Dict[str, Any]] = {}

    app.state.store = store
    app.state.hub = hub
    app.state.active_bridges = active_bridges

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))

    @app.get("/health")
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "opsrelay-voice-sre",
            "active_bridges": len(active_bridges),
            "incidents": list(INCIDENT_CATALOG.keys()),
            "llm_mode": "live_streaming" if os.environ.get("LLM_API_KEY") else "offline_deterministic",
            "twilio_outbound_ready": bool(
                os.environ.get("TWILIO_ACCOUNT_SID")
                and os.environ.get("TWILIO_AUTH_TOKEN")
                and os.environ.get("TWILIO_PHONE_NUMBER")
            ),
        }

    @app.get("/api/incidents")
    async def list_incidents() -> Dict[str, Any]:
        return {
            "incidents": [
                {
                    "incident_id": iid,
                    "severity": spec["severity"],
                    "service": spec["service"],
                    "region": spec["region"],
                    "title": spec["title"],
                    "error_rate_pct": spec["error_rate_pct"],
                }
                for iid, spec in INCIDENT_CATALOG.items()
            ]
        }

    @app.get("/api/postmortems")
    async def list_postmortems() -> Dict[str, Any]:
        return {"postmortems": store.recent_postmortems(limit=10)}

    @app.get("/api/audit")
    async def list_audit() -> Dict[str, Any]:
        return {"events": store.recent_events(limit=30)}

    @app.post("/twiml/voice")
    async def twiml_voice(request: Request) -> Response:
        form_data = dict(await request.form())
        str_params = {k: str(v) for k, v in form_data.items()}

        if os.environ.get("TWILIO_VALIDATE_SIGNATURE", "false").lower() == "true":
            sig = request.headers.get("X-Twilio-Signature", "")
            token = os.environ.get("TWILIO_AUTH_TOKEN", "")
            public_url = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
            query = f"?{request.url.query}" if request.url.query else ""
            target_url = f"{public_url}{request.url.path}{query}" if public_url else str(request.url)
            if not verify_twilio_signature(target_url, str_params, sig, token):
                raise HTTPException(status_code=403, detail="Invalid X-Twilio-Signature")

        incident_id = request.query_params.get("incident_id", "INC-4092")
        preview_cluster = SREClusterSimulator(incident_id=incident_id, static_pin=static_pin)
        greeting = build_p1_alert_greeting(preview_cluster)

        base_url = os.environ.get("PUBLIC_BASE_URL") or str(request.base_url).rstrip("/")
        mode = request.query_params.get("mode", "relay").lower()
        if mode == "stream":
            ws_url = http_to_ws_url(base_url, "/ws/media-stream")
            xml = build_media_streams_twiml(ws_url, greeting)
        else:
            ws_url = http_to_ws_url(base_url, f"/ws/twilio?incident_id={preview_cluster.state.incident_id}")
            xml = build_conversation_relay_twiml(ws_url=ws_url, welcome_greeting=greeting)

        return Response(content=xml, media_type="application/xml")

    @app.post("/api/incidents/{incident_id}/page")
    async def page_oncall(incident_id: str, req: PageCallRequest, request: Request) -> JSONResponse:
        if incident_id not in INCIDENT_CATALOG:
            raise HTTPException(status_code=404, detail=f"Unknown incident {incident_id}")
        base_url = (os.environ.get("PUBLIC_BASE_URL") or str(request.base_url)).rstrip("/")
        twiml_url = f"{base_url}/twiml/voice?incident_id={incident_id}"
        try:
            call = await trigger_outbound_p1_page(to_number=req.to_number.strip(), twiml_url=twiml_url)
            return JSONResponse({"status": "paged", "call_sid": call.get("sid"), "incident_id": incident_id})
        except RuntimeError as exc:
            return JSONResponse(
                {
                    "status": "demo_mode",
                    "detail": str(exc),
                    "hint": "Connect using the built-in Browser Bridge Simulator below, or set TWILIO_* env vars to place live outbound P1 calls.",
                },
                status_code=200,
            )

    @app.websocket("/ws/warroom")
    async def ws_warroom(ws: WebSocket) -> None:
        await hub.connect(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            hub.disconnect(ws)

    @app.websocket("/ws/twilio")
    async def ws_conversation_relay(ws: WebSocket) -> None:
        """Full Twilio ConversationRelay WebSocket protocol handler for live SRE incident calls."""
        await ws.accept()
        q_incident = ws.query_params.get("incident_id", "INC-4092")
        call_sid = f"SRE_{int(asyncio.get_event_loop().time() * 1000)}"
        raw_operator = "oncall"
        cluster: Optional[SREClusterSimulator] = None
        brain: Optional[VoiceSREBrain] = None
        transcript: List[Dict[str, Any]] = []
        active_task: Optional[asyncio.Task] = None
        cancel_event = asyncio.Event()

        async def emit_warroom(event_type: str, extra: Optional[Dict[str, Any]] = None) -> None:
            if cluster is None:
                return
            payload: Dict[str, Any] = {
                "event": event_type,
                "timestamp": utc_now(),
                "telemetry": cluster.state.to_telemetry(),
                "deploy_diff": cluster.state.deploy_diff if cluster.state.root_cause_inspected else None,
                "error_logs": cluster.state.error_logs if cluster.state.logs_inspected else [],
                "postmortem": cluster.state.postmortem_markdown or None,
                "transcript": transcript[-18:],
            }
            if extra:
                payload.update(extra)
            await hub.broadcast(payload)

        async def cancel_stream() -> None:
            nonlocal active_task
            if active_task and not active_task.done():
                cancel_event.set()
                try:
                    await asyncio.wait_for(active_task, timeout=1.0)
                except Exception:
                    active_task.cancel()
            active_task = None

        async def run_stream(voice_prompt: str) -> None:
            assert cluster is not None and brain is not None
            buf: List[str] = []
            tools_used: List[str] = []
            async for tok, is_last, tools in brain.stream_turn(voice_prompt, cancel_event):
                if cancel_event.is_set():
                    break
                if tools:
                    tools_used = tools
                buf.append(tok)
                await ws.send_text(json.dumps({"type": "text", "token": tok, "last": is_last}, ensure_ascii=False))
            if not cancel_event.is_set():
                reply = "".join(buf).strip()
                transcript.append({"role": "sre", "text": reply, "tools": tools_used, "ts": utc_now()})
                store.log_event(call_sid, cluster.state.incident_id, raw_operator, "voice_turn", {"prompt": voice_prompt, "tools": tools_used})
                await emit_warroom("sre_reply", {"tools": tools_used})

        try:
            while True:
                msg = json.loads(await ws.receive_text())
                mtype = msg.get("type", "")

                if mtype == "setup":
                    call_sid = str(msg.get("callSid") or call_sid)
                    raw_operator = str(msg.get("from") or "oncall")
                    custom = msg.get("customParameters") or {}
                    inc_id = str(custom.get("incidentId") or q_incident)
                    cluster = SREClusterSimulator(incident_id=inc_id, static_pin=static_pin)
                    brain = VoiceSREBrain(cluster=cluster)
                    active_bridges[call_sid] = {"incident_id": cluster.state.incident_id, "started_at": utc_now()}
                    greeting = build_p1_alert_greeting(cluster)
                    transcript.append({"role": "sre", "text": greeting, "tools": ["alert_trigger"], "ts": utc_now()})
                    store.log_event(call_sid, cluster.state.incident_id, raw_operator, "bridge_opened", {"service": cluster.state.service})
                    if custom.get("sendGreetingOverWs"):
                        await ws.send_text(json.dumps({"type": "text", "token": greeting, "last": True}, ensure_ascii=False))
                    await emit_warroom("bridge_opened")

                elif mtype == "prompt":
                    if cluster is None or brain is None:
                        cluster = SREClusterSimulator(incident_id=q_incident, static_pin=static_pin)
                        brain = VoiceSREBrain(cluster=cluster)
                    await cancel_stream()
                    cancel_event = asyncio.Event()
                    vp = str(msg.get("voicePrompt", "")).strip()
                    if not vp:
                        continue
                    transcript.append({"role": "operator", "text": vp, "ts": utc_now()})
                    await emit_warroom("operator_prompt")
                    active_task = asyncio.create_task(run_stream(vp))

                elif mtype == "interrupt":
                    await cancel_stream()
                    if cluster is not None and brain is not None:
                        frag = str(msg.get("utteranceUntilInterrupt", ""))
                        brain.record_barge_in(frag)
                        transcript.append({"role": "system", "text": f"[BARGE-IN] Operator cut in after: {frag[:80]}", "ts": utc_now()})
                        store.log_event(call_sid, cluster.state.incident_id, raw_operator, "barge_in", {"fragment": frag[:120]})
                        await emit_warroom("barge_in", {"utteranceUntilInterrupt": frag})

                elif mtype == "dtmf":
                    await cancel_stream()
                    if cluster is not None:
                        digit = str(msg.get("digit", ""))
                        reply_text, executed, _ = cluster.handle_dtmf_digit(digit)
                        transcript.append({"role": "dtmf", "text": f"KEYPAD [{digit}] -> {reply_text}", "ts": utc_now()})
                        store.log_event(
                            call_sid,
                            cluster.state.incident_id,
                            raw_operator,
                            "dtmf_executed" if executed else "dtmf_input",
                            {"digit": "*" if cluster.state.pending_gate else digit, "executed": executed},
                        )
                        await ws.send_text(json.dumps({"type": "text", "token": reply_text, "last": True}, ensure_ascii=False))
                        await emit_warroom("dtmf_executed" if executed else "dtmf_input", {"executed": executed})

                elif mtype == "error":
                    desc = str(msg.get("description", "relay error"))
                    transcript.append({"role": "system", "text": f"[RELAY ERROR] {desc}", "ts": utc_now()})
                    await emit_warroom("relay_error", {"description": desc})

        except WebSocketDisconnect:
            pass
        finally:
            await cancel_stream()
            active_bridges.pop(call_sid, None)
            if cluster is not None:
                md = cluster.state.postmortem_markdown or cluster.generate_postmortem_markdown()
                cluster.state.postmortem_markdown = md
                store.save_postmortem(
                    call_sid=call_sid,
                    incident_id=cluster.state.incident_id,
                    raw_operator=raw_operator,
                    status=cluster.state.status,
                    error_rate_before=cluster.state.initial_error_rate_pct,
                    error_rate_after=cluster.state.error_rate_pct,
                    markdown_body=md,
                )
                await emit_warroom("bridge_closed")
                if (
                    os.environ.get("TWILIO_SEND_SMS_POSTMORTEM", "false").lower() == "true"
                    and raw_operator.startswith("+")
                ):
                    try:
                        await send_postmortem_sms(
                            raw_operator,
                            f"[OpsRelay {cluster.state.incident_id}] Status: {cluster.state.status} | "
                            f"5xx: {cluster.state.initial_error_rate_pct:.1f}% -> {cluster.state.error_rate_pct:.2f}% | "
                            f"Version: {cluster.state.current_version}",
                        )
                    except Exception:
                        pass

    @app.websocket("/ws/media-stream")
    async def ws_media_stream(ws: WebSocket) -> None:
        await ws.accept()
        packets = 0
        try:
            while True:
                data = json.loads(await ws.receive_text())
                ev = data.get("event", "")
                if ev == "media":
                    packets += 1
                elif ev == "stop":
                    await hub.broadcast({"event": "media_stream_stop", "packets": packets, "timestamp": utc_now()})
                    break
        except WebSocketDisconnect:
            pass

    return app


app = create_app()
