# OpsRelay — Voice-First SRE Incident Commander Hotline

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](pyproject.toml)
[![CI](https://github.com/mhc313/opsrelay-voice-sre/actions/workflows/ci.yml/badge.svg)](https://github.com/mhc313/opsrelay-voice-sre/actions/workflows/ci.yml)
[![Twilio Voice AI Hackathon](https://img.shields.io/badge/Twilio_Voice_AI_Hackathon-Track_1_Voice_AI_Agent-F22F46.svg)](https://twilio.devpost.com/)

> **It's 3:14 AM and you're away from your laptop when a P1 alert hits `checkout-api` (18.4% 5xx). OpsRelay calls your phone via Twilio ConversationRelay — interrupt it mid-sentence to inspect the deploy diff and error logs, trigger a reversible canary shift by voice, and authorize an irreversible production rollback strictly via a 4-digit phone keypad DTMF PIN — while watching live Prometheus metrics recover in the companion Incident War-Room.**

Built for the **Twilio Voice AI Hackathon — Track 1: The Voice AI Agent**.

---

## Key Engineering Highlights

1. **Real-Time Barge-In SRE Triage (Twilio ConversationRelay):** Engineers never wait through 30-second robotic status dumps during a P1 outage. Interrupt OpsRelay mid-sentence (`interrupt` event with `utteranceUntilInterrupt`) and it immediately cancels the streaming LLM turn, records the cut-in, and runs your exact diagnostic tool (`inspect_deploy_diff`, `tail_error_logs`, `query_prometheus_metrics`).
2. **Hard Two-Factor DTMF-PIN Safety Gate for Irreversible Production Actions:**
   - **Reversible actions** (e.g., `shift_canary_10pct`, `enable_circuit_breaker_and_scale`) can be executed directly by voice or keypad shortcut (`3`).
   - **Irreversible mutations** (`rollback_to_v4_12_2`, `rollback_to_v2_8_7_and_drain_dlq`, `failover_dns_to_eu_west_1`) arm a **4-digit DTMF Authorization PIN Safety Gate**. Spoken "yes, confirm" alone **cannot bypass** the safety gate — preventing ASR mishearing or background noise from mutating production! Three wrong PIN attempts automatically abort and lock the gate.
3. **3 Switchable Production P1 Scenarios (`INC-4092`, `INC-4105`, `INC-4118`):**
   - `INC-4092`: `checkout-api` Postgres connection-pool exhaustion after `v4.12.3` (`DB_POOL_MAX: 12 → 48`).
   - `INC-4105`: `payment-worker` unbounded retry storm causing OOMKill & 42,800 Redis queue lag.
   - `INC-4118`: `edge-gateway` EU-Central TLS certificate expiry requiring DNS failover to `eu-west-1`.
4. **Tamper-Evident Audit Ledger & Auto-Generated Post-Mortem:** Every bridge event, barge-in, DTMF authorization, and metric recovery (`18.4% → 0.18%` 5xx, `4820ms → 118ms` p99) is logged to SQLite with salted SHA-256 operator hashes, compiled into a Markdown Post-Mortem in the War-Room console, and optionally sent via **Twilio SMS**.
5. **Production Twilio Security & Dual-Protocol Support:** Authentic `X-Twilio-Signature` HMAC-SHA1 verification, **ConversationRelay** (`POST /twiml/voice` → `WS /ws/twilio`), **Media Streams** fallback (`?mode=stream`), and **Outbound P1 Page Trigger** (`POST /api/incidents/{id}/page`).

---

## Architecture

```mermaid
flowchart LR
    SRE["On-Call Engineer (Phone Voice + Keypad DTMF)"] <--> Twilio["Twilio Voice + ConversationRelay + SMS"]
    Twilio -- "POST /twiml/voice (HMAC-SHA1)" --> API["OpsRelay FastAPI Server"]
    Twilio <== "WS /ws/twilio (setup, prompt, interrupt, dtmf -> streamed text)" ==> API
    API --> Brain["VoiceSREBrain (Streaming LLM SSE + Offline Tool Engine)"]
    Brain --> Cluster["SREClusterSimulator (Prometheus / Deploy Diff / Logs / DTMF Safety Gate)"]
    API --> Audit["SQLite Audit Ledger & Markdown Post-Mortem Store"]
    API -- "WS /ws/warroom" --> Console["Live Incident War-Room Web Console & Simulator"]
```

---

## Quickstart (Zero API Keys Required Locally)

```bash
pip install -r requirements.txt

# 1. Run full unit + ConversationRelay WebSocket E2E tests
python -m unittest discover -s tests -v

# 2. Launch the War-Room Console at http://localhost:8001
uvicorn opsrelay.server:app --host 0.0.0.0 --port 8001
```

Open `http://localhost:8001`, click **Answer P1 Bridge**, test **Barge-In Interrupt**, ask **"Inspect deploy diff and tail error logs"**, say **"Apply canary mitigation"**, say **"Stage rollback"**, try confirming by voice (observe strict safety-gate refusal!), then punch the **4-digit PIN** on the keypad to watch `HTTP 5xx` drop from `18.4%` to `0.18%` and the Markdown Post-Mortem appear live!

---

## License
MIT License — see [LICENSE](LICENSE).
