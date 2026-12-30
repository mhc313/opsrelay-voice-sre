# Devpost Submission Kit & 2:30 Demo Script — OpsRelay (Twilio Voice AI Hackathon)

- **Hackathon:** Twilio Voice AI Hackathon (https://twilio.devpost.com/)
- **Track:** **Track 1 — The Voice AI Agent** ($7,500 1st / $3,000 2nd + 6×$1,500 Honorable Mention)
- **Deadline:** January 25, 2027 @ 5:00 PM PT (2027-01-26 09:00 BJT)
- **Public Open-Source Repo (MIT):** `https://github.com/mhc313/opsrelay-voice-sre`

---

## 1. Dual-Track Strategy Note
Per official `/rules`, an individual may submit multiple unique, substantially different submissions:
- **Track 1 (`OpsRelay`)** targets the **$7,500 / $3,000 Voice AI Agent** pool (production SRE incident triage & DTMF-PIN-gated rollback hotline).
- **Track 2 (`SignalZero`)** targets the **$7,500 / $3,000 Voice-First NPC** pool (real-time Antarctic station crisis game with callback time-loops).

Both deploy cleanly via their own `render.yaml` and can share the same Twilio $25 promo-credit account (using two separate Twilio phone numbers or dedicated webhook endpoints).

---

## 2. Sub-3-Minute YouTube Demo Script (10-Second Live-Call Hook)

| Time | On Screen | Live Call / Demo Action |
|---|---|---|
| **0:00–0:15** | Split screen: Phone receiving an outbound P1 call + Live Incident War-Room (`/`). | **LIVE CALL STARTS IMMEDIATELY:** OpsRelay announces *"P1 Alert INC-4092 on checkout-api: HTTP 5xx hit 18.4% after v4.12.3..."* |
| **0:15–0:45** | Live **Barge-In Interruption** + Tool Execution. | Engineer interrupts mid-sentence: *"Hold on—inspect deploy diff and tail error logs!"* OpsRelay stops immediately, cites `commit a9f31c` (`DB_POOL_MAX: 12 -> 48`) and `FATAL: too many clients already`, and populates the War-Room diff/log card live. |
| **0:45–1:15** | Reversible **Canary Mitigation** by Voice. | Engineer says *"Apply canary traffic shift mitigation"* → HTTP 5xx sparkline drops immediately from `18.4%` to `2.58%`. |
| **1:15–1:55** | **DTMF-PIN 2FA Production Safety Gate** (Killer Differentiator!). | Engineer says *"Stage rollback to v4.12.2"* → Amber Safety Gate banner pops up with 4-digit PIN → Engineer says *"Yes confirm"* → OpsRelay **refuses verbal bypass** → Engineer punches the 4-digit PIN on the phone keypad → Rollback executes, 5xx drops to `0.18%`, p99 to `118ms`, all 16/16 pods healthy, and Markdown Post-Mortem generates automatically! |
| **1:55–2:30** | Switch to `INC-4105` / Architecture & Green CI. | Highlight multi-incident support, `X-Twilio-Signature` HMAC-SHA1 verification, SQLite hashed audit ledger, optional post-mortem SMS, and MIT open-source repo. |
