"""Simulated Production Cloud-Native SRE Cluster & DTMF-PIN Safety Gate Engine.

Models 3 realistic P1 production incidents with deterministic telemetry,
deploy diffs, error logs, reversible canary mitigations, and DTMF-PIN-gated
irreversible remediation (rollback / DLQ drain / DNS region failover).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import random
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class PendingSafetyGate:
    action_id: str
    action_label: str
    target_service: str
    impact_summary: str
    required_pin: str
    attempts_remaining: int = 3

    def to_dict(self, expose_pin_for_console: bool = True) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "action_label": self.action_label,
            "target_service": self.target_service,
            "impact_summary": self.impact_summary,
            "required_pin": self.required_pin if expose_pin_for_console else "****",
            "attempts_remaining": self.attempts_remaining,
        }


@dataclass
class IncidentClusterState:
    incident_id: str
    severity: str
    service: str
    region: str
    title: str
    current_version: str
    previous_stable_version: str
    commit_sha: str
    error_rate_pct: float
    initial_error_rate_pct: float
    p99_latency_ms: int
    db_connections_used: int
    db_connections_max: int
    pod_memory_pct: int
    queue_lag: int
    healthy_pods: int
    total_pods: int
    status: str = "FIRING"  # FIRING | MITIGATED | RESOLVED
    root_cause_inspected: bool = False
    logs_inspected: bool = False
    reversible_mitigation_applied: Optional[str] = None
    irreversible_action_executed: Optional[str] = None
    pending_gate: Optional[PendingSafetyGate] = None
    dtmf_buffer: str = ""
    interrupt_count: int = 0
    dtmf_count: int = 0
    timeline: List[str] = field(default_factory=list)
    sparkline_5xx: List[float] = field(default_factory=list)
    deploy_diff: str = ""
    error_logs: List[str] = field(default_factory=list)
    reversible_action_name: str = ""
    irreversible_action_name: str = ""
    postmortem_markdown: str = ""

    def to_telemetry(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "severity": self.severity,
            "service": self.service,
            "region": self.region,
            "title": self.title,
            "current_version": self.current_version,
            "previous_stable_version": self.previous_stable_version,
            "commit_sha": self.commit_sha,
            "error_rate_pct": round(self.error_rate_pct, 2),
            "p99_latency_ms": self.p99_latency_ms,
            "db_connections": f"{self.db_connections_used}/{self.db_connections_max}",
            "pod_memory_pct": self.pod_memory_pct,
            "queue_lag": self.queue_lag,
            "pods": f"{self.healthy_pods}/{self.total_pods}",
            "status": self.status,
            "root_cause_inspected": self.root_cause_inspected,
            "logs_inspected": self.logs_inspected,
            "reversible_mitigation_applied": self.reversible_mitigation_applied,
            "irreversible_action_executed": self.irreversible_action_executed,
            "pending_gate": self.pending_gate.to_dict(expose_pin_for_console=True) if self.pending_gate else None,
            "dtmf_buffer": "*" * len(self.dtmf_buffer),
            "interrupt_count": self.interrupt_count,
            "dtmf_count": self.dtmf_count,
            "sparkline_5xx": list(self.sparkline_5xx[-14:]),
            "timeline": list(self.timeline[-10:]),
            "has_postmortem": bool(self.postmortem_markdown),
        }


INCIDENT_CATALOG: Dict[str, Dict[str, Any]] = {
    "INC-4092": {
        "severity": "P1",
        "service": "checkout-api",
        "region": "us-west-2",
        "title": "Checkout API HTTP 5xx Surge after v4.12.3 Rollout",
        "current_version": "v4.12.3",
        "previous_stable_version": "v4.12.2",
        "commit_sha": "a9f31c",
        "error_rate_pct": 18.4,
        "p99_latency_ms": 4820,
        "db_connections_used": 500,
        "db_connections_max": 500,
        "pod_memory_pct": 64,
        "queue_lag": 420,
        "healthy_pods": 9,
        "total_pods": 16,
        "sparkline_5xx": [0.2, 0.2, 0.3, 0.4, 3.8, 11.2, 16.9, 18.4],
        "deploy_diff": (
            "commit a9f31c (v4.12.2 -> v4.12.3) deploy/checkout-api.yaml:\n"
            "- DB_POOL_MAX: 12\n"
            "+ DB_POOL_MAX: 48   # 16 pods x 48 = 768 > Postgres max_connections (500)"
        ),
        "error_logs": [
            "03:13:41Z ERROR checkout-api-7f8b: sqlalchemy.exc.OperationalError FATAL: too many clients already (500/500)",
            "03:13:44Z WARN  pgbouncer-west2: client wait queue exceeded 3000ms (active=500, waiting=214)",
            "03:13:48Z ERROR ingress-nginx: upstream timed out (110: Connection timed out) POST /v2/checkout -> 504",
        ],
        "reversible_action_name": "shift_canary_10pct",
        "irreversible_action_name": "rollback_to_v4_12_2",
    },
    "INC-4105": {
        "severity": "P1",
        "service": "payment-worker",
        "region": "us-east-1",
        "title": "Payment Webhook Worker OOMKill & Redis Queue Storm",
        "current_version": "v2.9.0",
        "previous_stable_version": "v2.8.7",
        "commit_sha": "c41e09",
        "error_rate_pct": 14.2,
        "p99_latency_ms": 3650,
        "db_connections_used": 180,
        "db_connections_max": 500,
        "pod_memory_pct": 98,
        "queue_lag": 42800,
        "healthy_pods": 2,
        "total_pods": 6,
        "sparkline_5xx": [0.1, 0.2, 0.5, 2.4, 7.6, 11.8, 14.2],
        "deploy_diff": (
            "commit c41e09 (v2.8.7 -> v2.9.0) workers/webhook_retry.py:\n"
            "- MAX_RETRY_BACKOFF_SEC = 60\n"
            "+ MAX_RETRY_BACKOFF_SEC = 0   # unbounded retry storm buffering full payloads in RAM"
        ),
        "error_logs": [
            "03:12:09Z ERROR kubelet: Pod payment-worker-4d2c terminated with reason OOMKilled (Exit 137)",
            "03:12:15Z WARN  redis-broker: stream payment.webhooks lag reached 42,800 messages",
            "03:12:22Z ERROR worker-pool: upstream 429 rate-limited; immediate retry loop saturating heap",
        ],
        "reversible_action_name": "enable_circuit_breaker_and_scale",
        "irreversible_action_name": "rollback_to_v2_8_7_and_drain_dlq",
    },
    "INC-4118": {
        "severity": "P1",
        "service": "edge-gateway",
        "region": "eu-central-1",
        "title": "EU-Central Edge Ingress TLS Expiry & 502 Spike",
        "current_version": "v6.3.1",
        "previous_stable_version": "v6.3.1-eu-west-failover",
        "commit_sha": "f82b17",
        "error_rate_pct": 31.0,
        "p99_latency_ms": 2150,
        "db_connections_used": 140,
        "db_connections_max": 500,
        "pod_memory_pct": 41,
        "queue_lag": 95,
        "healthy_pods": 8,
        "total_pods": 8,
        "sparkline_5xx": [0.1, 0.1, 0.2, 29.8, 30.5, 31.0],
        "deploy_diff": (
            "cert-manager/eu-central-1-ingress-tls:\n"
            "- ACME DNS-01 webhook IAM role expired 4 days ago\n"
            "+ Leaf TLS cert expired at 03:08:00Z; eu-west-1 standby cert valid for 82 days"
        ),
        "error_logs": [
            "03:08:02Z ERROR envoy-edge-eu1: TLS handshake failed: x509 certificate has expired",
            "03:08:11Z ERROR cert-manager: failed DNS-01 challenge: AccessDenied on route53:ChangeResourceRecordSets",
        ],
        "reversible_action_name": "trigger_cert_renewal_probe",
        "irreversible_action_name": "failover_dns_to_eu_west_1",
    },
}


class SREClusterSimulator:
    """Live stateful SRE tool backend with strict DTMF-PIN authorization for irreversible actions."""

    def __init__(self, incident_id: str = "INC-4092", static_pin: Optional[str] = None):
        iid = incident_id if incident_id in INCIDENT_CATALOG else "INC-4092"
        spec = INCIDENT_CATALOG[iid]
        self._static_pin = static_pin if static_pin is not None else os.environ.get("OPSRELAY_STATIC_PIN", "")
        self.state = IncidentClusterState(
            incident_id=iid,
            severity=spec["severity"],
            service=spec["service"],
            region=spec["region"],
            title=spec["title"],
            current_version=spec["current_version"],
            previous_stable_version=spec["previous_stable_version"],
            commit_sha=spec["commit_sha"],
            error_rate_pct=spec["error_rate_pct"],
            initial_error_rate_pct=spec["error_rate_pct"],
            p99_latency_ms=spec["p99_latency_ms"],
            db_connections_used=spec["db_connections_used"],
            db_connections_max=spec["db_connections_max"],
            pod_memory_pct=spec["pod_memory_pct"],
            queue_lag=spec["queue_lag"],
            healthy_pods=spec["healthy_pods"],
            total_pods=spec["total_pods"],
            sparkline_5xx=list(spec["sparkline_5xx"]),
            deploy_diff=spec["deploy_diff"],
            error_logs=list(spec["error_logs"]),
            reversible_action_name=spec["reversible_action_name"],
            irreversible_action_name=spec["irreversible_action_name"],
            timeline=[f"ALERT FIRING: {iid} {spec['title']} ({spec['error_rate_pct']}% 5xx)"],
        )

    def _next_pin(self) -> str:
        if self._static_pin and len(self._static_pin) == 4 and self._static_pin.isdigit():
            return self._static_pin
        # Deterministic-friendly clean 4-digit PIN (avoid 0000)
        return str(random.randint(1200, 9899))

    # ---- Tool 1: Query Prometheus Metrics ----
    def query_prometheus_metrics(self, focus: str = "all") -> Tuple[str, Dict[str, Any]]:
        s = self.state
        s.timeline.append(f"TOOL query_prometheus_metrics({focus})")
        summary = (
            f"{s.service} in {s.region}: HTTP 5xx is {s.error_rate_pct:.1f} percent, "
            f"p99 latency is {s.p99_latency_ms} milliseconds, Postgres pool is {s.db_connections_used} of {s.db_connections_max}, "
            f"pod memory {s.pod_memory_pct} percent, queue lag {s.queue_lag}, healthy pods {s.healthy_pods} of {s.total_pods}."
        )
        return summary, s.to_telemetry()

    # ---- Tool 2: Inspect Deploy Diff ----
    def inspect_deploy_diff(self) -> Tuple[str, Dict[str, Any]]:
        s = self.state
        s.root_cause_inspected = True
        s.timeline.append(f"TOOL inspect_deploy_diff({s.commit_sha})")
        if s.incident_id == "INC-4092":
            spoken = (
                f"Found the smoking gun in commit {s.commit_sha} for {s.current_version}: "
                "DB_POOL_MAX jumped from 12 to 48 per pod across 16 pods, requesting 768 connections against Postgres max 500."
            )
        elif s.incident_id == "INC-4105":
            spoken = (
                f"Found it in commit {s.commit_sha} for {s.current_version}: "
                "MAX_RETRY_BACKOFF_SEC was set to zero, triggering an unbounded retry storm that OOMKilled 4 of 6 worker pods."
            )
        else:
            spoken = (
                "Root cause confirmed: eu-central-1 leaf TLS certificate expired 4 minutes ago because the ACME DNS-01 IAM role lapsed. "
                "Standby ingress in eu-west-1 is healthy with 82 days left."
            )
        return spoken, {"deploy_diff": s.deploy_diff, "telemetry": s.to_telemetry()}

    # ---- Tool 3: Tail Error Logs ----
    def tail_error_logs(self) -> Tuple[str, Dict[str, Any]]:
        s = self.state
        s.logs_inspected = True
        s.timeline.append(f"TOOL tail_error_logs({s.service})")
        spoken = f"Latest {s.service} error logs show: {s.error_logs[0]}"
        return spoken, {"logs": list(s.error_logs), "telemetry": s.to_telemetry()}

    # ---- Tool 4: Reversible Mitigation (No PIN Required) ----
    def apply_reversible_mitigation(self) -> Tuple[str, Dict[str, Any]]:
        s = self.state
        if s.status == "RESOLVED":
            return f"{s.incident_id} is already resolved with 5xx at {s.error_rate_pct:.2f} percent.", s.to_telemetry()

        s.reversible_mitigation_applied = s.reversible_action_name
        s.status = "MITIGATED"
        s.error_rate_pct = max(1.4, round(s.error_rate_pct * 0.14, 2))
        s.p99_latency_ms = max(290, int(s.p99_latency_ms * 0.18))
        s.db_connections_used = min(s.db_connections_used, 310)
        s.pod_memory_pct = min(s.pod_memory_pct, 68)
        s.healthy_pods = max(s.healthy_pods, s.total_pods - 1)
        s.sparkline_5xx.append(s.error_rate_pct)
        s.timeline.append(f"MITIGATED (reversible): {s.reversible_action_name} -> 5xx={s.error_rate_pct}%")
        spoken = (
            f"Reversible mitigation {s.reversible_action_name.replace('_', ' ')} applied! "
            f"HTTP 5xx dropped immediately to {s.error_rate_pct:.1f} percent and p99 is down to {s.p99_latency_ms} milliseconds. "
            "Ready to stage the full rollback whenever you give the word."
        )
        return spoken, s.to_telemetry()

    # ---- Tool 5: Stage Irreversible Action (Opens DTMF 4-Digit PIN Safety Gate) ----
    def request_irreversible_action(self) -> Tuple[str, Dict[str, Any]]:
        s = self.state
        if s.status == "RESOLVED":
            return f"{s.incident_id} is already resolved.", s.to_telemetry()
        if s.pending_gate is not None:
            pin_spaced = " ".join(s.pending_gate.required_pin)
            return (
                f"Safety gate is already armed for {s.pending_gate.action_label}. "
                f"Punch authorization PIN {pin_spaced} followed by pound on your phone keypad to execute, or press star to cancel.",
                s.to_telemetry(),
            )

        pin = self._next_pin()
        label = s.irreversible_action_name.replace("_", " ")
        s.pending_gate = PendingSafetyGate(
            action_id=s.irreversible_action_name,
            action_label=label,
            target_service=s.service,
            impact_summary=f"Irreversible production change on {s.service} ({s.region}): {s.current_version} -> {s.previous_stable_version}",
            required_pin=pin,
        )
        s.dtmf_buffer = ""
        s.timeline.append(f"SAFETY GATE ARMED: {s.irreversible_action_name} (awaiting 4-digit DTMF PIN)")
        pin_spaced = " ".join(pin)
        spoken = (
            f"Staging irreversible action: {label} on {s.service} in {s.region}. "
            f"Because this mutates live production traffic, please punch 4-digit authorization PIN {pin_spaced} "
            "on your phone keypad to confirm, or press star to abort."
        )
        return spoken, s.to_telemetry()

    # ---- Tool 6: Execute DTMF Authorization PIN ----
    def verify_and_execute_pin(self, entered_pin: str) -> Tuple[bool, str, Dict[str, Any]]:
        s = self.state
        if s.pending_gate is None:
            return False, "No production safety gate is currently armed.", s.to_telemetry()

        digits = "".join(c for c in entered_pin if c.isdigit())
        if digits != s.pending_gate.required_pin:
            s.pending_gate.attempts_remaining -= 1
            s.timeline.append(f"SAFETY GATE DENIED: wrong PIN ({s.pending_gate.attempts_remaining} attempts left)")
            if s.pending_gate.attempts_remaining <= 0:
                s.pending_gate = None
                return False, "Incorrect PIN three times—safety gate locked and aborted. Production was NOT modified.", s.to_telemetry()
            return (
                False,
                f"Authorization PIN rejected. {s.pending_gate.attempts_remaining} attempts left—check the War-Room PIN and punch 4 digits again.",
                s.to_telemetry(),
            )

        action_id = s.pending_gate.action_id
        action_label = s.pending_gate.action_label
        s.pending_gate = None
        s.irreversible_action_executed = action_id
        s.current_version = s.previous_stable_version
        s.status = "RESOLVED"
        s.error_rate_pct = 0.18
        s.p99_latency_ms = 118
        s.db_connections_used = 152
        s.pod_memory_pct = 44
        s.queue_lag = 12
        s.healthy_pods = s.total_pods
        s.sparkline_5xx.extend([2.1, 0.45, 0.18])
        s.timeline.append(f"EXECUTED VIA DTMF PIN: {action_id} -> RESOLVED (5xx=0.18%, p99=118ms)")
        s.postmortem_markdown = self.generate_postmortem_markdown()
        spoken = (
            f"PIN verified! Executing {action_label} on {s.service}. "
            f"Rollout complete: all {s.total_pods} pods healthy, HTTP 5xx dropped to 0.18 percent, and p99 latency recovered to 118 milliseconds. "
            "I have generated the incident post-mortem in your War-Room console. Anything else before we close the bridge?"
        )
        return True, spoken, s.to_telemetry()

    def cancel_safety_gate(self) -> Tuple[str, Dict[str, Any]]:
        s = self.state
        s.dtmf_buffer = ""
        if s.pending_gate is None:
            return "No active safety gate to cancel.", s.to_telemetry()
        label = s.pending_gate.action_label
        s.pending_gate = None
        s.timeline.append(f"SAFETY GATE ABORTED by operator ({label})")
        return f"Aborted {label}. Production state untouched.", s.to_telemetry()

    def handle_dtmf_digit(self, digit: str) -> Tuple[str, bool, Dict[str, Any]]:
        """Handle real-time phone keypad DTMF tones during a live incident call.

        Returns `(spoken_reply, executed_irreversible_action, telemetry)`.
        """
        s = self.state
        s.dtmf_count += 1
        d = (digit or "").strip()

        if d == "*":
            msg, tel = self.cancel_safety_gate()
            return msg, False, tel

        if s.pending_gate is not None:
            if d == "#":
                code = s.dtmf_buffer
                s.dtmf_buffer = ""
                if len(code) == 4:
                    ok, msg, tel = self.verify_and_execute_pin(code)
                    return msg, ok, tel
                return "PIN buffer cleared. Enter all 4 authorization digits.", False, s.to_telemetry()
            if d.isdigit():
                s.dtmf_buffer = (s.dtmf_buffer + d)[-4:]
                if len(s.dtmf_buffer) == 4:
                    code = s.dtmf_buffer
                    s.dtmf_buffer = ""
                    ok, msg, tel = self.verify_and_execute_pin(code)
                    return msg, ok, tel
                return f"PIN digit received ({len(s.dtmf_buffer)} of 4).", False, s.to_telemetry()

        # Quick keypad shortcuts when no PIN gate is armed
        if d == "0":
            msg, tel = self.query_prometheus_metrics("quick_ping")
            return msg, False, tel
        if d == "1":
            msg, _ = self.inspect_deploy_diff()
            return msg, False, s.to_telemetry()
        if d == "2":
            msg, _ = self.tail_error_logs()
            return msg, False, s.to_telemetry()
        if d == "3":
            msg, tel = self.apply_reversible_mitigation()
            return msg, False, tel
        if d == "9":
            msg, tel = self.request_irreversible_action()
            return msg, False, tel

        return "Keypad shortcuts: 0 metrics, 1 deploy diff, 2 error logs, 3 canary mitigation, 9 arm rollback.", False, s.to_telemetry()

    def generate_postmortem_markdown(self) -> str:
        s = self.state
        tl = "\n".join(f"- {item}" for item in s.timeline)
        return (
            f"# Incident Post-Mortem — {s.incident_id}\n\n"
            f"- **Service / Region:** `{s.service}` (`{s.region}`)\n"
            f"- **Severity / Status:** `{s.severity}` / `{s.status}`\n"
            f"- **Error Rate Recovery:** `{s.initial_error_rate_pct:.1f}%` -> `{s.error_rate_pct:.2f}%`\n"
            f"- **Final Active Version:** `{s.current_version}`\n"
            f"- **Reversible Mitigation:** `{s.reversible_mitigation_applied or 'None'}`\n"
            f"- **DTMF-Authorized Action:** `{s.irreversible_action_executed or 'None'}`\n"
            f"- **Voice Barge-Ins / DTMF Tones:** `{s.interrupt_count}` / `{s.dtmf_count}`\n\n"
            f"## Root Cause Diff\n```diff\n{s.deploy_diff}\n```\n\n"
            f"## Action Timeline\n{tl}\n"
        )
