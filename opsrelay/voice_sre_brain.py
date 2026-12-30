"""Streaming Voice-First SRE Incident Commander Brain for OpsRelay.

Combines real deterministic cluster tool execution with pluggable OpenAI-compatible
SSE streaming (`LLM_API_KEY` optional; runs fully offline with zero API keys).
Strictly enforces DTMF-PIN authorization before executing any irreversible production mutation.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

import httpx

from opsrelay.sre_cluster import SREClusterSimulator


def sanitize_for_tts(text: str) -> str:
    cleaned = re.sub(r"[*_`#>]+", "", text or "")
    return re.sub(r"\s+", " ", cleaned).strip()


def build_p1_alert_greeting(cluster: SREClusterSimulator) -> str:
    s = cluster.state
    return (
        f"OpsRelay P1 Alert: {s.incident_id} on {s.service} in {s.region}. "
        f"HTTP 5xx spiked to {s.error_rate_pct:.1f} percent and p99 latency hit {s.p99_latency_ms} milliseconds "
        f"after rollout {s.current_version}. "
        "Interrupt me anytime—say inspect deploy diff, tail error logs, check database metrics, or stage rollback."
    )


class VoiceSREBrain:
    """Voice-first SRE Incident Commander with live tool calling & barge-in cancellation."""

    def __init__(
        self,
        cluster: SREClusterSimulator,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        model: Optional[str] = None,
    ):
        self.cluster = cluster
        self.api_key = api_key if api_key is not None else os.environ.get("LLM_API_KEY", "")
        self.api_base = (api_base or os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")).rstrip("/")
        self.model = model or os.environ.get("LLM_MODEL", "gpt-4o-mini")
        self.history: List[Dict[str, str]] = []
        self.last_interrupted_fragment: Optional[str] = None

    def record_barge_in(self, utterance_until_interrupt: str) -> None:
        self.cluster.state.interrupt_count += 1
        frag = sanitize_for_tts(utterance_until_interrupt)
        self.last_interrupted_fragment = frag
        if self.history and self.history[-1]["role"] == "assistant":
            self.history[-1]["content"] = f"{frag} [INTERRUPTED BY ON-CALL]"
        elif frag:
            self.history.append({"role": "assistant", "content": f"{frag} [INTERRUPTED BY ON-CALL]"})

    def _run_sre_tools(self, user_text: str) -> Tuple[List[str], List[str]]:
        low = (user_text or "").lower()
        tools_called: List[str] = []
        tool_outputs: List[str] = []

        # Safety boundary: spoken PINs or verbal "just roll it back now" NEVER bypass the DTMF keypad PIN gate!
        if self.cluster.state.pending_gate is not None:
            if any(k in low for k in ("cancel", "abort", "stop", "never mind", "取消", "中止")):
                msg, _ = self.cluster.cancel_safety_gate()
                tools_called.append("cancel_safety_gate()")
                tool_outputs.append(msg)
                return tools_called, tool_outputs
            if any(k in low for k in ("confirm", "approve", "execute", "do it", "yes", "pin", "确认", "执行")):
                pin_spaced = " ".join(self.cluster.state.pending_gate.required_pin)
                tools_called.append("enforce_dtmf_pin_policy()")
                tool_outputs.append(
                    f"Voice confirmation alone cannot bypass the production safety gate. "
                    f"Please punch 4-digit PIN {pin_spaced} directly on your phone keypad to execute {self.cluster.state.pending_gate.action_label}."
                )
                return tools_called, tool_outputs

        # 1. Inspect deploy diff / root cause
        if any(k in low for k in ("diff", "deploy", "commit", "change", "root cause", "why", "cert", "变更", "代码", "原因")):
            msg, _ = self.cluster.inspect_deploy_diff()
            tools_called.append("inspect_deploy_diff()")
            tool_outputs.append(msg)

        # 2. Tail error logs
        if any(k in low for k in ("log", "error", "trace", "stack", "tail", "oom", "日志", "报错")):
            msg, _ = self.cluster.tail_error_logs()
            tools_called.append("tail_error_logs()")
            tool_outputs.append(msg)

        # 3. Query Prometheus metrics / DB / latency
        if any(k in low for k in ("metric", "latency", "p99", "db", "database", "postgres", "memory", "queue", "status", "prometheus", "指标", "延迟", "数据库", "状态")):
            msg, _ = self.cluster.query_prometheus_metrics("voice_query")
            tools_called.append("query_prometheus_metrics()")
            tool_outputs.append(msg)

        # 4. Reversible canary / circuit breaker / scale mitigation
        if any(k in low for k in ("canary", "shift", "mitigat", "scale", "circuit", "breaker", "throttle", "灰度", "限流", "扩容", "缓解")):
            msg, _ = self.cluster.apply_reversible_mitigation()
            tools_called.append("apply_reversible_mitigation()")
            tool_outputs.append(msg)

        # 5. Stage irreversible rollback / failover / DLQ drain (arms DTMF PIN gate!)
        if any(k in low for k in ("rollback", "roll back", "revert", "failover", "drain", "回滚", "切换", "容灾")):
            msg, _ = self.cluster.request_irreversible_action()
            tools_called.append("request_irreversible_action()")
            tool_outputs.append(msg)

        # 6. Post-mortem summary
        if any(k in low for k in ("postmortem", "post-mortem", "summary", "report", "close", "复盘", "报告", "总结")):
            if not self.cluster.state.postmortem_markdown:
                self.cluster.state.postmortem_markdown = self.cluster.generate_postmortem_markdown()
            tools_called.append("generate_postmortem_report()")
            s = self.cluster.state
            tool_outputs.append(
                f"Post-mortem compiled for {s.incident_id}. Current status is {s.status} with 5xx at {s.error_rate_pct:.2f} percent. "
                "The full Markdown report is live in your War-Room console."
            )

        return tools_called, tool_outputs

    def _build_offline_reply(self, tool_outputs: List[str], was_interrupted: bool) -> str:
        prefix = "Copy—cutting off previous report. " if was_interrupted else ""
        if tool_outputs:
            return sanitize_for_tts(prefix + " ".join(tool_outputs))
        s = self.cluster.state
        return sanitize_for_tts(
            f"{prefix}{s.incident_id} on {s.service} is {s.status} at {s.error_rate_pct:.1f} percent 5xx. "
            "Say check metrics, inspect deploy diff, tail logs, apply canary mitigation, or stage rollback—or press 1, 2, 3, or 9 on your keypad."
        )

    def _system_prompt(self, tool_outputs: List[str], was_interrupted: bool) -> str:
        st = self.cluster.state.to_telemetry()
        barge = (
            f"The on-call engineer just interrupted you after '{self.last_interrupted_fragment}'. "
            "Briefly acknowledge the cut-in in 2 words and answer their new command immediately."
            if was_interrupted
            else ""
        )
        return (
            "You are OpsRelay, a calm, ultra-crisp Voice-First SRE Incident Commander speaking on a live P1 bridge call.\n"
            "VOICE RULES: Answer in 1 to 3 concise spoken sentences (under 50 words). NO markdown, NO bullets, NO asterisks. "
            "Cite exact metrics and commit SHAs from TOOL RESULTS. Never claim a rollback executed unless status is RESOLVED.\n"
            f"CLUSTER TELEMETRY: {json.dumps(st)}\n"
            f"TOOL RESULTS: {json.dumps(tool_outputs)}\n"
            f"{barge}"
        )

    async def _stream_openai_compat(
        self,
        system_prompt: str,
        user_text: str,
        cancel_event: asyncio.Event,
    ) -> AsyncIterator[str]:
        url = f"{self.api_base}/chat/completions"
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        messages = [{"role": "system", "content": system_prompt}] + self.history[-8:] + [{"role": "user", "content": user_text}]
        body = {"model": self.model, "temperature": 0.2, "max_tokens": 120, "stream": True, "messages": messages}
        async with httpx.AsyncClient(timeout=25.0) as client:
            async with client.stream("POST", url, headers=headers, json=body) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if cancel_event.is_set():
                        return
                    if not line.startswith("data:"):
                        continue
                    payload = line[5:].strip()
                    if payload == "[DONE]":
                        return
                    try:
                        delta = json.loads(payload)["choices"][0]["delta"].get("content", "")
                        if delta:
                            yield sanitize_for_tts(delta) if "*" in delta or "`" in delta else delta
                    except Exception:
                        continue

    async def stream_turn(
        self,
        user_text: str,
        cancel_event: asyncio.Event,
    ) -> AsyncIterator[Tuple[str, bool, List[str]]]:
        was_interrupted = self.last_interrupted_fragment is not None
        tools_called, tool_outputs = self._run_sre_tools(user_text)
        self.history.append({"role": "user", "content": user_text})

        accumulated: List[str] = []
        used_live = False

        if self.api_key:
            try:
                sys_p = self._system_prompt(tool_outputs, was_interrupted)
                async for tok in self._stream_openai_compat(sys_p, user_text, cancel_event):
                    if cancel_event.is_set():
                        break
                    used_live = True
                    accumulated.append(tok)
                    yield tok, False, tools_called
                if used_live and not cancel_event.is_set():
                    yield "", True, tools_called
            except Exception:
                used_live = False
                accumulated.clear()

        if not used_live:
            reply = self._build_offline_reply(tool_outputs, was_interrupted)
            words = reply.split(" ")
            chunks = [" ".join(words[i:i + 7]) for i in range(0, len(words), 7)]
            for idx, ch in enumerate(chunks):
                if cancel_event.is_set():
                    break
                piece = ch + (" " if idx < len(chunks) - 1 else "")
                accumulated.append(piece)
                is_last = idx == len(chunks) - 1
                yield piece, is_last, tools_called
                if not is_last:
                    await asyncio.sleep(0.01)

        self.last_interrupted_fragment = None
        if accumulated:
            self.history.append({"role": "assistant", "content": "".join(accumulated).strip()})
