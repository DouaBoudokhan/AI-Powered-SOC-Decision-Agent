"""
Decision Agent (Motor) - Contextual Intelligence for SOC Pipeline

This is the Decision Agent in a multi-agent SOC system:
Team 1 (Collector) → Team 2 (Pattern Agent) → YOU (Decision Agent) → Team 4 (Reporting)

Your Value-Add:
- Contextual risk adjustment (beyond pattern scores)
- Adaptive decision-making (not static thresholds)
- Historical learning (from incident outcomes)
- Explainable reasoning (for SOC analysts)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import os
import shlex
import sys
import threading
import traceback
from typing import Any, Dict, Optional, Tuple
from datetime import datetime, timedelta

from concurrent.futures import ThreadPoolExecutor, as_completed

from llm_reasoner import LLMConfig, LLMReasoner
from skills import RiskComputationSkill
from cache_manager import CacheManager, make_cache_key
try:
    # MCP is required for tool calls in this project.
    from mcp_tool_client import McpServerSpec, get_mcp_client
except Exception:  # pragma: no cover
    McpServerSpec = None  # type: ignore
    get_mcp_client = None  # type: ignore


class DecisionAgent:
    """
    Decision Agent (Motor) - Core intelligence of the SOC system
    
    Receives: Analyzed patterns from Team 2 (Pattern Agent)
    Provides: Contextual risk assessment + intelligent decision
    Outputs: Decision + explanation to Team 4 (Reporting Agent)
    """
    
    def __init__(
        self,
        llm: LLMReasoner,
        *,
        enable_caching: bool = True,
        cache_db_path: str = "decision_agent_cache.db",
        cache_ttl: int = 3600,
        data_dir: Optional[Path] = None,
        enable_llm_cache: bool = True,
        verbose: bool = True,
        mcp_server: str = "",
        mcp_timeout_sec: float = 30.0,
    ):
        # Tool calls are executed over real MCP (stdio) only.
        self.llm = llm
        self.verbose = verbose

        self.enable_caching = enable_caching
        self.enable_llm_cache = enable_llm_cache
        self._data_dir = Path(data_dir) if data_dir is not None else None
        self._data_signature: Optional[Tuple[float, ...]] = None

        self._mcp_timeout_sec = float(mcp_timeout_sec)
        default_server = f'"{sys.executable}" mcp_cert_server.py'
        self._mcp_server = (mcp_server or default_server).strip()
        self._mcp_client = None

        # SQLite-based cache manager (replaces in-memory dicts)
        if enable_caching:
            self.cache = CacheManager(db_path=cache_db_path, default_ttl=cache_ttl)
            self._print(f"[Cache] Using SQLite cache: {cache_db_path}")
        else:
            self.cache = None

        # Debug/telemetry: whether the most recent LLM analysis was served from cache.
        self._last_llm_cache_hit: bool = False
        self._last_tool_cache_hits: int = 0

        # Per-tool TTL overrides for the SQLite cache. Any tool not listed here
        # uses the cache default TTL.
        self._tool_cache_ttls: Dict[str, int] = {
            # Local config rarely changes; invalidation is also handled by policy_db.json mtime.
            "local_policy.get_thresholds": 86400,
            # Rule text/explanations are effectively static.
            "cert.rule_library.explain": 86400,
            # Asset metadata is stable enough for an hour.
            "cert.telemetry.get_file_metadata": 3600,
            # User + telemetry summaries are stable per (user_id, event_ts) and safe to reuse.
            "cert.identity.get_user_context": 3600,
            "cert.telemetry.get_user_baseline": 3600,
            "cert.telemetry.get_user_summary": 3600,
            "cert.telemetry.get_deviations": 3600,
        }
        
        # Python skills for deterministic scoring
        self.risk_skill = RiskComputationSkill()

    def _get_mcp_client(self):
        if get_mcp_client is None or McpServerSpec is None:
            raise RuntimeError(
                "MCP dependencies are not available. Install requirements (pip install -r requirements.txt) "
                "and re-run."
            )
        if self._mcp_client is not None:
            return self._mcp_client

        # Windows-safe parsing for paths with spaces.
        parts = shlex.split(self._mcp_server, posix=(os.name != "nt"))
        if not parts:
            raise ValueError("mcp_server is empty")

        def strip_quotes(s: str) -> str:
            s = (s or "").strip()
            if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
                return s[1:-1]
            return s

        cmd = strip_quotes(parts[0])
        args = tuple(strip_quotes(p) for p in parts[1:])
        self._mcp_client = get_mcp_client(
            server=McpServerSpec(command=cmd, args=args),
            timeout_sec=self._mcp_timeout_sec,
        )
        return self._mcp_client

    def _call_tool(self, tool_name: str, args: Dict[str, Any]) -> Any:
        """Call a tool via real MCP (stdio) with transparent SQLite caching.

        For demos, this means re-running the same event can reuse:
        - tool results (MCP calls skipped)
        - LLM analysis (if the derived context is identical)
        """

        args = args or {}

        cache_key: Optional[str] = None
        if self.enable_caching and self.cache:
            try:
                args_json = json.dumps(
                    args,
                    sort_keys=True,
                    ensure_ascii=False,
                    default=str,
                    separators=(",", ":"),
                )
            except Exception:
                # Worst case fallback: still produces a stable-enough key for this process.
                args_json = repr(args)

            args_hash = hashlib.sha256(args_json.encode("utf-8")).hexdigest()
            cache_key = make_cache_key("tool", tool_name, args_hash)

            cached = self.cache.get(cache_key)
            if cached is not None:
                self._last_tool_cache_hits += 1
                self._print(f"  [Tool] {tool_name} (cache hit)")
                return cached

        self._print(f"  [Tool] {tool_name}")
        client = self._get_mcp_client()
        result = client.call_tool(tool_name, args)

        if self.enable_caching and self.cache and cache_key is not None:
            ttl = int(self._tool_cache_ttls.get(tool_name, getattr(self.cache, "default_ttl", 3600)))
            try:
                self.cache.set(cache_key, result, ttl=ttl)
            except Exception:
                # If a tool returns a non-JSON-serializable payload (unexpected for MCP),
                # skip caching rather than failing the run.
                pass

        return result

    def _print(self, *args: Any, **kwargs: Any) -> None:
        if self.verbose:
            print(*args, **kwargs)

    def _normalize_event(self, anomaly_event: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize Team 2 event shape(s) into the schema used by this agent.

        Supports both legacy fields (combined_score/dimension_scores) and the new
        Team 2 `MonitorResult` example (score/dim_scores).
        """

        # Prefer explicit event_id, else fall back to whatever Team 2 provides.
        event_id = anomaly_event.get("event_id") or anomaly_event.get("id")

        # Score fields.
        score = anomaly_event.get("combined_score")
        if score is None:
            score = anomaly_event.get("score")

        # Dimension scores.
        dim_scores = anomaly_event.get("dimension_scores")
        if dim_scores is None:
            dim_scores = anomaly_event.get("dim_scores")

        # Rules.
        triggered_rules = anomaly_event.get("triggered_rules")
        if triggered_rules is None:
            triggered_rules = anomaly_event.get("rules")
        if triggered_rules is None:
            triggered_rules = []

        normalized = dict(anomaly_event)
        normalized.update(
            {
                "event_id": event_id,
                "combined_score": score,
                "dimension_scores": dim_scores,
                "triggered_rules": triggered_rules,
            }
        )

        # Keep new Team 2 fields if present (LLM can use them).
        normalized.setdefault("if_score", anomaly_event.get("if_score"))
        normalized.setdefault("raw_features", anomaly_event.get("raw_features"))
        normalized.setdefault("monitor", anomaly_event.get("monitor"))

        # Ensure consistent keys exist.
        normalized.setdefault("confidence", anomaly_event.get("confidence"))
        normalized.setdefault("cold_start", anomaly_event.get("cold_start", False))
        normalized.setdefault("threat_classification", anomaly_event.get("threat_classification", "unknown"))

        return normalized
    
    def decide(self, anomaly_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main decision method - receives event from Team 2, returns decision for Team 4.
        
        Process (demo flow):
        1. Gather context via MCP tools (cached in SQLite)
        2. LLM analyzes context and recommends a risk adjustment (cached)
        3. Python clamps/validates adjustment
        4. Choose a decision and build an explainable output
        
        Args:
            anomaly_event: AnomalyResult from Team 2 (Pattern Agent)
        
        Returns:
            Decision with risk score, action, and explanation
        """
        event = self._normalize_event(anomaly_event)

        self._print("\n=== Decision Agent: Contextual Risk Analysis ===\n")
        self._print(f"Event ID: {event.get('event_id')}")
        self._print(f"Base Score (from Team 2): {event.get('combined_score')}")
        self._print(f"Threat Classification: {event.get('threat_classification')}")
        
        # Step 1: Gather context via ReAct loop
        self._print("\n[ReAct] Gathering context...")
        context = self._react_gather_context(event)
        if self.enable_caching and self._last_tool_cache_hits > 0:
            self._print(f"[Cache] Used cached tool results ({self._last_tool_cache_hits} hit(s))")
        
        # Step 2: LLM analyzes context and recommends risk adjustment
        self._print("\n[LLM] Analyzing contextual risk...")
        try:
            contextual_analysis = self._analyze_contextual_risk_cached(
                event=event,
                context=context,
                language="en",
            )
            if self.enable_caching and self.enable_llm_cache and self._last_llm_cache_hit:
                self._print("  (cache hit)")
                self._print("[Cache] Used cached LLM analysis")
            self._print(f"  Risk factors: {len(contextual_analysis.get('risk_factors', []))}")
            self._print(f"  Mitigating factors: {len(contextual_analysis.get('mitigating_factors', []))}")
            self._print(f"  Recommended adjustment: {contextual_analysis.get('risk_adjustment', 0):+.2f}")
        except Exception as e:
            self._print(f"  ⚠️ LLM analysis failed: {e}")
            contextual_analysis = {
                "base_score_analysis": "Analysis failed",
                "risk_factors": ["LLM analysis failed"],
                "mitigating_factors": [],
                "risk_adjustment": 0.0,
                "adjustment_reasoning": "Defaulting to base score",
                "recommended_decision": "MONITOR",
                "decision_reasoning": "Using base score due to analysis failure",
                "confidence": "low"
            }
        
        # Step 3: Apply bounded risk adjustment
        self._print("\n[Risk] Applying risk adjustment...")
        base_score = float(event.get("combined_score", 0) or 0)
        llm_adjustment = float(contextual_analysis.get("risk_adjustment", 0))
        
        # Validate adjustment is within bounds
        validated_adjustment = max(-0.3, min(0.3, llm_adjustment))
        adjusted_risk = max(0.0, min(1.0, base_score + validated_adjustment))
        
        if abs(validated_adjustment - llm_adjustment) > 0.01:
            self._print(f"  ⚠️ Clamped adjustment: {llm_adjustment:+.2f} → {validated_adjustment:+.2f}")
        
        self._print(f"  Base score: {base_score:.2f}")
        self._print(f"  Adjustment: {validated_adjustment:+.2f}")
        self._print(f"  Adjusted risk: {adjusted_risk:.2f}")
        
        # Step 4: Determine risk level and decision
        thresholds = context.get("policy_thresholds", {"low_max": 0.4, "medium_max": 0.7})
        risk_level = self.risk_skill.classify_risk_level(adjusted_risk, thresholds)
        
        # Use LLM's recommended decision if confidence is high
        if contextual_analysis.get("confidence") == "high":
            decision = contextual_analysis.get("recommended_decision", "MONITOR")
        else:
            # Fallback to policy-based decision
            decision = self.risk_skill.generate_decision(
                risk_level,
                context.get("user"),
                context.get("asset")
            )
        
        self._print(f"  Risk level: {risk_level}")
        self._print(f"  Decision: {decision}")

        # Persist a lightweight "incident" signal in cache:
        # Treat ESCALATE/BLOCK outcomes as confirmed incidents for this user.
        if self.enable_caching and self.cache and event.get("user_id"):
            try:
                self._update_recent_incidents_cache(
                    user_id=str(event.get("user_id")),
                    decision=str(decision),
                    event_ts=event.get("timestamp"),
                )
            except Exception:
                # Never break the decision flow due to cache bookkeeping.
                pass
        
        # Step 5: Build final output
        asset_ctx = context.get("asset") or {}
        user_ctx = context.get("user") or {}
        incident_ctx = context.get("incident_history") or {}

        asset_sensitivity = asset_ctx.get("sensitivity_level") or "unavailable"
        asset_data_type = asset_ctx.get("data_type") or "unavailable"

        trust_score = user_ctx.get("trust_score")
        user_trust_score: Any = trust_score if trust_score is not None else "unavailable"

        incidents_any = incident_ctx.get("incidents")
        if incidents_any is None:
            incidents_any = incident_ctx.get("past_incidents")
        if isinstance(incidents_any, list):
            recent_incidents: Any = len(incidents_any)
        else:
            recent_incidents = "unavailable"

        return {
            "event_id": event.get("event_id"),
            "timestamp": event.get("timestamp"),
            "user_id": event.get("user_id"),
            "entity_id": event.get("entity_id"),
            
            # Risk scoring
            "base_score": base_score,
            "risk_adjustment": validated_adjustment,
            "adjusted_risk_score": adjusted_risk,
            "risk_level": risk_level,
            
            # Decision
            "decision": decision,
            "recommended_action": self.risk_skill.recommend_action(
                risk_level,
                event.get("threat_classification", "")
            ),
            
            # Contextual analysis
            "base_score_analysis": contextual_analysis.get("base_score_analysis", ""),
            "risk_factors": contextual_analysis.get("risk_factors", []),
            "mitigating_factors": contextual_analysis.get("mitigating_factors", []),
            "adjustment_reasoning": contextual_analysis.get("adjustment_reasoning", ""),
            "decision_reasoning": contextual_analysis.get("decision_reasoning", ""),
            
            # Context
            "context_summary": {
                "asset_sensitivity": asset_sensitivity,
                "asset_data_type": asset_data_type,
                "recent_incidents": recent_incidents,
                "triggered_rules_count": len(event.get("triggered_rules", []))
            },
            
            # Metadata
            "confidence": contextual_analysis.get("confidence", "medium"),
            "computation_method": "llm_react_contextual",
            "llm_driven": True
        }

    def _parse_event_timestamp(self, ts: Any) -> datetime:
        if ts is None:
            return datetime.utcnow()
        s = str(ts).strip()
        if not s:
            return datetime.utcnow()
        # Accept both `YYYY-MM-DD HH:MM:SS` and ISO `YYYY-MM-DDTHH:MM:SS`.
        s = s.replace("Z", "+00:00").replace(" ", "T")
        try:
            return datetime.fromisoformat(s)
        except Exception:
            return datetime.utcnow()

    def _update_recent_incidents_cache(self, *, user_id: str, decision: str, event_ts: Any) -> None:
        # Only treat confirmed outcomes as incidents.
        if decision not in ("ESCALATE", "BLOCK"):
            return

        now = self._parse_event_timestamp(event_ts)
        cutoff = now - timedelta(days=30)

        key = make_cache_key("recent_incidents", user_id)
        payload = self.cache.get(key) if self.cache else None
        raw_ts: list[str] = []
        if isinstance(payload, dict) and isinstance(payload.get("timestamps"), list):
            raw_ts = [str(x) for x in payload.get("timestamps", [])]

        # Normalize + dedupe existing timestamps.
        timestamps: list[str] = []
        seen: set[str] = set()
        for t in raw_ts:
            dt = self._parse_event_timestamp(t)
            iso = dt.isoformat(timespec="seconds")
            if iso not in seen:
                seen.add(iso)
                timestamps.append(iso)

        # Add current timestamp (idempotent) and prune.
        current_iso = now.isoformat(timespec="seconds")
        if current_iso not in seen:
            seen.add(current_iso)
            timestamps.append(current_iso)
        pruned: list[str] = []
        pruned_seen: set[str] = set()
        for t in timestamps:
            dt = self._parse_event_timestamp(t)
            if dt >= cutoff:
                iso = dt.isoformat(timespec="seconds")
                if iso not in pruned_seen:
                    pruned_seen.add(iso)
                    pruned.append(iso)

        # Keep a long TTL so the 30-day window works across restarts.
        if self.cache:
            self.cache.set(
                key,
                {"user_id": user_id, "timestamps": pruned, "window_days": 30},
                ttl=86400 * 120,
            )

    def clear_caches(self) -> None:
        """Clear the SQLite cache."""
        if self.cache:
            self.cache.clear()
        self._data_signature = None
    
    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        if self.cache:
            return self.cache.get_stats()
        return {"cache_type": "disabled"}

    def _compute_data_signature(self) -> Optional[Tuple[float, ...]]:
        """Best-effort invalidation hook for local JSON config.

        This is mainly used to notice policy file changes.
        """

        if self._data_dir is None:
            return None

        files = [self._data_dir / "policy_db.json"]
        sig: list[float] = []
        for p in files:
            try:
                sig.append(p.stat().st_mtime)
            except Exception:
                # If the file can't be stat'ed, ignore it; caching still works.
                sig.append(-1.0)
        return tuple(sig)

    def _invalidate_caches_if_data_changed(self) -> None:
        """Invalidate caches if underlying data files have changed."""
        if not self.enable_caching:
            return
        sig = self._compute_data_signature()
        if sig is None:
            return
        if self._data_signature is None:
            self._data_signature = sig
            return
        if sig != self._data_signature:
            self._print("[Cache] Data files changed, invalidating caches")
            self.clear_caches()
            self._data_signature = sig

    def _make_llm_cache_key(self, *, event: Dict[str, Any], context: Dict[str, Any], language: str) -> str:
        """Hash a stable subset of inputs so we can reuse identical analyses."""

        # Keep the key stable and small: only fields that should change the analysis.
        payload = {
            "language": language,
            "event": {
                "event_id": event.get("event_id"),
                "combined_score": event.get("combined_score"),
                "confidence": event.get("confidence"),
                "cold_start": event.get("cold_start"),
                "threat_classification": event.get("threat_classification"),
                "dimension_scores": event.get("dimension_scores"),
                "triggered_rules": event.get("triggered_rules"),
                "user_id": event.get("user_id"),
                "entity_id": event.get("entity_id"),
            },
            "context_summary": {
                "asset": context.get("asset"),
                "user": context.get("user"),
                "policy_thresholds": context.get("policy_thresholds"),
                "incident_history": context.get("incident_history"),
                "rule_explanations": context.get("rule_explanations"),
                "cert_identity": context.get("cert_identity"),
                "cert_telemetry": context.get("cert_telemetry"),
                "cert_baseline": context.get("cert_baseline"),
                "cert_deviations": context.get("cert_deviations"),
            },
            # Bump this if you change the prompt/schema significantly.
            "prompt_version": 2,
        }
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _analyze_contextual_risk_cached(
        self,
        *,
        event: Dict[str, Any],
        context: Dict[str, Any],
        language: str,
    ) -> Dict[str, Any]:
        """Analyze contextual risk with SQLite caching."""
        if not (self.enable_caching and self.enable_llm_cache and self.cache):
            self._last_llm_cache_hit = False
            return self.llm.analyze_contextual_risk(event=event, context=context, language=language)

        cache_key = self._make_llm_cache_key(event=event, context=context, language=language)
        cache_key_full = make_cache_key("llm_analysis", cache_key)
        
        # Try SQLite cache
        cached = self.cache.get(cache_key_full)
        if cached is not None:
            self._last_llm_cache_hit = True
            return cached

        self._last_llm_cache_hit = False
        result = self.llm.analyze_contextual_risk(event=event, context=context, language=language)
        
        # Cache only successful-looking results
        if isinstance(result, dict) and "risk_adjustment" in result:
            self.cache.set(cache_key_full, result)
        
        return result
    
    def _react_gather_context(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Gather context for the LLM.

        Note: for demo simplicity, we gather the full context set every time.
        Tool calls are cached in SQLite, so the second run is typically instant.
        """
        context: Dict[str, Any] = {}

        # For telemetry/logging.
        self._last_tool_cache_hits = 0

        # If JSON files changed during runtime, invalidate caches.
        self._invalidate_caches_if_data_changed()

        # Asset context: fetch *minimal* metadata from CERT `cert_file`.
        # This enrichment is explicitly limited to filename + sensitivity_level + derived data_type
        # and does NOT fetch any `context` column.
        if event.get("entity_id"):
            entity_id = str(event.get("entity_id"))
            try:
                meta = self._call_tool("cert.telemetry.get_file_metadata", {"file_id": entity_id})

                if isinstance(meta, dict) and meta.get("available"):
                    created_by = meta.get("created_by")
                    created_at = meta.get("created_at")
                    if created_by is None:
                        created_by = meta.get("user_id")
                    if created_at is None:
                        created_at = meta.get("last_seen")
                    context["asset"] = {
                        "sensitivity_level": meta.get("sensitivity_level"),
                        "data_type": meta.get("data_type"),
                        "filename": meta.get("filename"),
                        "created_by": created_by,
                        "created_at": created_at,
                        "entity_id": meta.get("entity_id"),
                        "sources": meta.get("sources"),
                    }
            except Exception as e:
                context["asset"] = {
                    "available": False,
                    "reason": f"{type(e).__name__}: {e}",
                }

        # CERT: Identity + telemetry (DB-backed) when configured.
        # These enrich the LLM context without changing the public tool API.
        user_id = event.get("user_id")
        event_ts = event.get("timestamp")
        if user_id and event_ts:
            # Identity (LDAP + psychometrics).
            try:
                context["cert_identity"] = self._call_tool(
                    "cert.identity.get_user_context",
                    {"user_id": str(user_id), "timestamp": str(event_ts)},
                )
            except Exception as e:
                context["cert_identity"] = {"available": False, "reason": f"{type(e).__name__}: {e}"}

            # Telemetry summary (email + file) over a short lookback window.
            try:
                baseline = self._call_tool(
                    "cert.telemetry.get_user_baseline",
                    {"user_id": str(user_id), "as_of_ts": str(event_ts), "lookback_days": 30},
                )
                context["cert_baseline"] = baseline

                # Deviations: compare the last day to the 30-day baseline.
                # Use the same timestamp string format for the CertTools.
                from datetime import datetime, timedelta

                ts = event_ts
                # Handle both `YYYY-MM-DD HH:MM:SS` and ISO `YYYY-MM-DDTHH:MM:SS`.
                t = datetime.fromisoformat(str(ts).replace("Z", "+00:00").replace(" ", "T"))
                start = t - timedelta(days=1)

                start_s = start.isoformat(timespec="seconds")
                end_s = t.isoformat(timespec="seconds")

                context["cert_telemetry"] = self._call_tool(
                    "cert.telemetry.get_user_summary",
                    {"user_id": str(user_id), "start_ts": start_s, "end_ts": end_s},
                )

                context["cert_deviations"] = self._call_tool(
                    "cert.telemetry.get_deviations",
                    {"user_id": str(user_id), "start_ts": start_s, "end_ts": end_s, "baseline": baseline},
                )
            except Exception as e:
                context.setdefault("cert_telemetry", {"available": False, "reason": f"{type(e).__name__}: {e}"})
                context.setdefault("cert_baseline", {"available": False, "reason": f"{type(e).__name__}: {e}"})
                context.setdefault("cert_deviations", {"available": False, "reason": f"{type(e).__name__}: {e}"})
        
        # User trust score is not available in your current Supabase schema.
        # We rely on CERT identity context instead (ldap_users + cert_psychometrics).
        
        # Get policy thresholds (prefer CERT policy tool if available)
        context["policy_thresholds"] = self._call_tool(
            "local_policy.get_thresholds",
            {},
        )
        
        # Recent incidents are derived from this agent's cached past ESCALATE/BLOCK outcomes.
        if not event.get("cold_start") and user_id and self.enable_caching and self.cache:
            key = make_cache_key("recent_incidents", str(user_id))
            payload = self.cache.get(key) or {}
            timestamps = payload.get("timestamps") if isinstance(payload, dict) else None
            # Exclude the *current* event timestamp so repeated processing of the same event
            # doesn't change the context (and therefore doesn't bust the LLM cache key).
            current_dt = self._parse_event_timestamp(event_ts)
            filtered: list[str] = []
            seen: set[str] = set()
            if isinstance(timestamps, list):
                for t in timestamps:
                    dt = self._parse_event_timestamp(t)
                    if dt == current_dt:
                        continue
                    iso = dt.isoformat(timespec="seconds")
                    if iso not in seen:
                        seen.add(iso)
                        filtered.append(iso)
            context["incident_history"] = {
                "available": True,
                "source": "decision_agent_cache",
                "user_id": str(user_id),
                "incidents": filtered,
            }
        
        # Get rule explanations for triggered rules
        triggered_rules = event.get("triggered_rules", [])
        if triggered_rules:
            # Prefer CERT rule library tool (supports batch explain).
            context["rule_explanations"] = self._call_tool(
                "cert.rule_library.explain",
                {"rule_ids": list(triggered_rules[:10])},
            )
        
        return context


_THREAD_LOCAL = threading.local()


def _get_cli_mcp_settings() -> Tuple[str, float]:
    """Resolve MCP stdio server settings captured from CLI."""
    mcp_server = getattr(demo_decision_agent, "_mcp_server", f'"{sys.executable}" mcp_cert_server.py')
    mcp_timeout = getattr(demo_decision_agent, "_mcp_timeout_sec", 30.0)
    return str(mcp_server), float(mcp_timeout)


def _get_thread_local_agent(*, data_dir: Path, verbose: bool) -> DecisionAgent:
    """Get a per-thread DecisionAgent for parallel batch runs.

    This avoids shared mutable caches across threads and reduces init overhead
    when the executor reuses worker threads.
    """

    slot = "agent_verbose" if verbose else "agent_quiet"
    agent: Optional[DecisionAgent] = getattr(_THREAD_LOCAL, slot, None)
    if agent is not None:
        return agent

    mcp_server, mcp_timeout = _get_cli_mcp_settings()

    # Tools are always called over MCP; client does NOT require DB env vars.
    llm = LLMReasoner(LLMConfig())
    agent = DecisionAgent(
        llm,
        data_dir=data_dir,
        verbose=verbose,
        mcp_server=mcp_server,
        mcp_timeout_sec=mcp_timeout,
    )
    setattr(_THREAD_LOCAL, slot, agent)
    return agent


def _render_decision_output(*, decision: Dict[str, Any]) -> None:
    """Print the decision output block (used for both sequential and parallel runs)."""

    print("\n\n=== Decision Output (to Team 4) ===")
    print(f"Event ID: {decision['event_id']}")
    print(f"Base Score: {decision['base_score']:.2f} (from Team 2)")
    print(f"Adjustment: {decision['risk_adjustment']:+.2f}")
    print(f"Adjusted Risk: {decision['adjusted_risk_score']:.2f}")
    print(f"Risk Level: {decision['risk_level']}")
    print(f"Decision: {decision['decision']}")
    print(f"Recommended Action: {decision['recommended_action']}")

    print("\n=== Contextual Analysis ===")
    print("Base Score Analysis:")
    print(f"  {decision['base_score_analysis']}")

    print("\nRisk Factors (+):")
    for factor in decision["risk_factors"]:
        print(f"  • {factor}")

    print("\nMitigating Factors (-):")
    for factor in decision["mitigating_factors"]:
        print(f"  • {factor}")

    print("\nAdjustment Reasoning:")
    print(f"  {decision['adjustment_reasoning']}")

    print("\nDecision Reasoning:")
    print(f"  {decision['decision_reasoning']}")

    print("\n=== Context Summary ===")
    ctx = decision["context_summary"]
    print(f"Asset Sensitivity: {ctx['asset_sensitivity']}")
    print(f"Asset Data Type: {ctx['asset_data_type']}")
    print(f"Recent Incidents: {ctx['recent_incidents']}")
    print(f"Triggered Rules: {ctx['triggered_rules_count']}")

    print(f"\nConfidence: {decision['confidence']}")


def _run_single_event(
    *,
    event: Dict[str, Any],
    idx: int,
    data_dir: Path,
    parallel_mode: bool,
) -> Dict[str, Any]:
    """Run one event analysis and return decision + metadata.

    In parallel mode the agent runs silently to avoid interleaved output.
    """
    try:
        agent = _get_thread_local_agent(data_dir=data_dir, verbose=not parallel_mode)
        decision = agent.decide(event)

        return {
            "ok": True,
            "idx": idx,
            "event_id": event.get("event_id"),
            "decision": decision,
        }
    except Exception as e:
        return {
            "ok": False,
            "idx": idx,
            "event_id": event.get("event_id"),
            "error": f"{type(e).__name__}: {e}",
            "traceback": traceback.format_exc().rstrip(),
        }


def demo_decision_agent(event_indices: Any = 0):
    """Demo the Decision Agent on one or more sample events.

    Args:
        event_indices: int or list[int]. When a list is provided, each index is analyzed in order.
    """

    # Load sample events (simulating Team 2's output)
    events_path = Path("local_data/sample_anomaly_events.json")
    with open(events_path) as f:
        raw = json.load(f)
        events = raw.get("events", raw)

    # Resolve indices:
    # - If --event-index is provided (int or list[int]) -> use it
    # - If not provided and --parallel > 1 -> process the first N events (N = --parallel)
    # - If not provided and --parallel == 1 -> default to event 0
    parallel = getattr(demo_decision_agent, "_parallel", 1)
    parallel = int(parallel) if parallel is not None else 1
    parallel = max(1, parallel)

    if event_indices is None:
        if parallel > 1:
            indices = list(range(min(parallel, len(events))))
        else:
            indices = [0]
    elif isinstance(event_indices, int):
        indices = [event_indices]
    else:
        indices = list(event_indices)
    
    # Initialize LLM early to fail fast before starting threads.
    try:
        _ = LLMReasoner(LLMConfig())
    except Exception as e:
        print(f"❌ LLM not available: {e}")
        print("Decision Agent requires LLM. Exiting.")
        return None

    # Data dir for local files (policy thresholds).
    data_dir = Path("local_data")

    # Validate indices
    validated_indices: list[int] = []
    for idx in indices:
        if not isinstance(idx, int):
            raise ValueError(f"event index must be int, got: {type(idx)}")
        if idx < 0 or idx >= len(events):
            raise IndexError(f"event-index {idx} out of range (0..{len(events)-1})")
        validated_indices.append(idx)

    # Sequential-by-default. Parallel mode is enabled only when requested via CLI.
    parallel_mode = parallel > 1 and len(validated_indices) > 1

    results: list[Dict[str, Any]] = []
    if not parallel_mode:
        for idx in validated_indices:
            event = events[idx]
            print("=== Decision Agent Demo ===")
            print("Simulating input from Team 2 (Pattern Agent)")
            print(f"Event index: {idx}")
            print(f"Event: {event.get('event_id')}")
            print(f"User: {event.get('user_id')}")
            print(f"Asset: {event.get('entity_id')}")

            res = _run_single_event(
                event=event,
                idx=idx,
                data_dir=data_dir,
                parallel_mode=False,
            )
            results.append(res)

            if res.get("ok"):
                _render_decision_output(decision=res["decision"])
            else:
                print("\n❌ Error processing event")
                print(f"  {res.get('error')}")
            if idx != validated_indices[-1]:
                print("\n" + "=" * 80 + "\n")
    else:
        print(f"[Batch] Processing {len(validated_indices)} event(s) with parallel={parallel}")
        with ThreadPoolExecutor(max_workers=parallel) as ex:
            future_to_idx = {
                ex.submit(
                    _run_single_event,
                    event=events[idx],
                    idx=idx,
                    data_dir=data_dir,
                    parallel_mode=True,
                ): idx
                for idx in validated_indices
            }
            completed: Dict[int, Dict[str, Any]] = {}
            for fut in as_completed(future_to_idx):
                res = fut.result()
                completed[int(res["idx"])] = res

        # Print outputs in the same order as requested (non-interleaved).
        for idx in validated_indices:
            res = completed[idx]
            event = events[idx]
            print("=== Decision Agent Demo ===")
            print("Simulating input from Team 2 (Pattern Agent)")
            print(f"Event index: {idx}")
            print(f"Event: {event.get('event_id')}")
            print(f"User: {event.get('user_id')}")
            print(f"Asset: {event.get('entity_id')}")

            if res.get("ok"):
                print("\n=== Decision Agent: Contextual Risk Analysis ===\n")
                print(f"Event ID: {event.get('event_id')}")
                print(f"Base Score (from Team 2): {event.get('combined_score')}")
                print(f"Threat Classification: {event.get('threat_classification')}")
                print("\n[Batch] (parallel mode) Per-step tool/LLM logs suppressed")
                _render_decision_output(decision=res["decision"])
            else:
                print("\n❌ Error processing event")
                print(f"  {res.get('error')}")
                tb = res.get("traceback")
                if tb:
                    print("\nTraceback:")
                    print(tb)

            if idx != validated_indices[-1]:
                print("\n" + "=" * 80 + "\n")
            results.append(res)

    # Summary (errors are reported but do not stop processing)
    errors = [r for r in results if not r.get("ok")]
    if errors:
        print("\n[Batch] Completed with errors:")
        for r in errors:
            print(f"  - event-index {r.get('idx')}: {r.get('error')}")

    return results[0] if len(results) == 1 else results


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Decision Agent Demo")
    parser.add_argument(
        "--event-index",
        type=int,
        action="append",
        help="Event index to test (can be provided multiple times)",
    )
    parser.add_argument(
        "--parallel",
        type=int,
        default=1,
        help="Number of events to process in parallel when multiple --event-index are provided",
    )
    parser.add_argument(
        "--mcp-server",
        default=f'"{sys.executable}" mcp_cert_server.py',
        help="Command line used to start the MCP server (stdio)",
    )
    parser.add_argument(
        "--mcp-timeout-sec",
        type=float,
        default=30.0,
        help="Timeout (seconds) for MCP tool calls",
    )
    parser.add_argument(
        "--cleanup-cache",
        action="store_true",
        help="Clean up expired cache entries and exit",
    )
    parser.add_argument(
        "--clear-cache",
        action="store_true",
        help="Clear all cache entries and exit",
    )
    parser.add_argument(
        "--cache-stats",
        action="store_true",
        help="Show cache statistics and exit",
    )
    args = parser.parse_args()

    # Handle cache management commands
    if args.cleanup_cache or args.clear_cache or args.cache_stats:
        cache = CacheManager("decision_agent_cache.db")
        
        if args.cleanup_cache:
            removed = cache.cleanup_expired()
            print(f"[Cache] Removed {removed} expired entries")
        
        if args.clear_cache:
            cache.clear()
            print("[Cache] Cleared all cache entries")
        
        if args.cache_stats:
            stats = cache.get_stats()
            print("[Cache] Statistics:")
            print(json.dumps(stats, indent=2))
        
        cache.close()
        exit(0)

    # Store on the function to avoid changing its public signature.
    demo_decision_agent._parallel = args.parallel
    demo_decision_agent._mcp_server = args.mcp_server
    demo_decision_agent._mcp_timeout_sec = args.mcp_timeout_sec
    demo_decision_agent(args.event_index)
