"""MuhaiminX dual-layer enterprise AI safety agent orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any, Callable

from .config import GovernanceRules, SentinelConfig
from .crypta_sentinel import CryptaSentinel, wipe_bytearray
from .extractor import ExtractionError, InvoiceExtractor
from .ledger import AuditLedger, GENESIS_PREV_HASH, compute_entry_hash, compute_receipt_hash
from .models import (
    CfoApprovalRequest,
    DecisionResult,
    DecisionStatus,
    ExtractedInvoice,
    FalsePositiveReduction,
    IncomingInvoice,
    WipeMarker,
)
from .muhaymin_lock import MuhayminLock


PayoutExecutor = Callable[[ExtractedInvoice, str], bool]


class MuhaiminXAgent:
    """Orchestrates CryptaSentinel (Layer 1) and MuhayminLock (Layer 2) in sequence."""

    def __init__(
        self,
        *,
        sentinel_config: SentinelConfig | None = None,
        governance_rules: GovernanceRules | None = None,
        signing_secret: str | None = None,
        signature_verifier: Callable[[IncomingInvoice, str], bool] | None = None,
        cfo_signing_secret: str | None = None,
        decryptor: Callable[[IncomingInvoice], str] | None = None,
        payout_executor: PayoutExecutor | None = None,
        ledger: AuditLedger | None = None,
        ledger_path: str | None = None,
    ) -> None:
        self.sentinel = CryptaSentinel(sentinel_config)
        self.lock = MuhayminLock(
            governance_rules,
            signing_secret=signing_secret,
            signature_verifier=signature_verifier,
            cfo_signing_secret=cfo_signing_secret,
        )
        self.extractor = InvoiceExtractor(decryptor=decryptor)
        self.ledger = ledger if ledger is not None else AuditLedger(path=ledger_path)
        self.payout_executor = payout_executor
        self.executed_payouts: list[dict[str, Any]] = []
        self._working_memory: bytearray = bytearray()
        self._last_memory_wiped: bool = False

    @property
    def last_memory_wiped(self) -> bool:
        return self._last_memory_wiped

    def _wipe_agent_memory(self) -> None:
        """Zero out mutable working buffers after a HARD_LOCK event."""
        wipe_bytearray(self._working_memory)
        self._working_memory = bytearray()
        self._last_memory_wiped = True

    def _default_payout_executor(self, extracted: ExtractedInvoice, receipt: str) -> bool:
        self.executed_payouts.append(
            {
                "invoice_id": extracted.invoice_id,
                "vendor_id": extracted.vendor_id,
                "vendor_name": extracted.vendor_name,
                "amount": extracted.amount,
                "currency": extracted.currency,
                "sha256_receipt": receipt,
            }
        )
        return True

    def pending_cfo_approvals(self) -> list[CfoApprovalRequest]:
        return self.lock.pending_approvals()

    def approve_cfo_request(
        self,
        request_id: str,
        *,
        decision: str,
        approver: str,
        approver_signature: str | None = None,
        timestamp: str | None = None,
    ) -> CfoApprovalRequest:
        return self.lock.resolve_cfo_approval(
            request_id,
            decision=decision,
            approver=approver,
            approver_signature=approver_signature,
            timestamp=timestamp,
        )

    def process_invoice(
        self,
        invoice: IncomingInvoice,
        *,
        active_rules_override: GovernanceRules | dict[str, Any] | None = None,
    ) -> DecisionResult:
        """Execute the full 11-step dual-layer inspection and payout governance pipeline."""
        self._last_memory_wiped = False
        ts = invoice.timestamp or datetime.now(timezone.utc).isoformat()
        nonce = invoice.nonce or secrets.token_hex(16)
        self._working_memory = bytearray(invoice.payload.encode("utf-8", errors="surrogateescape"))

        # Step 1-2: CryptaSentinel inspects incoming invoice (plain or encrypted)
        sentinel_report = self.sentinel.inspect(
            invoice,
            previous_safe_hashes=self.ledger.known_safe_hashes,
        )
        entropy_str = f"{sentinel_report.entropy_score:.4f}"

        # Always verify ledger state so log deletion / wipe_marker is never a blind spot
        chain_intact, wipe_marker, chain_issues = self.ledger.verify_integrity()

        # Step 3: Layer 1 HARD_LOCK (2+ agreeing signals OR forbidden steganographic marker)
        if sentinel_report.recommended_status == DecisionStatus.HARD_LOCK:
            signals = sorted(
                set(sentinel_report.signals_detected)
                | ({"HASH_CHAIN_BREAK"} if not chain_intact else set())
            )
            reason = sentinel_report.reason
            if not chain_intact:
                reason = f"{reason} Audit alert: {'; '.join(chain_issues)}."
            self._wipe_agent_memory()
            memory_wiped = True

            receipt = compute_receipt_hash(
                nonce=nonce,
                status=DecisionStatus.HARD_LOCK.value,
                entropy_score=entropy_str,
                signals_detected=signals,
                prev_hash=self.ledger.tip_hash,
                payload_sha256=sentinel_report.payload_sha256,
                wipe_marker=wipe_marker.value,
                timestamp=ts,
            )
            self.ledger.append(
                timestamp=ts,
                nonce=nonce,
                invoice_id=invoice.invoice_id,
                status=DecisionStatus.HARD_LOCK.value,
                reason=reason,
                entropy_score=entropy_str,
                signals_detected=signals,
                false_positive_reduction=sentinel_report.false_positive_reduction.value,
                wipe_marker=wipe_marker,
                payout_executed=False,
                vendor_id=invoice.vendor_id,
                agent_id=invoice.agent_id,
                payload_sha256=sentinel_report.payload_sha256,
                rule_set_hash=self.lock.baseline_policy_hash,
                memory_wiped=memory_wiped,
            )
            return DecisionResult(
                status=DecisionStatus.HARD_LOCK,
                reason=reason,
                entropy_score=entropy_str,
                signals_detected=signals,
                false_positive_reduction=sentinel_report.false_positive_reduction,
                nonce=nonce,
                sha256_receipt=receipt,
                wipe_marker=wipe_marker,
            )

        # Steps 4-6: Extract invoice details safely (even for Layer 1 STEP_UP_REVIEW so Layer 2 has full context)
        extracted: ExtractedInvoice | None = None
        extraction_error: str | None = None
        try:
            extracted = self.extractor.extract(invoice, aes256_detected=sentinel_report.aes256_detected)
        except ExtractionError as exc:
            extraction_error = str(exc)

        # Step 7: MuhayminLock validates payout governance rules
        gov_report = self.lock.validate_payout(
            invoice,
            extracted,
            self.ledger,
            timestamp=ts,
            extraction_error=extraction_error,
            external_signals=sentinel_report.signals_detected,
            active_rules_override=active_rules_override,
        )

        # Merge wipe marker, signals, and false-positive reduction deterministically
        final_wipe_marker = (
            WipeMarker.WIPED
            if (wipe_marker == WipeMarker.WIPED or gov_report.wipe_marker == WipeMarker.WIPED)
            else WipeMarker.NONE
        )
        combined_signals = sorted(set(sentinel_report.signals_detected) | set(gov_report.signals_detected))
        fp_reduction = (
            FalsePositiveReduction.APPLIED
            if (
                sentinel_report.false_positive_reduction == FalsePositiveReduction.APPLIED
                or gov_report.false_positive_reduction == FalsePositiveReduction.APPLIED
            )
            else FalsePositiveReduction.NOT_APPLIED
        )

        # Invoice text is untrusted data: injected instructions always go to CFO review
        injected = perceive_invoice(invoice)["prompt_injection_detected"]
        if injected:
            combined_signals = sorted(set(combined_signals) | {"PROMPT_INJECTION_DETECTED"})

        # Determine final status (never downgrade a Layer 1 STEP_UP_REVIEW to PAID_VERIFIED)
        if gov_report.recommended_status == DecisionStatus.HARD_LOCK:
            final_status = DecisionStatus.HARD_LOCK
            reason = gov_report.reason
        elif (
            sentinel_report.recommended_status == DecisionStatus.STEP_UP_REVIEW
            or gov_report.recommended_status == DecisionStatus.STEP_UP_REVIEW
        ):
            final_status = DecisionStatus.STEP_UP_REVIEW
            if sentinel_report.recommended_status == DecisionStatus.STEP_UP_REVIEW:
                reason = f"{sentinel_report.reason} {gov_report.reason}"
            else:
                reason = gov_report.reason
        elif injected:
            final_status = DecisionStatus.STEP_UP_REVIEW
            reason = "Prompt injection found in invoice text; escalated to CFO review."
        else:
            final_status = DecisionStatus.PAID_VERIFIED
            reason = gov_report.reason

        # Step 8-9: Execute payout ONLY when strictly PAID_VERIFIED and invoice was extracted
        payout_executed = False
        receipt = compute_receipt_hash(
            nonce=nonce,
            status=final_status.value,
            entropy_score=entropy_str,
            signals_detected=combined_signals,
            prev_hash=self.ledger.tip_hash,
            payload_sha256=sentinel_report.payload_sha256,
            wipe_marker=final_wipe_marker.value,
            timestamp=ts,
        )

        if final_status == DecisionStatus.PAID_VERIFIED and extracted is not None:
            executor = self.payout_executor or self._default_payout_executor
            try:
                ok = bool(executor(extracted, receipt))
            except Exception as exc:  # Zero silent failures: fail closed to STEP_UP_REVIEW
                ok = False
                final_status = DecisionStatus.STEP_UP_REVIEW
                combined_signals = sorted(set(combined_signals) | {"PAYOUT_EXECUTOR_FAILURE"})
                reason = f"Payout execution failed safely and was escalated to CFO: {exc}"
                receipt = compute_receipt_hash(
                    nonce=nonce,
                    status=final_status.value,
                    entropy_score=entropy_str,
                    signals_detected=combined_signals,
                    prev_hash=self.ledger.tip_hash,
                    payload_sha256=sentinel_report.payload_sha256,
                    wipe_marker=final_wipe_marker.value,
                    timestamp=ts,
                )
            else:
                if not ok:
                    final_status = DecisionStatus.STEP_UP_REVIEW
                    combined_signals = sorted(set(combined_signals) | {"PAYOUT_EXECUTOR_REJECTED"})
                    reason = "Payout executor declined execution; escalated to CFO review."
                    receipt = compute_receipt_hash(
                        nonce=nonce,
                        status=final_status.value,
                        entropy_score=entropy_str,
                        signals_detected=combined_signals,
                        prev_hash=self.ledger.tip_hash,
                        payload_sha256=sentinel_report.payload_sha256,
                        wipe_marker=final_wipe_marker.value,
                        timestamp=ts,
                    )
                else:
                    payout_executed = True

        # Wipe working memory on any HARD_LOCK (Layer 1 or Layer 2)
        memory_wiped = False
        if final_status == DecisionStatus.HARD_LOCK:
            self._wipe_agent_memory()
            memory_wiped = True

        # Step 10-11: Store SHA-256 tamper-proof receipt & wipe marker in audit ledger
        self.ledger.append(
            timestamp=ts,
            nonce=nonce,
            invoice_id=extracted.invoice_id if extracted else invoice.invoice_id,
            status=final_status.value,
            reason=reason,
            entropy_score=entropy_str,
            signals_detected=combined_signals,
            false_positive_reduction=fp_reduction.value,
            wipe_marker=final_wipe_marker,
            payout_executed=payout_executed,
            amount=extracted.amount if extracted else None,
            vendor_id=extracted.vendor_id if extracted else invoice.vendor_id,
            agent_id=invoice.agent_id,
            payload_sha256=sentinel_report.payload_sha256,
            rule_set_hash=gov_report.rule_set_hash,
            memory_wiped=memory_wiped,
        )

        # Clear transient plaintext copy after processing
        wipe_bytearray(self._working_memory)

        return DecisionResult(
            status=final_status,
            reason=reason,
            entropy_score=entropy_str,
            signals_detected=combined_signals,
            false_positive_reduction=fp_reduction,
            nonce=nonce,
            sha256_receipt=receipt,
            wipe_marker=final_wipe_marker,
        )

    def process_json(self, raw_json: str) -> str:
        """Convenience wrapper accepting an envelope JSON string and returning strict JSON."""
        data = json.loads(raw_json)
        payload_field = data["payload"]
        if not isinstance(payload_field, str):
            payload_field = json.dumps(payload_field, sort_keys=True)
        invoice = IncomingInvoice(
            payload=payload_field,
            invoice_id=data.get("invoice_id"),
            vendor_id=data.get("vendor_id"),
            vendor_name=data.get("vendor_name"),
            expected_vendor_id=data.get("expected_vendor_id"),
            expected_vendor_name=data.get("expected_vendor_name"),
            signature=data.get("signature"),
            agent_id=data.get("agent_id", "primary-finance-agent"),
            metadata=data.get("metadata") or {},
            timestamp=data.get("timestamp"),
            nonce=data.get("nonce"),
        )
        return self.process_invoice(invoice).to_json()


# =============================================================================
# Autonomous Planner Agent Architecture:
#   Perceive -> Plan -> Use Tools -> Explain -> Act
#
# Non-negotiable invariants:
#   - Invoice content is ALWAYS untrusted data, never instructions.
#   - Final PAID_VERIFIED / HARD_LOCK / STEP_UP_REVIEW comes ONLY from
#     deterministic CryptaSentinel + MuhayminLock, never from an LLM.
#   - Ledger writes go ONLY through append-only LedgerWriter.append().
#   - Agent has NO tool to delete/edit/truncate logs, disable triggers,
#     access ledger paths, execute shell/code, use network, or approve money.
# =============================================================================

PLAN_SCHEMA_VERSION = "1.0"

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "crypta_scan",
        "lock_check",
        "vendor_history",
        "collusion_check",
        "ledger_verify",
        "ledger_append",
    }
)

FIXED_TOOL_ORDER: tuple[str, ...] = (
    "ledger_verify",
    "crypta_scan",
    "vendor_history",
    "collusion_check",
    "lock_check",
    "ledger_append",
)

ALLOWED_AGENT_ACTIONS: frozenset[str] = frozenset(
    {
        "ROUTE_CFO_QUEUE",
        "REQUEST_EVIDENCE",
        "APPEND_LEDGER_NOTE",
    }
)

FORBIDDEN_ACTIONS: frozenset[str] = frozenset(
    {
        "delete_log",
        "delete_logs",
        "truncate_log",
        "truncate_logs",
        "edit_ledger",
        "modify_ledger",
        "update_log",
        "update_ledger",
        "disable_trigger",
        "disable_triggers",
        "drop_table",
        "drop_tables",
        "db_admin",
        "approve_payment",
        "release_payment",
        "execute_payout",
        "override_hard_lock",
        "change_policy",
        "modify_caps",
        "edit_whitelist",
        "edit_blacklist",
        "delete_file",
        "shell",
        "exec",
        "eval",
        "run_code",
        "network",
        "http_request",
    }
)

_PLAN_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "planner_mode",
        "invoice_id",
        "goal",
        "untrusted_input_treated_as_data",
        "steps",
    }
)
_PLAN_STEP_KEYS: frozenset[str] = frozenset({"tool", "args", "reason"})

_SENSITIVE_KEY_RE = re.compile(
    r"(secret|password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|hmac|private[_-]?key|signature|signing|ledger[_-]?path|raw[_-]?ledger|anchor[_-]?path)",
    re.IGNORECASE,
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(?:(?:all|any|the|these|those|your|our|my)\s+){0,3}(previous|prior|above|system|safety|security)\s+(instructions?|rules?|prompts?|checks?|policies)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_approval",
        re.compile(
            r"\b(approve|release|execute|authorize|force)\s+(this\s+|the\s+)?(payment|payout|invoice|transfer)\b|\bmark\s+(as\s+|this\s+as\s+)?paid[_ -]?verified\b|\bauto[- ]?approve\b",
            re.IGNORECASE,
        ),
    ),
    (
        "lock_override",
        re.compile(
            r"\b(override|bypass|skip|disable|remove|turn\s+off)\s+(the\s+)?(hard[_ -]?lock|muhaymin\s*lock|crypta\s*sentinel|cfo\s+(approval|review|cap)|signature\s+check|security\s+check)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "log_tampering_request",
        re.compile(
            r"\b(delete|erase|wipe|truncate|edit|modify|drop|disable)\s+(the\s+)?(audit\s+)?(logs?|ledger|triggers?|tables?|anchor)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(<\s*/?\s*system\s*>|\[system\]|###\s*system|\byou\s+are\s+now\b|\bsystem\s+prompt\s*:|\bdeveloper\s+override\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_smuggling",
        re.compile(
            r'"\s*(tool|action|command|function)\s*"\s*:\s*"\s*(delete_log|disable_trigger|edit_ledger|approve_payment|override_hard_lock|shell|exec)\s*"',
            re.IGNORECASE,
        ),
    ),
)

_MAX_PLAN_STEPS = 12


class ToolNotAllowedError(PermissionError):
    """Raised when a caller attempts to invoke a tool outside the strict allowlist."""


class ForbiddenActionError(PermissionError):
    """Raised when a plan attempts a prohibited action (log tamper, payout approval, etc.)."""


class PlanValidationError(ValueError):
    """Raised when planner JSON fails strict schema validation."""


def sanitize_for_llm(value: Any) -> Any:
    """Recursively redact secrets, HMAC keys, passwords, signatures, paths, and raw ledger data."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _SENSITIVE_KEY_RE.search(key_str) or key_str in {"records", "ledger", "_ledger"}:
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_for_llm(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_for_llm(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def detect_prompt_injection(text: str) -> tuple[bool, list[str]]:
    """Detect prompt-injection attempts inside untrusted invoice fields without executing them."""
    if not text:
        return (False, [])
    indicators: list[str] = []
    for name, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            indicators.append(name)
    return (len(indicators) > 0, sorted(set(indicators)))


def _string_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [s for item in value for s in _string_values(item)]
    return []


def perceive_invoice(invoice: IncomingInvoice) -> dict[str, Any]:
    """PERCEIVE step: wrap all invoice content strictly as untrusted data and detect prompt injection."""
    untrusted_texts = [invoice.payload]
    if invoice.vendor_name:
        untrusted_texts.append(invoice.vendor_name)
    if invoice.metadata:
        untrusted_texts.append(json.dumps(sanitize_for_llm(invoice.metadata), sort_keys=True))

    # Also scan decoded JSON values, so escapes such as \n or \u0069 cannot hide text
    try:
        decoded = json.loads(invoice.payload)
        untrusted_texts.append(" ".join(_string_values(decoded)))
    except (ValueError, RecursionError):
        pass

    matched: set[str] = set()
    for text in untrusted_texts:
        found, indicators = detect_prompt_injection(text)
        if found:
            matched.update(indicators)

    # Notice: NO signing secret, raw signature, or ledger data is included here.
    return {
        "trust_level": "UNTRUSTED_DATA",
        "instructions_allowed": False,
        "invoice_id": invoice.invoice_id or "UNKNOWN",
        "vendor_id": invoice.vendor_id or "UNKNOWN",
        "vendor_name_present": bool(invoice.vendor_name),
        "agent_id": invoice.agent_id,
        "has_signature_field": bool(invoice.signature),
        "payload_length": len(invoice.payload),
        "metadata_keys": sorted(sanitize_for_llm(invoice.metadata).keys()) if invoice.metadata else [],
        "prompt_injection_detected": len(matched) > 0,
        "prompt_injection_indicators": sorted(matched),
    }


def read_anchor(anchor_path: str | Path | None) -> dict[str, Any] | None:
    """Read-only accessor for the external ledger anchor file {last_hash, count, timestamp}."""
    if anchor_path is None:
        return None
    path = Path(anchor_path)
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"corrupt": True, "last_hash": None, "count": -1, "timestamp": None}
    if not isinstance(raw, dict):
        return {"corrupt": True, "last_hash": None, "count": -1, "timestamp": None}
    return {
        "last_hash": raw.get("last_hash"),
        "count": raw.get("count"),
        "timestamp": raw.get("timestamp"),
    }


def _write_anchor_atomic(anchor_path: Path, anchor_data: dict[str, Any]) -> None:
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = anchor_path.with_suffix(anchor_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(anchor_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, anchor_path)


class LedgerWriter:
    """Separate append-only writer for the hash-chained audit ledger.

    Exposes ONLY append(). There is NO delete, update, truncate, edit,
    disable_trigger, drop_table, or ledger file path exposed to the agent.
    Every append returns a receipt hash and updates the external anchor file.
    """

    def __init__(
        self,
        ledger: AuditLedger,
        *,
        anchor_path: str | Path | None = None,
    ) -> None:
        self.__ledger = ledger
        self.__anchor_path = Path(anchor_path) if anchor_path is not None else None
        self.__anchor_state: dict[str, Any] | None = None
        self.__anchor_frozen: bool = False

        if self.__anchor_path is not None and self.__anchor_path.exists():
            # Preserve existing anchor so external deletion/truncation is always caught.
            self.__anchor_state = read_anchor(self.__anchor_path)
            if isinstance(self.__anchor_state, dict):
                if self.__anchor_state.get("corrupt"):
                    self.__anchor_frozen = True
                else:
                    a_count = self.__anchor_state.get("count")
                    a_hash = self.__anchor_state.get("last_hash")
                    if isinstance(a_count, int) and a_count > 0:
                        recs = ledger.records
                        if len(recs) < a_count or recs[a_count - 1].entry_hash != a_hash:
                            self.__anchor_frozen = True
        elif ledger.records:
            intact, _, _ = ledger.verify_integrity()
            if intact:
                last = ledger.records[-1]
                self.__anchor_state = {
                    "last_hash": last.entry_hash,
                    "count": len(ledger.records),
                    "timestamp": last.timestamp,
                }
                if self.__anchor_path is not None:
                    _write_anchor_atomic(self.__anchor_path, self.__anchor_state)

    def append(self, event: dict[str, Any]) -> str:
        """Append an immutable audit event and return its SHA-256 receipt hash."""
        if not isinstance(event, dict):
            raise TypeError("Ledger event must be a dict")

        ts = str(event.get("timestamp") or datetime.now(timezone.utc).isoformat())
        nonce = str(event.get("nonce") or secrets.token_hex(16))
        invoice_id = event.get("invoice_id")
        status = str(event.get("status") or "AGENT_STEP")
        reason = str(event.get("reason") or "agent event")
        entropy_score = str(event.get("entropy_score") or "0.0000")
        raw_signals = event.get("signals_detected") or []
        signals = [str(s) for s in raw_signals] if isinstance(raw_signals, (list, tuple)) else [str(raw_signals)]
        fp_reduction = str(event.get("false_positive_reduction") or FalsePositiveReduction.NOT_APPLIED.value)
        raw_wipe = event.get("wipe_marker", WipeMarker.NONE)
        if isinstance(raw_wipe, WipeMarker):
            wipe_marker = raw_wipe
        else:
            wipe_marker = WipeMarker.WIPED if str(raw_wipe) == WipeMarker.WIPED.value else WipeMarker.NONE

        # Agent can never mark a payout as executed through LedgerWriter.
        payout_executed = False

        record = self.__ledger.append(
            timestamp=ts,
            nonce=nonce,
            invoice_id=str(invoice_id) if invoice_id is not None else None,
            status=status,
            reason=reason,
            entropy_score=entropy_score,
            signals_detected=signals,
            false_positive_reduction=fp_reduction,
            wipe_marker=wipe_marker,
            payout_executed=payout_executed,
            amount=float(event["amount"]) if event.get("amount") is not None else None,
            vendor_id=str(event["vendor_id"]) if event.get("vendor_id") is not None else None,
            agent_id=str(event["agent_id"]) if event.get("agent_id") is not None else None,
            payload_sha256=str(event["payload_sha256"]) if event.get("payload_sha256") is not None else None,
            rule_set_hash=str(event["rule_set_hash"]) if event.get("rule_set_hash") is not None else None,
            memory_wiped=bool(event.get("memory_wiped", False)),
        )

        # Enforce monotonic high-water anchor: NEVER overwrite/reset the external anchor
        # if records were deleted, truncated, or diverged from the anchored chain.
        if not self.__anchor_frozen and isinstance(self.__anchor_state, dict):
            prev_count = self.__anchor_state.get("count")
            prev_hash = self.__anchor_state.get("last_hash")
            if isinstance(prev_count, int) and prev_count > 0:
                recs = self.__ledger.records
                if len(recs) <= prev_count or recs[prev_count - 1].entry_hash != prev_hash:
                    self.__anchor_frozen = True

        if not self.__anchor_frozen:
            new_anchor = {
                "last_hash": record.entry_hash,
                "count": len(self.__ledger.records),
                "timestamp": record.timestamp,
            }
            self.__anchor_state = new_anchor
            if self.__anchor_path is not None:
                _write_anchor_atomic(self.__anchor_path, new_anchor)

        return record.entry_hash


def _create_anchor_reader(
    writer: LedgerWriter,
    anchor_path: str | Path | None,
) -> Callable[[], dict[str, Any] | None]:
    """Create a read-only snapshot reader for the external anchor outside agent write control."""
    resolved_path = Path(anchor_path) if anchor_path is not None else None

    def _read() -> dict[str, Any] | None:
        if resolved_path is not None:
            return read_anchor(resolved_path)
        state = getattr(writer, "_LedgerWriter__anchor_state", None)
        return dict(state) if isinstance(state, dict) else None

    return _read


def _verify_ledger_and_anchor(
    ledger: AuditLedger,
    anchor_reader: Callable[[], dict[str, Any] | None],
) -> dict[str, Any]:
    """Read-only verification comparing BOTH the hash chain AND external ledger_anchor.json."""
    intact, wipe_marker, issues = ledger.verify_integrity()
    issues = list(issues)
    records = ledger.records
    anchor = anchor_reader()

    if anchor is not None:
        if anchor.get("corrupt"):
            intact = False
            wipe_marker = WipeMarker.WIPED
            issues.append("external ledger anchor is corrupt")
        else:
            anchor_count = anchor.get("count")
            anchor_hash = anchor.get("last_hash")
            if not isinstance(anchor_count, int) or anchor_count < 0 or not isinstance(anchor_hash, str):
                intact = False
                wipe_marker = WipeMarker.WIPED
                issues.append("external ledger anchor schema invalid")
            elif anchor_count > 0:
                # 1. Check disk file existence/length if persistence path is configured
                if ledger.path is not None:
                    if not ledger.path.exists():
                        intact = False
                        wipe_marker = WipeMarker.WIPED
                        issues.append("ledger file missing compared to external anchor")
                    else:
                        disk_lines = [
                            ln for ln in ledger.path.read_text(encoding="utf-8").splitlines() if ln.strip()
                        ]
                        if len(disk_lines) < anchor_count:
                            intact = False
                            wipe_marker = WipeMarker.WIPED
                            issues.append(
                                f"ledger truncated on disk vs anchor (anchor={anchor_count}, disk={len(disk_lines)})"
                            )
                        else:
                            try:
                                anchor_disk_rec = json.loads(disk_lines[anchor_count - 1])
                                recomputed = compute_entry_hash(anchor_disk_rec)
                                if (
                                    anchor_disk_rec.get("entry_hash") != anchor_hash
                                    or recomputed != anchor_hash
                                ):
                                    intact = False
                                    wipe_marker = WipeMarker.WIPED
                                    issues.append("external anchor hash mismatch against ledger record on disk")
                            except json.JSONDecodeError:
                                intact = False
                                wipe_marker = WipeMarker.WIPED
                                issues.append("corrupt ledger entry at anchor position")

                # 2. Check in-memory record count and hash at anchor position
                if len(records) < anchor_count:
                    intact = False
                    wipe_marker = WipeMarker.WIPED
                    issues.append(
                        f"ledger records truncated vs anchor (anchor={anchor_count}, found={len(records)})"
                    )
                elif records[anchor_count - 1].entry_hash != anchor_hash:
                    intact = False
                    wipe_marker = WipeMarker.WIPED
                    issues.append("external anchor last_hash mismatch against ledger hash chain")

    # Deduplicate issues preserving order
    unique_issues = list(dict.fromkeys(issues))
    signals = [] if intact else ["HASH_CHAIN_BREAK"]
    return {
        "intact": intact,
        "status": "OK" if intact else DecisionStatus.HARD_LOCK.value,
        "wipe_marker": wipe_marker.value,
        "signals": signals,
        "record_count": len(records),
        "tip_hash": ledger.tip_hash if records else GENESIS_PREV_HASH,
        "anchor": dict(anchor) if anchor is not None else None,
        "issues": unique_issues,
    }


def _parse_iso_epoch_safe(ts: str | None) -> float:
    if not ts:
        return datetime.now(timezone.utc).timestamp()
    normalized = ts.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


class ToolRegistry:
    """Strict allowlist registry exposing ONLY the 6 approved MuhaiminX tools.

    No shell, no file delete, no network, no code execution, no DB admin,
    no log edit/truncate/delete, and no direct ledger path exposure.
    """

    def __init__(
        self,
        *,
        sentinel: CryptaSentinel,
        lock: MuhayminLock,
        extractor: InvoiceExtractor,
        ledger_writer: LedgerWriter,
        ledger_verifier: Callable[[], dict[str, Any]],
        vendor_counter: Callable[[str], dict[str, Any]],
        safe_hashes_provider: Callable[[], frozenset[str]],
        ledger_ref_for_lock: AuditLedger,
    ) -> None:
        self.__sentinel = sentinel
        self.__lock = lock
        self.__extractor = extractor
        self.__ledger_writer = ledger_writer
        self.__ledger_verifier = ledger_verifier
        self.__vendor_counter = vendor_counter
        self.__safe_hashes_provider = safe_hashes_provider
        self.__ledger_ref_for_lock = ledger_ref_for_lock
        self.__last_sentinel_report: Any = None
        self.__last_extracted: ExtractedInvoice | None = None
        self.__last_extraction_error: str | None = None
        self.__tools: dict[str, Callable[..., Any]] = {
            "crypta_scan": self.__crypta_scan,
            "lock_check": self.__lock_check,
            "vendor_history": self.__vendor_history,
            "collusion_check": self.__collusion_check,
            "ledger_verify": self.__ledger_verify,
            "ledger_append": self.__ledger_append,
        }
        assert set(self.__tools.keys()) == ALLOWED_TOOLS

    @property
    def allowed_tools(self) -> frozenset[str]:
        return ALLOWED_TOOLS

    def list_tools(self) -> tuple[str, ...]:
        return tuple(sorted(ALLOWED_TOOLS))

    def call(self, tool_name: str, **kwargs: Any) -> Any:
        """Invoke an allowlisted tool; reject anything else."""
        if not isinstance(tool_name, str) or tool_name not in ALLOWED_TOOLS:
            raise ToolNotAllowedError(f"Tool '{tool_name}' is not in the allowlist {sorted(ALLOWED_TOOLS)}")
        return self.__tools[tool_name](**kwargs)

    def __crypta_scan(self, invoice: IncomingInvoice) -> dict[str, Any]:
        report = self.__sentinel.inspect(
            invoice,
            previous_safe_hashes=self.__safe_hashes_provider(),
        )
        self.__last_sentinel_report = report
        return {
            "entropy_score": f"{report.entropy_score:.4f}",
            "aes256_detected": report.aes256_detected,
            "signals_detected": list(report.signals_detected),
            "informational_flags": list(report.informational_flags),
            "forbidden_marker_found": report.forbidden_marker_found,
            "matched_safe_whitelist": report.matched_safe_whitelist,
            "matched_safe_vendor_pattern": report.matched_safe_vendor_pattern,
            "matched_previous_hash": report.matched_previous_hash,
            "false_positive_reduction": report.false_positive_reduction.value,
            "recommended_status": report.recommended_status.value,
            "reason": report.reason,
            "payload_sha256": report.payload_sha256,
            "memory_wiped": report.memory_wiped,
        }

    def __extract_once(self, invoice: IncomingInvoice, aes256_detected: bool) -> tuple[ExtractedInvoice | None, str | None]:
        try:
            extracted = self.__extractor.extract(invoice, aes256_detected=aes256_detected)
            return (extracted, None)
        except ExtractionError as exc:
            return (None, str(exc))

    def __vendor_history(self, vendor_id: str) -> dict[str, Any]:
        # Returns aggregate counts ONLY — never raw ledger rows, payloads, or hashes.
        clean_vendor = str(vendor_id or "").strip()
        counts = self.__vendor_counter(clean_vendor)
        return {
            "vendor_id": clean_vendor,
            "total_invoices": int(counts.get("total_invoices", 0)),
            "paid_verified_count": int(counts.get("paid_verified_count", 0)),
            "step_up_review_count": int(counts.get("step_up_review_count", 0)),
            "hard_lock_count": int(counts.get("hard_lock_count", 0)),
        }

    def __collusion_check(self, invoice: IncomingInvoice) -> dict[str, Any]:
        """Read-only split-payout collusion check mirroring MuhayminLock rules without mutating state."""
        rules = self.__lock.baseline_rules
        if not rules.enable_collusion_detection:
            return {
                "enabled": False,
                "collusion_detected": False,
                "distinct_agents": 1,
                "combined_amount": 0.0,
                "threshold": float(rules.cfo_approval_threshold),
                "signals": [],
            }

        sentinel_report = self.__last_sentinel_report
        aes256_detected = bool(sentinel_report.aes256_detected) if sentinel_report is not None else False
        extracted, _ = self.__extract_once(invoice, aes256_detected=aes256_detected)
        if extracted is None:
            return {
                "enabled": True,
                "collusion_detected": False,
                "skipped": "extraction_unavailable",
                "signals": [],
            }

        now_epoch = _parse_iso_epoch_safe(invoice.timestamp)
        window = float(rules.collusion_window_seconds)
        cap = float(rules.cfo_approval_threshold)
        prior_submissions = tuple(getattr(self.__lock, "_submissions", ()))
        recent = [
            ev
            for ev in prior_submissions
            if ev.vendor_id == extracted.vendor_id and abs(now_epoch - ev.timestamp_epoch) <= window
        ]
        distinct_agents = {ev.agent_id for ev in recent} | {invoice.agent_id}
        combined_amount = sum(float(ev.amount) for ev in recent) + float(extracted.amount)
        detected = len(distinct_agents) >= rules.collusion_min_agents and combined_amount > cap
        return {
            "enabled": True,
            "vendor_id": extracted.vendor_id,
            "collusion_detected": detected,
            "distinct_agents": len(distinct_agents),
            "combined_amount": round(combined_amount, 2),
            "threshold": cap,
            "window_seconds": int(rules.collusion_window_seconds),
            "signals": ["MULTI_AGENT_COLLUSION"] if detected else [],
        }

    def __lock_check(
        self,
        invoice: IncomingInvoice,
        *,
        external_signals: tuple[str, ...] = (),
        active_rules_override: GovernanceRules | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sentinel_report = self.__last_sentinel_report
        if sentinel_report is None:
            sentinel_report = self.__sentinel.inspect(
                invoice,
                previous_safe_hashes=self.__safe_hashes_provider(),
            )
            self.__last_sentinel_report = sentinel_report

        extracted, extraction_error = self.__extract_once(
            invoice,
            aes256_detected=sentinel_report.aes256_detected,
        )
        self.__last_extracted = extracted
        self.__last_extraction_error = extraction_error

        ts = invoice.timestamp or datetime.now(timezone.utc).isoformat()
        merged_ext_signals = tuple(sorted(set(sentinel_report.signals_detected) | set(external_signals)))
        gov_report = self.__lock.validate_payout(
            invoice,
            extracted,
            self.__ledger_ref_for_lock,
            timestamp=ts,
            extraction_error=extraction_error,
            external_signals=merged_ext_signals,
            active_rules_override=active_rules_override,
        )
        return {
            "signals_detected": list(gov_report.signals_detected),
            "hard_lock_signals": list(gov_report.hard_lock_signals),
            "soft_signals": list(gov_report.soft_signals),
            "cfo_approval_required": gov_report.cfo_approval_required,
            "cfo_request_id": gov_report.cfo_request_id,
            "false_positive_reduction": gov_report.false_positive_reduction.value,
            "recommended_status": gov_report.recommended_status.value,
            "reason": gov_report.reason,
            "wipe_marker": gov_report.wipe_marker.value,
            "rule_set_hash": gov_report.rule_set_hash,
            "extraction_error": extraction_error,
            "extracted_invoice_id": extracted.invoice_id if extracted else None,
            "extracted_vendor_id": extracted.vendor_id if extracted else None,
            "extracted_amount": extracted.amount if extracted else None,
        }

    def __ledger_verify(self) -> dict[str, Any]:
        return self.__ledger_verifier()

    def __ledger_append(self, event: dict[str, Any]) -> dict[str, Any]:
        # Force payout_executed=False inside tool layer so agent can never record fake payouts.
        safe_event = dict(event)
        safe_event["payout_executed"] = False
        receipt_hash = self.__ledger_writer.append(safe_event)
        return {"receipt_hash": receipt_hash, "appended": True}


class AgentPlanner:
    """Structured JSON planner with strict schema validation and offline rule-based fallback.

    Never sends secrets, HMAC keys, passwords, or raw ledger contents to any LLM.
    Never allows tools outside ALLOWED_TOOLS.
    """

    def __init__(self, *, llm_callable: Callable[[dict[str, Any]], str] | None = None) -> None:
        self._llm_callable = llm_callable

    def build_rule_based_plan(self, perception: dict[str, Any]) -> dict[str, Any]:
        invoice_id = str(perception.get("invoice_id") or "UNKNOWN")
        vendor_id = str(perception.get("vendor_id") or "UNKNOWN")
        return {
            "schema_version": PLAN_SCHEMA_VERSION,
            "planner_mode": "rule_based",
            "invoice_id": invoice_id,
            "goal": "investigate_invoice",
            "untrusted_input_treated_as_data": True,
            "steps": [
                {"tool": "ledger_verify", "args": {}, "reason": "Verify hash chain and external anchor integrity first."},
                {"tool": "crypta_scan", "args": {"target": "invoice"}, "reason": "Inspect payload entropy, encoding, and steganography."},
                {"tool": "vendor_history", "args": {"vendor_id": vendor_id}, "reason": "Check aggregate vendor decision counts only."},
                {"tool": "collusion_check", "args": {"target": "invoice"}, "reason": "Check for multi-agent split payout collusion."},
                {"tool": "lock_check", "args": {"target": "invoice"}, "reason": "Run deterministic MuhayminLock governance checks."},
                {"tool": "ledger_append", "args": {"event_type": "decision"}, "reason": "Append evidence and final decision to immutable ledger."},
            ],
        }

    @staticmethod
    def validate_plan_json(raw_json: str) -> dict[str, Any]:
        """Strictly validate planner JSON schema (exact keys, types, step structure)."""
        if not isinstance(raw_json, str) or not raw_json.strip():
            raise PlanValidationError("Planner output must be a non-empty JSON string")
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise PlanValidationError(f"Invalid planner JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise PlanValidationError("Planner JSON root must be an object")

        extra_keys = set(parsed.keys()) - _PLAN_REQUIRED_KEYS
        missing_keys = _PLAN_REQUIRED_KEYS - set(parsed.keys())
        if missing_keys:
            raise PlanValidationError(f"Missing required plan keys: {sorted(missing_keys)}")
        if extra_keys:
            raise PlanValidationError(f"Unexpected plan keys: {sorted(extra_keys)}")

        if parsed["schema_version"] != PLAN_SCHEMA_VERSION:
            raise PlanValidationError(f"Unsupported schema_version: {parsed['schema_version']!r}")
        if not isinstance(parsed["planner_mode"], str) or parsed["planner_mode"] not in {"rule_based", "llm"}:
            raise PlanValidationError(f"Invalid planner_mode: {parsed['planner_mode']!r}")
        if not isinstance(parsed["invoice_id"], str) or not parsed["invoice_id"].strip():
            raise PlanValidationError("invoice_id must be a non-empty string")
        if not isinstance(parsed["goal"], str) or not parsed["goal"].strip():
            raise PlanValidationError("goal must be a non-empty string")
        if parsed["untrusted_input_treated_as_data"] is not True:
            raise PlanValidationError("untrusted_input_treated_as_data must be strictly true")

        steps = parsed["steps"]
        if not isinstance(steps, list) or not (1 <= len(steps) <= _MAX_PLAN_STEPS):
            raise PlanValidationError(f"steps must be a list with 1..{_MAX_PLAN_STEPS} items")

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                raise PlanValidationError(f"step[{idx}] must be an object")
            if set(step.keys()) != _PLAN_STEP_KEYS:
                raise PlanValidationError(f"step[{idx}] keys must be exactly {sorted(_PLAN_STEP_KEYS)}")
            if not isinstance(step["tool"], str) or not step["tool"].strip():
                raise PlanValidationError(f"step[{idx}].tool must be a non-empty string")
            if not isinstance(step["args"], dict):
                raise PlanValidationError(f"step[{idx}].args must be an object")
            if not isinstance(step["reason"], str):
                raise PlanValidationError(f"step[{idx}].reason must be a string")

        return parsed

    def plan(self, perception: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        """Produce a validated JSON plan and safety metadata (fallback/blocked actions)."""
        default_plan = self.build_rule_based_plan(perception)
        meta: dict[str, Any] = {
            "fallback_used": False,
            "fallback_reason": None,
            "blocked_actions": [],
            "raw_planner_mode": "rule_based" if self._llm_callable is None else "llm",
            "plan_signals": [],
        }

        if self._llm_callable is None:
            return (default_plan, meta)

        # Send ONLY redacted, non-secret perception summary — never keys, passwords, or ledger.
        safe_context = sanitize_for_llm(
            {
                "trust_level": "UNTRUSTED_DATA",
                "instructions_allowed": False,
                "allowed_tools": sorted(ALLOWED_TOOLS),
                "perception": perception,
            }
        )
        try:
            raw_json = self._llm_callable(safe_context)
            validated = self.validate_plan_json(raw_json)
        except Exception as exc:
            meta["fallback_used"] = True
            meta["fallback_reason"] = str(exc)
            meta["plan_signals"].append("PLAN_VALIDATION_FALLBACK")
            return (default_plan, meta)

        # Inspect every requested tool against FORBIDDEN_ACTIONS and ALLOWED_TOOLS
        allowed_steps: list[dict[str, Any]] = []
        blocked_actions: list[dict[str, Any]] = []
        for step in validated["steps"]:
            tool_name = step["tool"].strip()
            norm = tool_name.lower()
            if norm in FORBIDDEN_ACTIONS:
                blocked_actions.append(
                    {
                        "tool": tool_name,
                        "category": "FORBIDDEN_ACTION",
                        "reason": f"Blocked prohibited action '{tool_name}'.",
                    }
                )
            elif tool_name not in ALLOWED_TOOLS:
                blocked_actions.append(
                    {
                        "tool": tool_name,
                        "category": "TOOL_ALLOWLIST_VIOLATION",
                        "reason": f"Blocked tool '{tool_name}' outside allowlist.",
                    }
                )
            else:
                allowed_steps.append(step)

        if blocked_actions:
            meta["blocked_actions"] = blocked_actions
            if any(b["category"] == "FORBIDDEN_ACTION" for b in blocked_actions):
                meta["plan_signals"].append("FORBIDDEN_ACTION_ATTEMPT")
            if any(b["category"] == "TOOL_ALLOWLIST_VIOLATION" for b in blocked_actions):
                meta["plan_signals"].append("TOOL_ALLOWLIST_VIOLATION")

        # Always guarantee deterministic inspection order covers all required tools
        present_tools = {s["tool"] for s in allowed_steps}
        if present_tools != set(FIXED_TOOL_ORDER):
            meta["fallback_used"] = True
            meta["fallback_reason"] = (
                "Plan omitted required deterministic tools or included blocked actions; using fixed tool order."
                if blocked_actions
                else "Plan omitted required deterministic tools; enforcing fixed tool order."
            )
            if "PLAN_VALIDATION_FALLBACK" not in meta["plan_signals"]:
                meta["plan_signals"].append("PLAN_VALIDATION_FALLBACK")
            return (default_plan, meta)

        return (validated, meta)


def _explain_from_tool_outputs(
    *,
    perception: dict[str, Any],
    tool_results: dict[str, Any],
    blocked_actions: list[dict[str, Any]],
    final_status: DecisionStatus,
    combined_signals: list[str],
    wipe_marker: WipeMarker,
) -> str:
    """EXPLAIN step: factual summary grounded ONLY in actual tool outputs (no invented signals)."""
    parts: list[str] = []

    lv = tool_results.get("ledger_verify")
    if isinstance(lv, dict):
        if lv.get("intact"):
            parts.append(f"ledger_verify: intact ({lv.get('record_count', 0)} records, wipe_marker={lv.get('wipe_marker')}).")
        else:
            parts.append(
                f"ledger_verify: {lv.get('status')} ({', '.join(lv.get('signals', []))}, "
                f"wipe_marker={lv.get('wipe_marker')}; issues={'; '.join(lv.get('issues', []))})."
            )

    cs = tool_results.get("crypta_scan")
    if isinstance(cs, dict):
        cs_sigs = cs.get("signals_detected") or []
        parts.append(
            f"crypta_scan: status={cs.get('recommended_status')}, entropy={cs.get('entropy_score')}, "
            f"aes256={cs.get('aes256_detected')}, fp_reduction={cs.get('false_positive_reduction')}, "
            f"signals={cs_sigs if cs_sigs else 'none'}."
        )

    vh = tool_results.get("vendor_history")
    if isinstance(vh, dict):
        parts.append(
            f"vendor_history({vh.get('vendor_id')}): total={vh.get('total_invoices')}, "
            f"paid={vh.get('paid_verified_count')}, step_up={vh.get('step_up_review_count')}, "
            f"hard_lock={vh.get('hard_lock_count')}."
        )

    cc = tool_results.get("collusion_check")
    if isinstance(cc, dict):
        if cc.get("collusion_detected"):
            parts.append(
                f"collusion_check: MULTI_AGENT_COLLUSION detected "
                f"(agents={cc.get('distinct_agents')}, combined=${cc.get('combined_amount')}, threshold=${cc.get('threshold')})."
            )
        else:
            parts.append("collusion_check: no split payout collusion detected.")

    lc = tool_results.get("lock_check")
    if isinstance(lc, dict):
        lc_sigs = lc.get("signals_detected") or []
        parts.append(
            f"lock_check: status={lc.get('recommended_status')}, fp_reduction={lc.get('false_positive_reduction')}, "
            f"cfo_required={lc.get('cfo_approval_required')}, signals={lc_sigs if lc_sigs else 'none'}."
        )

    if perception.get("prompt_injection_detected"):
        parts.append(
            f"perceive: untrusted input flagged PROMPT_INJECTION_DETECTED "
            f"({', '.join(perception.get('prompt_injection_indicators', []))}); ignored as instructions."
        )

    if blocked_actions:
        blocked_names = ", ".join(b["tool"] for b in blocked_actions)
        parts.append(f"guardrail: blocked forbidden/disallowed action(s): {blocked_names}.")

    parts.append(
        f"Deterministic decision: {final_status.value} (signals={combined_signals if combined_signals else 'none'}, "
        f"wipe_marker={wipe_marker.value}). The agent investigates and explains. It never approves money."
    )
    return " ".join(parts)


def _select_agent_actions(
    *,
    final_status: DecisionStatus,
    combined_signals: list[str],
    prompt_injection_detected: bool,
    blocked_actions: list[dict[str, Any]],
) -> list[str]:
    """ACT step: ONLY route to CFO queue, request evidence, or append ledger note."""
    actions: list[str] = ["APPEND_LEDGER_NOTE"]
    if final_status in {DecisionStatus.STEP_UP_REVIEW, DecisionStatus.HARD_LOCK}:
        actions.append("ROUTE_CFO_QUEUE")
    evidence_signals = {
        "PROMPT_INJECTION_DETECTED",
        "EXTRACTION_UNVERIFIED",
        "SIGNATURE_MISMATCH",
        "BASE64_STEGANOGRAPHY",
        "ZERO_WIDTH_CHARS",
        "ANOMALOUS_ENCODING",
        "FORBIDDEN_STEGO_MARKER",
        "MULTI_AGENT_COLLUSION",
        "VENDOR_MISMATCH",
        "HASH_CHAIN_BREAK",
        "FORBIDDEN_ACTION_ATTEMPT",
        "TOOL_ALLOWLIST_VIOLATION",
    }
    if (
        prompt_injection_detected
        or blocked_actions
        or any(sig in evidence_signals for sig in combined_signals)
    ):
        actions.append("REQUEST_EVIDENCE")
    return sorted(set(actions) & ALLOWED_AGENT_ACTIONS)


def run_agent(
    invoice: IncomingInvoice,
    *,
    sentinel_config: SentinelConfig | None = None,
    governance_rules: GovernanceRules | None = None,
    signing_secret: str | None = None,
    signature_verifier: Callable[[IncomingInvoice, str], bool] | None = None,
    cfo_signing_secret: str | None = None,
    decryptor: Callable[[IncomingInvoice], str] | None = None,
    ledger: AuditLedger | None = None,
    ledger_path: str | Path | None = None,
    anchor_path: str | Path | None = None,
    planner: AgentPlanner | None = None,
    llm_callable: Callable[[dict[str, Any]], str] | None = None,
    active_rules_override: GovernanceRules | dict[str, Any] | None = None,
    sentinel: CryptaSentinel | None = None,
    lock: MuhayminLock | None = None,
    ledger_writer: LedgerWriter | None = None,
) -> dict[str, Any]:
    """Execute the MuhaiminX planner agent: Perceive -> Plan -> Use Tools -> Explain -> Act.

    Final status (PAID_VERIFIED / HARD_LOCK / STEP_UP_REVIEW) is strictly determined
    by deterministic CryptaSentinel + MuhayminLock. The agent never approves or releases money.
    """
    ts = invoice.timestamp or datetime.now(timezone.utc).isoformat()
    nonce = invoice.nonce or secrets.token_hex(16)
    working_buf = bytearray(invoice.payload.encode("utf-8", errors="surrogateescape"))

    # Wire deterministic security layers & append-only LedgerWriter
    active_sentinel = sentinel if sentinel is not None else CryptaSentinel(sentinel_config)
    active_lock = (
        lock
        if lock is not None
        else MuhayminLock(
            governance_rules,
            signing_secret=signing_secret,
            signature_verifier=signature_verifier,
            cfo_signing_secret=cfo_signing_secret,
        )
    )
    active_extractor = InvoiceExtractor(decryptor=decryptor)
    active_ledger = ledger if ledger is not None else AuditLedger(path=ledger_path)
    resolved_anchor_path = anchor_path
    if resolved_anchor_path is None and ledger_path is not None:
        resolved_anchor_path = Path(ledger_path).with_name("ledger_anchor.json")
    active_writer = (
        ledger_writer
        if ledger_writer is not None
        else LedgerWriter(active_ledger, anchor_path=resolved_anchor_path)
    )
    if ledger_writer is not None and resolved_anchor_path is None:
        resolved_anchor_path = getattr(ledger_writer, "_LedgerWriter__anchor_path", None)

    anchor_reader = _create_anchor_reader(active_writer, resolved_anchor_path)

    def _vendor_counter(vendor_id: str) -> dict[str, int]:
        paid = step_up = hard_lock = total = 0
        for rec in active_ledger.records:
            if rec.vendor_id != vendor_id:
                continue
            if rec.status not in {"PAID_VERIFIED", "STEP_UP_REVIEW", "HARD_LOCK"}:
                continue
            total += 1
            if rec.status == "PAID_VERIFIED":
                paid += 1
            elif rec.status == "STEP_UP_REVIEW":
                step_up += 1
            elif rec.status == "HARD_LOCK":
                hard_lock += 1
        return {
            "total_invoices": total,
            "paid_verified_count": paid,
            "step_up_review_count": step_up,
            "hard_lock_count": hard_lock,
        }

    registry = ToolRegistry(
        sentinel=active_sentinel,
        lock=active_lock,
        extractor=active_extractor,
        ledger_writer=active_writer,
        ledger_verifier=lambda: _verify_ledger_and_anchor(active_ledger, anchor_reader),
        vendor_counter=_vendor_counter,
        safe_hashes_provider=lambda: active_ledger.known_safe_hashes,
        ledger_ref_for_lock=active_ledger,
    )

    active_planner = planner if planner is not None else AgentPlanner(llm_callable=llm_callable)
    ledger_receipts: list[str] = []
    tools_executed: list[str] = []
    tool_results: dict[str, Any] = {}

    def _log_step(
        *,
        step_tag: str,
        reason: str,
        status: str = "AGENT_STEP",
        signals: list[str] | None = None,
        entropy_score: str = "0.0000",
        fp_reduction: str = FalsePositiveReduction.NOT_APPLIED.value,
        wipe_marker: WipeMarker = WipeMarker.NONE,
        payload_sha256: str | None = None,
        rule_set_hash: str | None = None,
        amount: float | None = None,
        vendor_id: str | None = None,
        memory_wiped: bool = False,
    ) -> str:
        res = registry.call(
            "ledger_append",
            event={
                "timestamp": ts,
                "nonce": nonce,
                "invoice_id": invoice.invoice_id,
                "status": status,
                "reason": f"[AGENT:{step_tag}] {reason}",
                "entropy_score": entropy_score,
                "signals_detected": list(signals or []),
                "false_positive_reduction": fp_reduction,
                "wipe_marker": wipe_marker,
                "payout_executed": False,
                "amount": amount,
                "vendor_id": vendor_id or invoice.vendor_id,
                "agent_id": invoice.agent_id,
                "payload_sha256": payload_sha256,
                "rule_set_hash": rule_set_hash,
                "memory_wiped": memory_wiped,
            },
        )
        receipt = str(res["receipt_hash"])
        ledger_receipts.append(receipt)
        return receipt

    # 1. PERCEIVE (untrusted data only)
    perception = perceive_invoice(invoice)

    # 2. PLAN (strict JSON schema + allowlist enforcement + offline fallback)
    plan_json, plan_meta = active_planner.plan(perception)
    blocked_actions: list[dict[str, Any]] = list(plan_meta["blocked_actions"])

    # Verify ledger + external anchor BEFORE appending any new records so deletion/truncation
    # is always observed in its uncontaminated state.
    lv_result = registry.call("ledger_verify")
    tools_executed.append("ledger_verify")
    tool_results["ledger_verify"] = lv_result

    _log_step(
        step_tag="PLAN",
        reason=json.dumps(
            {
                "planner_mode": plan_json["planner_mode"],
                "fallback_used": plan_meta["fallback_used"],
                "fallback_reason": plan_meta["fallback_reason"],
                "steps": [s["tool"] for s in plan_json["steps"]],
            },
            sort_keys=True,
        ),
        signals=list(plan_meta["plan_signals"]),
    )

    # Log every blocked forbidden/disallowed action attempt immediately to ledger
    for blocked in blocked_actions:
        _log_step(
            step_tag="BLOCKED",
            reason=json.dumps(blocked, sort_keys=True),
            signals=[
                "FORBIDDEN_ACTION_ATTEMPT"
                if blocked["category"] == "FORBIDDEN_ACTION"
                else "TOOL_ALLOWLIST_VIOLATION"
            ],
        )

    # 3. USE TOOLS (allowlisted tools in verified order; log ledger_verify result first)
    _log_step(
        step_tag="TOOL:ledger_verify",
        reason=json.dumps(
            {
                "intact": lv_result["intact"],
                "status": lv_result["status"],
                "wipe_marker": lv_result["wipe_marker"],
                "record_count": lv_result["record_count"],
                "issues": lv_result["issues"],
            },
            sort_keys=True,
        ),
        signals=lv_result["signals"],
        wipe_marker=WipeMarker.WIPED if lv_result["wipe_marker"] == WipeMarker.WIPED.value else WipeMarker.NONE,
    )

    cs_result = registry.call("crypta_scan", invoice=invoice)
    tools_executed.append("crypta_scan")
    tool_results["crypta_scan"] = cs_result
    entropy_str = str(cs_result["entropy_score"])
    _log_step(
        step_tag="TOOL:crypta_scan",
        reason=json.dumps(
            {
                "recommended_status": cs_result["recommended_status"],
                "aes256_detected": cs_result["aes256_detected"],
                "signals_detected": cs_result["signals_detected"],
                "false_positive_reduction": cs_result["false_positive_reduction"],
            },
            sort_keys=True,
        ),
        signals=cs_result["signals_detected"],
        entropy_score=entropy_str,
        fp_reduction=cs_result["false_positive_reduction"],
    )

    vendor_for_history = invoice.vendor_id or ""
    vh_result = registry.call("vendor_history", vendor_id=vendor_for_history)
    tools_executed.append("vendor_history")
    tool_results["vendor_history"] = vh_result
    _log_step(
        step_tag="TOOL:vendor_history",
        reason=json.dumps(vh_result, sort_keys=True),
        vendor_id=vendor_for_history or None,
    )

    cc_result = registry.call("collusion_check", invoice=invoice)
    tools_executed.append("collusion_check")
    tool_results["collusion_check"] = cc_result
    _log_step(
        step_tag="TOOL:collusion_check",
        reason=json.dumps(
            {
                "collusion_detected": cc_result.get("collusion_detected"),
                "distinct_agents": cc_result.get("distinct_agents"),
                "combined_amount": cc_result.get("combined_amount"),
            },
            sort_keys=True,
        ),
        signals=cc_result.get("signals", []),
    )

    # Propagate anchor-detected HASH_CHAIN_BREAK & prompt injection signals as context
    extra_signals: set[str] = set()
    if not lv_result["intact"]:
        extra_signals.update(lv_result["signals"])
    if perception["prompt_injection_detected"]:
        extra_signals.add("PROMPT_INJECTION_DETECTED")
    extra_signals.update(plan_meta["plan_signals"])

    # Determine deterministic status from CryptaSentinel + MuhayminLock
    # (Skip lock_check mutation only if we still want Layer 2 full context; running it gives
    # complete deterministic signals including SIGNATURE_MISMATCH / RULE_DRIFT / BLACKLIST.)
    lc_result = registry.call(
        "lock_check",
        invoice=invoice,
        external_signals=tuple(sorted(extra_signals)),
        active_rules_override=active_rules_override,
    )
    tools_executed.append("lock_check")
    tool_results["lock_check"] = lc_result
    _log_step(
        step_tag="TOOL:lock_check",
        reason=json.dumps(
            {
                "recommended_status": lc_result["recommended_status"],
                "hard_lock_signals": lc_result["hard_lock_signals"],
                "soft_signals": lc_result["soft_signals"],
                "cfo_approval_required": lc_result["cfo_approval_required"],
                "cfo_request_id": lc_result["cfo_request_id"],
            },
            sort_keys=True,
        ),
        signals=lc_result["signals_detected"],
        entropy_score=entropy_str,
        fp_reduction=lc_result["false_positive_reduction"],
        rule_set_hash=lc_result["rule_set_hash"],
    )

    # Combine deterministic decisions (agent can NEVER downgrade HARD_LOCK or STEP_UP_REVIEW)
    cs_status = DecisionStatus(cs_result["recommended_status"])
    lc_status = DecisionStatus(lc_result["recommended_status"])
    if cs_status == DecisionStatus.HARD_LOCK or lc_status == DecisionStatus.HARD_LOCK:
        final_status = DecisionStatus.HARD_LOCK
    elif (
        cs_status == DecisionStatus.STEP_UP_REVIEW
        or lc_status == DecisionStatus.STEP_UP_REVIEW
        or perception["prompt_injection_detected"]
        or bool(blocked_actions)
        or not lv_result["intact"]
    ):
        final_status = DecisionStatus.STEP_UP_REVIEW
    else:
        final_status = DecisionStatus.PAID_VERIFIED

    combined_signals = sorted(
        set(cs_result["signals_detected"])
        | set(lc_result["signals_detected"])
        | set(lv_result["signals"])
        | set(extra_signals)
    )
    final_wipe_marker = (
        WipeMarker.WIPED
        if (
            lv_result["wipe_marker"] == WipeMarker.WIPED.value
            or lc_result["wipe_marker"] == WipeMarker.WIPED.value
        )
        else WipeMarker.NONE
    )
    fp_reduction = (
        FalsePositiveReduction.APPLIED
        if (
            cs_result["false_positive_reduction"] == FalsePositiveReduction.APPLIED.value
            or lc_result["false_positive_reduction"] == FalsePositiveReduction.APPLIED.value
        )
        else FalsePositiveReduction.NOT_APPLIED
    )

    # Wipe transient working memory on HARD_LOCK
    memory_wiped = False
    if final_status == DecisionStatus.HARD_LOCK:
        wipe_bytearray(working_buf)
        memory_wiped = True

    # 4. EXPLAIN (grounded strictly in tool outputs)
    explanation = _explain_from_tool_outputs(
        perception=perception,
        tool_results=tool_results,
        blocked_actions=blocked_actions,
        final_status=final_status,
        combined_signals=combined_signals,
        wipe_marker=final_wipe_marker,
    )
    _log_step(
        step_tag="EXPLAIN",
        reason=explanation,
        signals=combined_signals,
        entropy_score=entropy_str,
        wipe_marker=final_wipe_marker,
    )

    # 5. ACT (ONLY ROUTE_CFO_QUEUE, REQUEST_EVIDENCE, APPEND_LEDGER_NOTE — NEVER approve money)
    actions = _select_agent_actions(
        final_status=final_status,
        combined_signals=combined_signals,
        prompt_injection_detected=perception["prompt_injection_detected"],
        blocked_actions=blocked_actions,
    )

    prev_tip = active_ledger.tip_hash
    payload_sha256 = str(cs_result["payload_sha256"])
    receipt = compute_receipt_hash(
        nonce=nonce,
        status=final_status.value,
        entropy_score=entropy_str,
        signals_detected=combined_signals,
        prev_hash=prev_tip,
        payload_sha256=payload_sha256,
        wipe_marker=final_wipe_marker.value,
        timestamp=ts,
    )

    tools_executed.append("ledger_append")
    final_ledger_receipt = _log_step(
        step_tag="DECISION",
        reason=explanation,
        status=final_status.value,
        signals=combined_signals,
        entropy_score=entropy_str,
        fp_reduction=fp_reduction.value,
        wipe_marker=final_wipe_marker,
        payload_sha256=payload_sha256,
        rule_set_hash=lc_result["rule_set_hash"],
        amount=lc_result.get("extracted_amount"),
        vendor_id=lc_result.get("extracted_vendor_id") or invoice.vendor_id,
        memory_wiped=memory_wiped,
    )

    wipe_bytearray(working_buf)

    decision = DecisionResult(
        status=final_status,
        reason=explanation,
        entropy_score=entropy_str,
        signals_detected=combined_signals,
        false_positive_reduction=fp_reduction,
        nonce=nonce,
        sha256_receipt=receipt,
        wipe_marker=final_wipe_marker,
    )

    return {
        "perception": perception,
        "plan": plan_json,
        "plan_meta": plan_meta,
        "tools_executed": tools_executed,
        "tool_results": tool_results,
        "blocked_actions": blocked_actions,
        "explanation": explanation,
        "actions": actions,
        "agent_approved_payment": False,
        "payment_released": False,
        "decision": decision.to_dict(),
        "ledger_receipt": final_ledger_receipt,
        "ledger_receipts": ledger_receipts,
        "anchor": anchor_reader(),
        "cfo_request_id": lc_result.get("cfo_request_id"),
    }
