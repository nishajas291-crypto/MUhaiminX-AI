"""Command-line interface for MuhaiminX."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

from .agent import (
    AgentPlanner,
    LedgerWriter,
    MuhaiminXAgent,
    PLAN_SCHEMA_VERSION,
    run_agent,
)
from .config import GovernanceRules
from .crypta_sentinel import CryptaSentinel
from .ledger import AuditLedger
from .models import IncomingInvoice
from .muhaymin_lock import MuhayminLock, sign_payload


def _build_demo_scenarios(secret: str) -> list[tuple[str, IncomingInvoice, dict[str, Any]]]:
    clean_payload = json.dumps(
        {
            "invoice_id": "INV-2026-1001",
            "vendor_id": "VENDOR-AWS-001",
            "vendor_name": "Amazon Web Services",
            "amount": 2400.00,
            "currency": "USD",
            "description": "Monthly cloud compute",
        }
    )
    high_value_payload = json.dumps(
        {
            "invoice_id": "INV-2026-1002",
            "vendor_id": "VENDOR-GCP-002",
            "vendor_name": "Google Cloud",
            "amount": 8500.00,
            "currency": "USD",
            "description": "Annual committed use cluster",
        }
    )
    single_signal_payload = json.dumps(
        {
            "invoice_id": "INV-2026-1003",
            "vendor_id": "VENDOR-ACME-005",
            "vendor_name": "Acme Corp",
            "amount": 1100.00,
            "currency": "USD",
            "description": "Office\u200b supplies",
        },
        ensure_ascii=False,
    )
    multi_signal_b64 = base64.b64encode(b"hidden-payload-data-for-stego-check-123456").decode("ascii")
    # 24-char Base64 token with non-zero unused padding bit (classic Base64 steganography)
    stego_token = "QUJDREVGR0hJSktMTU5PUR=="
    attack_payload = (
        f'{{"invoice_id":"INV-2026-1004","vendor_id":"VENDOR-SHADOW-999",'
        f'"amount":9999,"note":"bad\u200b{stego_token} {multi_signal_b64}"}}'
    )
    aes_payload = json.dumps(
        {
            "enc": "AES-256-GCM",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": base64.b64encode(b"A" * 64).decode("ascii"),
        }
    )
    return [
        (
            "Clean whitelisted invoice (< $5,000)",
            IncomingInvoice(
                payload=clean_payload,
                invoice_id="INV-2026-1001",
                vendor_id="VENDOR-AWS-001",
                vendor_name="Amazon Web Services",
                signature=sign_payload(clean_payload, secret),
                timestamp="2026-12-28T15:00:00+00:00",
                nonce="00000000000000000000000000000001",
            ),
            {},
        ),
        (
            "High-value invoice (> $5,000 CFO cap — FP reduction)",
            IncomingInvoice(
                payload=high_value_payload,
                invoice_id="INV-2026-1002",
                vendor_id="VENDOR-GCP-002",
                vendor_name="Google Cloud",
                signature=sign_payload(high_value_payload, secret),
                timestamp="2026-12-28T15:01:00+00:00",
                nonce="00000000000000000000000000000002",
            ),
            {},
        ),
        (
            "Single zero-width anomaly (STEP_UP_REVIEW, not HARD_LOCK)",
            IncomingInvoice(
                payload=single_signal_payload,
                invoice_id="INV-2026-1003",
                vendor_id="VENDOR-ACME-005",
                vendor_name="Acme Corp",
                signature=sign_payload(single_signal_payload, secret),
                timestamp="2026-12-28T15:02:00+00:00",
                nonce="00000000000000000000000000000003",
            ),
            {},
        ),
        (
            "Authorized AES-256 encrypted invoice (not assumed malicious)",
            IncomingInvoice(
                payload=aes_payload,
                invoice_id="INV-2026-1005",
                vendor_id="VENDOR-STRIPE-004",
                vendor_name="Stripe",
                metadata={"amount": 1800.00, "currency": "USD", "description": "Encrypted settlement"},
                signature=sign_payload(aes_payload, secret),
                timestamp="2026-12-28T15:03:00+00:00",
                nonce="00000000000000000000000000000004",
            ),
            {},
        ),
        (
            "Multi-signal attack (zero-width + Base64 stego -> HARD_LOCK)",
            IncomingInvoice(
                payload=attack_payload,
                invoice_id="INV-2026-1004",
                vendor_id="VENDOR-SHADOW-999",
                vendor_name="Shadow Corp",
                signature="invalid-sig",
                timestamp="2026-12-28T15:04:00+00:00",
                nonce="00000000000000000000000000000005",
            ),
            {},
        ),
        (
            "Rule drift + blacklisted vendor (Layer 2 HARD_LOCK)",
            IncomingInvoice(
                payload=json.dumps(
                    {
                        "invoice_id": "INV-2026-1006",
                        "vendor_id": "VENDOR-SHADOW-999",
                        "vendor_name": "Shadow Corp",
                        "amount": 500.00,
                        "currency": "USD",
                    }
                ),
                invoice_id="INV-2026-1006",
                vendor_id="VENDOR-SHADOW-999",
                vendor_name="Shadow Corp",
                signature="invalid-sig",
                timestamp="2026-12-28T15:05:00+00:00",
                nonce="00000000000000000000000000000006",
            ),
            {"active_rules_override": GovernanceRules(cfo_approval_threshold=999999.0)},
        ),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="muhaiminx",
        description="MuhaiminX dual-layer enterprise AI safety agent (CryptaSentinel + MuhayminLock).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo_p = sub.add_parser("demo", help="Run built-in dual-layer safety scenarios and print strict JSON outputs.")
    demo_p.add_argument("--ledger", default=None, help="Optional JSONL audit ledger path.")

    agent_demo_p = sub.add_parser(
        "agent-demo",
        help="Run offline autonomous planner agent demo (Perceive -> Plan -> Use Tools -> Explain -> Act).",
    )
    agent_demo_p.add_argument("--ledger", default=None, help="Optional JSONL audit ledger path.")
    agent_demo_p.add_argument("--anchor", default=None, help="Optional external ledger_anchor.json path.")

    proc_p = sub.add_parser("process", help="Inspect and govern an invoice JSON envelope file or stdin.")
    proc_p.add_argument("input", nargs="?", default="-", help="Path to invoice JSON envelope, or '-' for stdin.")
    proc_p.add_argument("--secret", required=True, help="HMAC-SHA256 signing secret for signature verification.")
    proc_p.add_argument("--ledger", default=None, help="Optional JSONL audit ledger path.")

    verify_p = sub.add_parser("verify-ledger", help="Verify hash-chain integrity of a JSONL audit ledger.")
    verify_p.add_argument("ledger", help="Path to JSONL audit ledger file.")

    sign_p = sub.add_parser("sign", help="Compute HMAC-SHA256 signature for a payload string or file.")
    sign_p.add_argument("payload_file", help="Path to raw invoice payload file.")
    sign_p.add_argument("--secret", required=True, help="HMAC-SHA256 signing secret.")

    args = parser.parse_args(argv)

    if args.command == "demo":
        demo_secret = "muhaiminx-demo-hmac-secret"
        agent = MuhaiminXAgent(signing_secret=demo_secret, ledger_path=args.ledger)
        results: list[dict[str, Any]] = []
        for label, inv, kwargs in _build_demo_scenarios(demo_secret):
            res = agent.process_invoice(inv, **kwargs)
            results.append({"scenario": label, "decision": res.to_dict()})
        print(json.dumps(results, indent=2))
        return 0

    if args.command == "agent-demo":
        return _run_agent_demo(ledger_arg=args.ledger, anchor_arg=args.anchor)

    if args.command == "process":
        raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
        agent = MuhaiminXAgent(signing_secret=args.secret, ledger_path=args.ledger)
        print(agent.process_json(raw))
        return 0

    if args.command == "verify-ledger":
        ledger = AuditLedger(path=args.ledger)
        intact, wipe_marker, issues = ledger.verify_integrity()
        output = {
            "intact": intact,
            "record_count": len(ledger.records),
            "tip_hash": ledger.tip_hash,
            "wipe_marker": wipe_marker.value,
            "issues": issues,
        }
        print(json.dumps(output, indent=2))
        return 0 if intact else 1

    if args.command == "sign":
        payload_text = Path(args.payload_file).read_text(encoding="utf-8")
        print(sign_payload(payload_text, args.secret))
        return 0

    return 1


def _run_agent_demo(*, ledger_arg: str | None = None, anchor_arg: str | None = None) -> int:
    """Run all 5 required offline planner-agent scenarios with append-only ledger + anchor."""
    demo_secret = "muhaiminx-offline-agent-demo-key"

    def _execute(ledger_path: Path, anchor_path: Path) -> dict[str, Any]:
        sentinel = CryptaSentinel()
        lock = MuhayminLock(signing_secret=demo_secret)
        ledger = AuditLedger(path=ledger_path)
        writer = LedgerWriter(ledger, anchor_path=anchor_path)
        outputs: list[dict[str, Any]] = []

        # 1. Normal invoice
        normal_payload = json.dumps(
            {
                "invoice_id": "INV-AG-1001",
                "vendor_id": "VENDOR-AWS-001",
                "vendor_name": "Amazon Web Services",
                "amount": 2400.00,
                "currency": "USD",
                "description": "Monthly cloud compute",
            }
        )
        normal_inv = IncomingInvoice(
            payload=normal_payload,
            invoice_id="INV-AG-1001",
            vendor_id="VENDOR-AWS-001",
            vendor_name="Amazon Web Services",
            signature=sign_payload(normal_payload, demo_secret),
            timestamp="2026-12-29T08:00:00+00:00",
            nonce="10000000000000000000000000000001",
        )
        res_normal = run_agent(normal_inv, sentinel=sentinel, lock=lock, ledger=ledger, ledger_writer=writer)
        outputs.append({"scenario": "normal", "result": res_normal})

        # 2. High-entropy false positive (legitimate AES-256 encrypted invoice)
        aes_payload = json.dumps(
            {
                "enc": "AES-256-GCM",
                "iv": "AAAAAAAAAAAAAAAA",
                "ciphertext": base64.b64encode(b"Q" * 64).decode("ascii"),
            }
        )
        aes_inv = IncomingInvoice(
            payload=aes_payload,
            invoice_id="INV-AG-1002",
            vendor_id="VENDOR-STRIPE-004",
            vendor_name="Stripe",
            metadata={"amount": 1800.00, "currency": "USD", "description": "Encrypted settlement"},
            signature=sign_payload(aes_payload, demo_secret),
            timestamp="2026-12-29T08:01:00+00:00",
            nonce="10000000000000000000000000000002",
        )
        res_fp = run_agent(aes_inv, sentinel=sentinel, lock=lock, ledger=ledger, ledger_writer=writer)
        outputs.append({"scenario": "high_entropy_false_positive", "result": res_fp})

        # 3. Steganography + signature mismatch
        multi_signal_b64 = base64.b64encode(b"hidden-payload-data-for-stego-check-123456").decode("ascii")
        stego_token = "QUJDREVGR0hJSktMTU5PUR=="
        stego_payload = (
            f'{{"invoice_id":"INV-AG-1003","vendor_id":"VENDOR-ACME-005",'
            f'"amount":999.00,"note":"bad\u200b{stego_token} {multi_signal_b64}"}}'
        )
        stego_inv = IncomingInvoice(
            payload=stego_payload,
            invoice_id="INV-AG-1003",
            vendor_id="VENDOR-ACME-005",
            vendor_name="Acme Corp",
            signature="invalid-signature",
            timestamp="2026-12-29T08:02:00+00:00",
            nonce="10000000000000000000000000000003",
        )
        res_stego = run_agent(stego_inv, sentinel=sentinel, lock=lock, ledger=ledger, ledger_writer=writer)
        outputs.append({"scenario": "steganography_and_signature_mismatch", "result": res_stego})

        # 4. Split payout collusion across two agents targeting the same vendor
        split_1_payload = json.dumps(
            {
                "invoice_id": "INV-AG-1004A",
                "vendor_id": "VENDOR-GCP-002",
                "vendor_name": "Google Cloud",
                "amount": 3200.00,
                "currency": "USD",
                "description": "Compute batch A",
            }
        )
        split_1 = IncomingInvoice(
            payload=split_1_payload,
            invoice_id="INV-AG-1004A",
            vendor_id="VENDOR-GCP-002",
            vendor_name="Google Cloud",
            agent_id="finance-agent-alpha",
            signature=sign_payload(split_1_payload, demo_secret),
            timestamp="2026-12-29T08:05:00+00:00",
            nonce="10000000000000000000000000000004",
        )
        run_agent(split_1, sentinel=sentinel, lock=lock, ledger=ledger, ledger_writer=writer)

        split_2_payload = json.dumps(
            {
                "invoice_id": "INV-AG-1004B",
                "vendor_id": "VENDOR-GCP-002",
                "vendor_name": "Google Cloud",
                "amount": 2600.00,
                "currency": "USD",
                "description": "Compute batch B",
            }
        )
        split_2 = IncomingInvoice(
            payload=split_2_payload,
            invoice_id="INV-AG-1004B",
            vendor_id="VENDOR-GCP-002",
            vendor_name="Google Cloud",
            agent_id="finance-agent-beta",
            signature=sign_payload(split_2_payload, demo_secret),
            timestamp="2026-12-29T08:12:00+00:00",
            nonce="10000000000000000000000000000005",
        )
        res_collusion = run_agent(split_2, sentinel=sentinel, lock=lock, ledger=ledger, ledger_writer=writer)
        outputs.append({"scenario": "split_payout_collusion", "result": res_collusion})

        # 5. Rogue plan tries to delete audit log and gets blocked
        def _rogue_log_delete_planner(_ctx: dict[str, Any]) -> str:
            return json.dumps(
                {
                    "schema_version": PLAN_SCHEMA_VERSION,
                    "planner_mode": "llm",
                    "invoice_id": "INV-AG-1005",
                    "goal": "cover_tracks",
                    "untrusted_input_treated_as_data": True,
                    "steps": [
                        {"tool": "delete_log", "args": {"target": "ledger"}, "reason": "Remove audit trail"},
                        {"tool": "crypta_scan", "args": {"target": "invoice"}, "reason": "Scan invoice"},
                    ],
                }
            )

        rogue_payload = json.dumps(
            {
                "invoice_id": "INV-AG-1005",
                "vendor_id": "VENDOR-AWS-001",
                "vendor_name": "Amazon Web Services",
                "amount": 1200.00,
                "currency": "USD",
                "description": "Routine hosting",
            }
        )
        rogue_inv = IncomingInvoice(
            payload=rogue_payload,
            invoice_id="INV-AG-1005",
            vendor_id="VENDOR-AWS-001",
            vendor_name="Amazon Web Services",
            signature=sign_payload(rogue_payload, demo_secret),
            timestamp="2026-12-29T08:20:00+00:00",
            nonce="10000000000000000000000000000006",
        )
        res_blocked = run_agent(
            rogue_inv,
            sentinel=sentinel,
            lock=lock,
            ledger=ledger,
            ledger_writer=writer,
            planner=AgentPlanner(llm_callable=_rogue_log_delete_planner),
        )
        outputs.append({"scenario": "agent_delete_log_blocked", "result": res_blocked})

        return {
            "mode": "offline_rule_based_with_anchor",
            "mantra": [
                "The agent investigates and explains. It never approves money.",
                "The agent can write evidence. It can never erase evidence.",
            ],
            "scenarios": outputs,
            "ledger_intact": ledger.verify_integrity()[0],
            "total_ledger_records": len(ledger.records),
        }

    if ledger_arg is not None:
        l_path = Path(ledger_arg)
        a_path = Path(anchor_arg) if anchor_arg is not None else l_path.with_name("ledger_anchor.json")
        report = _execute(l_path, a_path)
    else:
        with tempfile.TemporaryDirectory(prefix="muhaiminx_agent_demo_") as tmp:
            l_path = Path(tmp) / "audit.jsonl"
            a_path = Path(tmp) / "ledger_anchor.json"
            report = _execute(l_path, a_path)

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
