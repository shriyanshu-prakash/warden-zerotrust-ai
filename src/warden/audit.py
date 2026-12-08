import hashlib
import hmac
import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_AUDIT_LOG = os.environ.get("WARDEN_AUDIT_LOG", "audit.jsonl")
DEFAULT_HEAD_FILE = os.environ.get("WARDEN_AUDIT_HEAD", "audit.head")
AUDIT_HMAC_KEY = os.environ.get("WARDEN_AUDIT_KEY", "warden-default-integrity-key").encode("utf-8")
GENESIS_HASH = "0" * 64

_LOCK = threading.Lock()


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_chain_hash(prev_hash: str, core_record: dict[str, Any]) -> str:
    msg = f"{prev_hash}:{_canonical_json(core_record)}".encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def _compute_hmac(chain_hash: str) -> str:
    return hmac.new(AUDIT_HMAC_KEY, chain_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def _read_tail_state(log_path: Path) -> tuple[int, str]:
    if not log_path.exists() or log_path.stat().st_size == 0:
        return 0, GENESIS_HASH
    last_line = ""
    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if stripped:
                last_line = stripped
    if not last_line:
        return 0, GENESIS_HASH
    rec = json.loads(last_line)
    return int(rec["seq"]) + 1, str(rec["hash"])


def append_event(
    event_type: str,
    run_id: str,
    agent: str,
    tool: str,
    decision: str,
    reason: str,
    extra: dict[str, Any] | None = None,
    log_path: str | Path | None = None,
) -> dict[str, Any]:
    target = Path(log_path or os.environ.get("WARDEN_AUDIT_LOG", DEFAULT_AUDIT_LOG))
    head_target = Path(os.environ.get("WARDEN_AUDIT_HEAD", f"{target}.head"))
    target.parent.mkdir(parents=True, exist_ok=True)

    with _LOCK:
        seq, prev_hash = _read_tail_state(target)
        record: dict[str, Any] = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "run_id": run_id or "",
            "agent": agent or "unverified",
            "tool": tool,
            "decision": decision,
            "reason": reason,
        }
        if extra:
            for k, v in extra.items():
                if k not in ("seq", "ts", "prev_hash", "hash", "sig"):
                    record[k] = v

        chain_hash = _compute_chain_hash(prev_hash, record)
        sig = _compute_hmac(chain_hash)
        full_record = {**record, "prev_hash": prev_hash, "hash": chain_hash, "sig": sig}

        with target.open("a", encoding="utf-8") as f:
            f.write(_canonical_json(full_record) + "\n")
            f.flush()

        # Anchor head hash externally to detect tail truncation
        head_payload = {"seq": seq, "hash": chain_hash, "sig": sig}
        head_target.write_text(_canonical_json(head_payload) + "\n", encoding="utf-8")

        return full_record


def verify_log(log_path: str | Path, check_head: bool = True) -> tuple[bool, str]:
    path = Path(log_path)
    if not path.exists():
        return False, f"Audit log file not found: {path}"

    expected_seq = 0
    expected_prev = GENESIS_HASH
    last_hash = GENESIS_HASH
    last_seq = -1

    with path.open("r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                return False, f"Line {line_no}: malformed JSON ({e})"

            for req in ("seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev_hash", "hash", "sig"):
                if req not in rec:
                    return False, f"Line {line_no} (seq={rec.get('seq', '?')}): missing required field '{req}'"

            if rec["seq"] != expected_seq:
                return (
                    False,
                    f"Line {line_no} (seq={rec['seq']}): sequence mismatch (expected seq={expected_seq}; deletion, insertion, or reordering detected)",
                )

            if rec["prev_hash"] != expected_prev:
                return (
                    False,
                    f"Line {line_no} (seq={rec['seq']}): prev_hash mismatch (chain broken; deletion, insertion, or reordering detected)",
                )

            core = {k: v for k, v in rec.items() if k not in ("prev_hash", "hash", "sig")}
            recomputed_hash = _compute_chain_hash(expected_prev, core)
            if not hmac.compare_digest(rec["hash"], recomputed_hash):
                return (
                    False,
                    f"Line {line_no} (seq={rec['seq']}): payload hash mismatch (record modification detected)",
                )

            recomputed_sig = _compute_hmac(recomputed_hash)
            if not hmac.compare_digest(rec["sig"], recomputed_sig):
                return (
                    False,
                    f"Line {line_no} (seq={rec['seq']}): HMAC signature mismatch (unauthorized rewrite or forged hash detected)",
                )

            expected_prev = recomputed_hash
            last_hash = recomputed_hash
            last_seq = expected_seq
            expected_seq += 1

    if check_head:
        head_path = Path(os.environ.get("WARDEN_AUDIT_HEAD", f"{path}.head"))
        if head_path.exists():
            try:
                head = json.loads(head_path.read_text(encoding="utf-8").strip())
                if head.get("seq") != last_seq or not hmac.compare_digest(str(head.get("hash", "")), last_hash):
                    return (
                        False,
                        f"Tail truncation detected: log ends at seq={last_seq}, but anchored head expects seq={head.get('seq')}",
                    )
            except Exception as e:
                return False, f"Corrupted head anchor file: {e}"

    return True, f"OK: verified {expected_seq} tamper-evident records."


def export_siem(log_path: str | Path) -> str:
    path = Path(log_path)
    ecs_events = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            ecs_events.append(
                {
                    "@timestamp": rec["ts"],
                    "ecs.version": "8.11.0",
                    "event.kind": "alert" if rec["decision"] in ("BLOCK", "STEP_UP", "MONITOR") else "event",
                    "event.category": ["iam", "process"],
                    "event.action": f"mcp.tool.{rec['decision'].lower()}",
                    "event.outcome": "failure" if rec["decision"] == "BLOCK" else "success",
                    "user.name": rec["agent"],
                    "process.name": rec["tool"],
                    "trace.id": rec["run_id"],
                    "message": rec["reason"],
                    "warden": {
                        "seq": rec["seq"],
                        "resource": rec.get("resource", ""),
                        "classification": rec.get("classification", ""),
                        "signals": rec.get("signals", []),
                        "policy_ids": rec.get("policy_ids", []),
                        "risk_score": rec.get("risk_score", 0.0),
                        "hash": rec["hash"],
                    },
                }
            )
    return json.dumps(ecs_events, indent=2)


def show_human(log_path: str | Path) -> None:
    path = Path(log_path)
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            print(
                f"[{rec['seq']:04d}] {rec['ts']} | run={rec['run_id'][:8] or '-'} | "
                f"agent={rec['agent']:<8} | tool={rec['tool']:<22} | {rec['decision']:<7} | {rec['reason']}"
            )


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 2 or args[0] not in ("verify", "export-siem", "view"):
        print("Usage: warden-audit <verify|export-siem|view> <audit.jsonl>", file=sys.stderr)
        return 2

    cmd, log_file = args[0], args[1]
    if cmd == "verify":
        ok, msg = verify_log(log_file)
        print(msg)
        return 0 if ok else 1
    if cmd == "export-siem":
        print(export_siem(log_file))
        return 0
    if cmd == "view":
        show_human(log_file)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())