"""Operator log tools: verify the chain and signatures, scan for personal data, append entries.

  python tools/oplog.py verify     chain, registry and signature checks
  python tools/oplog.py pii        fail if personal data appears anywhere in the log
  python tools/oplog.py append --operator NAME --where W --action A [--agent X] [--reference R]
                                   [--source S] [--source-id ID] [--time ISO] [--time-quality Q]

Each entry's entry_sha256 is sha256 over canonical JSON (sorted keys, compact separators) of every
field except entry_sha256 and signature. prev_entry_sha256 links entries. A signature is an SSH
signature (ssh-keygen -Y sign, namespace coeternal-operator) over the entry_sha256 hex string,
made with a key that operators.jsonl lists as valid for that operator at the entry's time.
Stdlib only; signature checks also need ssh-keygen.
"""
import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRIES = ROOT / "entries.jsonl"
REGISTRY = ROOT / "operators.jsonl"
ALLOWED = json.loads((ROOT / "tools" / "allowed_addresses.json").read_text())
NAMESPACE = "coeternal-operator"
UNHASHED = ("entry_sha256", "signature")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def body_hash(rec: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in rec.items() if k not in UNHASHED})).hexdigest()


def load(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def check_chain(recs: list[dict], hash_field: str, prev_field: str, label: str) -> list[str]:
    problems, prev = [], None
    for i, r in enumerate(recs):
        if body_hash(r) != r[hash_field]:
            problems.append(f"{label} seq {r.get('seq')}: hash mismatch")
        if r.get(prev_field) != prev or r.get("seq") != i:
            problems.append(f"{label} seq {r.get('seq')}: broken chain")
        prev = r[hash_field]
    return problems


def keys_at(registry: list[dict], operator: str, when: str) -> list[str]:
    """Public keys valid for operator at ISO time `when`, replaying add/rotate/revoke."""
    active = {}
    for r in registry:
        if r["time"] > when:
            break
        if r["operator"] != operator:
            continue
        if r["op"] == "add":
            active[r["public_key"]] = True
        elif r["op"] == "rotate":
            active.pop(r.get("old_public_key"), None)
            active[r["public_key"]] = True
        elif r["op"] == "revoke":
            active.pop(r["public_key"], None)
    return list(active)


def ssh_verify(public_key: str, operator: str, message: str, signature: str) -> bool:
    with tempfile.TemporaryDirectory() as d:
        allowed, sig = Path(d) / "allowed", Path(d) / "sig"
        allowed.write_text(f"{operator} namespaces=\"{NAMESPACE}\" {public_key}\n")
        sig.write_text(signature)
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", operator, "-n", NAMESPACE,
                            "-s", str(sig)], input=message.encode(), capture_output=True)
        return r.returncode == 0


def verify() -> int:
    entries, registry = load(ENTRIES), load(REGISTRY)
    problems = check_chain(entries, "entry_sha256", "prev_entry_sha256", "entry")
    problems += check_chain(registry, "entry_sha256", "prev_entry_sha256", "registry")
    # registry: every change after the first must be signed by an operator already active
    for i, r in enumerate(registry):
        signer = r.get("signed_by")
        keys = [r["public_key"]] if i == 0 else keys_at(registry[:i], signer, r["time"])
        if not r.get("signature") or not any(ssh_verify(k, signer, r["entry_sha256"], r["signature"]) for k in keys):
            problems.append(f"registry seq {r['seq']}: missing or invalid signature")
    signed = unsigned = 0
    for e in entries:
        if not e.get("signature"):
            unsigned += 1
            continue
        keys = keys_at(registry, e["operator"], e["time"])
        if any(ssh_verify(k, e["operator"], e["entry_sha256"], e["signature"]) for k in keys):
            signed += 1
        else:
            problems.append(f"entry seq {e['seq']}: invalid signature for {e['operator']}")
    print("\n".join(problems) or f"ok: {len(entries)} entries ({signed} signed, {unsigned} unsigned), "
                                   f"{len(registry)} registry entries")
    return 1 if problems else 0


PII = [
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email address"),
    (re.compile(r"\bending\s+\d{4}\b|\b\d{13,19}\b"), "card number or digits"),
    (re.compile(r"\bSpark\s+\d+"), "private mailbox reference"),
    (re.compile(r"wearsshoes's projects"), "personal workspace name"),
    (re.compile(r"claude\.ai/code/session_"), "private session link"),
]
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")


def pii() -> int:
    allowed = {a.lower() for a in ALLOWED}
    problems = []
    for path in (ENTRIES, REGISTRY):
        for n, line in enumerate(path.read_text().splitlines() if path.exists() else [], 1):
            for rx, what in PII:
                if rx.search(line):
                    problems.append(f"{path.name}:{n}: {what}")
            for a in ADDRESS.findall(line):
                if a.lower() not in allowed:
                    problems.append(f"{path.name}:{n}: address {a} not in tools/allowed_addresses.json")
    print("\n".join(problems) or "ok: no personal data found")
    return 1 if problems else 0


def append(args) -> int:
    entries = load(ENTRIES)
    prev = entries[-1] if entries else None
    when = args.time or datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="seconds")
    rec = {"schema": "coeternal.operator.entry/v0", "seq": prev["seq"] + 1 if prev else 0,
           "prev_entry_sha256": prev["entry_sha256"] if prev else None, "time": when,
           "time_quality": args.time_quality, "operator": args.operator, "agent": args.agent, "where": args.where,
           "action": args.action, "reference": args.reference, "source": args.source, "source_id": args.source_id}
    rec["entry_sha256"] = body_hash(rec)
    rec["signature"] = None
    with ENTRIES.open("ab") as f:
        f.write(canonical(rec) + b"\n")
    print(rec["seq"], rec["entry_sha256"])
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify")
    sub.add_parser("pii")
    a = sub.add_parser("append")
    for f in ("operator", "where", "action"):
        a.add_argument(f"--{f}", required=True)
    for f in ("agent", "reference", "source", "source-id", "time"):
        a.add_argument(f"--{f}")
    a.add_argument("--time-quality", default="exact")
    args = p.parse_args()
    sys.exit({"verify": verify, "pii": pii}.get(args.cmd, lambda: append(args))())
