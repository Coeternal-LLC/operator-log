"""Operator log tools: verify the chain and signatures, scan for personal data, append entries.

  python tools/oplog.py verify     chain, registry and signature checks
  python tools/oplog.py pii        fail if personal data appears anywhere in the log
  python tools/oplog.py status     current status of each entry, derived from later refers_to entries
  python tools/oplog.py append --kind K --operation O --operator NAME --system S --via V --action A
                               [--agent X] [--amount A] [--outcome O] [--basis B] [--refers-to SEQ:RELATION]
                               [--reference R] [--source S] [--source-id ID] [--time ISO] [--time-quality Q]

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
SCHEMA = "coeternal.operator.entry/v1"
VOCAB = {
    "kind": {"action", "decision", "attestation"},
    "operation": {"create", "update", "delete", "publish", "configure", "transfer", "pay", "share", "sign",
                  "approve", "authenticate", "deploy", "build", "run", "read", "cancel", "decide", "attest"},
    "time_quality": {"exact", "minute", "estimated"},
    "outcome": {"success", "failure", "pending", "unknown", "other"},
    "basis": {"observed", "reported", "inferred"},
}
RELATIONS = {"corrects", "abandons", "supersedes", "completes", "reverts"}
REQUIRED = ("schema", "seq", "prev_entry_sha256", "time", "time_quality", "recorded_at", "kind", "operation",
            "action", "operator", "agent", "system", "via", "amount", "outcome", "basis", "refers_to",
            "reference", "source", "source_id", "entry_sha256", "signature")


def check_fields(entries: list[dict]) -> list[str]:
    problems = []
    for e in entries:
        if e.get("schema") != SCHEMA:
            problems.append(f"entry seq {e.get('seq')}: schema is not {SCHEMA}")
            continue
        missing = [f for f in REQUIRED if f not in e]
        extra = [f for f in e if f not in REQUIRED]
        if missing or extra:
            problems.append(f"entry seq {e['seq']}: missing {missing} extra {extra}")
        for f, allowed in VOCAB.items():
            if e.get(f) not in allowed:
                problems.append(f"entry seq {e['seq']}: {f}={e.get(f)!r} not in {sorted(allowed)}")
        r = e.get("refers_to")
        if r is not None and (not isinstance(r, dict) or r.get("relation") not in RELATIONS
                              or not isinstance(r.get("seq"), int) or not 0 <= r["seq"] < e["seq"]):
            problems.append(f"entry seq {e['seq']}: bad refers_to {r!r}")
    return problems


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
    problems += check_fields(entries)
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


def status() -> int:
    entries = load(ENTRIES)
    state = {e["seq"]: "open" for e in entries}
    names = {"corrects": "corrected", "abandons": "abandoned", "supersedes": "superseded",
             "completes": "completed", "reverts": "reverted"}
    for e in entries:
        r = e.get("refers_to")
        if r:
            state[r["seq"]] = f"{names[r['relation']]} by {e['seq']}"
    for e in entries:
        print(f"{e['seq']:>3} {e['time'][11:19]} {e['kind']:<11} {state[e['seq']]:<18} {e['action'][:70]}")
    return 0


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
    now = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="seconds")
    refers = None
    if args.refers_to:
        seq, rel = args.refers_to.split(":")
        refers = {"seq": int(seq), "relation": rel}
    rec = {"schema": SCHEMA, "seq": prev["seq"] + 1 if prev else 0,
           "prev_entry_sha256": prev["entry_sha256"] if prev else None, "time": args.time or now,
           "time_quality": args.time_quality, "recorded_at": now, "kind": args.kind, "operation": args.operation,
           "action": args.action, "operator": args.operator, "agent": args.agent, "system": args.system,
           "via": args.via, "amount": args.amount, "outcome": args.outcome, "basis": args.basis,
           "refers_to": refers, "reference": args.reference, "source": args.source, "source_id": args.source_id}
    rec["entry_sha256"] = body_hash(rec)
    rec["signature"] = None
    problems = check_fields([rec])
    if problems:
        print("\n".join(problems))
        return 1
    with ENTRIES.open("ab") as f:
        f.write(canonical(rec) + b"\n")
    print(rec["seq"], rec["entry_sha256"])
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    for c in ("verify", "pii", "status"):
        sub.add_parser(c)
    a = sub.add_parser("append")
    for f in ("kind", "operation", "operator", "system", "via", "action"):
        a.add_argument(f"--{f}", required=True)
    for f in ("agent", "amount", "refers-to", "reference", "source", "source-id", "time"):
        a.add_argument(f"--{f}")
    a.add_argument("--outcome", default="success")
    a.add_argument("--basis", default="observed")
    a.add_argument("--time-quality", default="exact")
    args = p.parse_args()
    sys.exit({"verify": verify, "pii": pii, "status": status}.get(args.cmd, lambda: append(args))())
