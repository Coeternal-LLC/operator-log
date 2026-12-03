"""Signing round trip on a scratch copy of the log: registry, SSH signatures, SLH-DSA keys."""
import base64
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_tool(tmp_path):
    shutil.copytree(ROOT / "tools", tmp_path / "tools")
    spec = importlib.util.spec_from_file_location("oplog", tmp_path / "tools" / "oplog.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def ssh_key(tmp_path, name):
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return key, " ".join((tmp_path / f"{name}.pub").read_text().split()[:2])


def ssh_sign(key, message):
    r = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "coeternal-operator"],
                       input=message.encode(), capture_output=True, check=True)
    return r.stdout.decode()


def registry_entry(m, seq, prev, op, operator, public_key, signed_by, time="2026-12-01T00:00:00+00:00"):
    r = {"schema": "coeternal.operator.registry/v0", "seq": seq, "prev_entry_sha256": prev, "time": time,
         "op": op, "operator": operator, "role": "operator", "public_key": public_key, "signed_by": signed_by}
    r["entry_sha256"] = m.body_hash(r)
    r["signatures"] = []
    return r


def write(path, recs, m):
    path.write_bytes(b"".join(m.canonical(r) + b"\n" for r in recs))


def test_ssh_round_trip(tmp_path):
    m = load_tool(tmp_path)
    key, pub = ssh_key(tmp_path, "op")
    reg = registry_entry(m, 0, None, "add", "Ada", pub, "Ada")
    write(m.REGISTRY, [reg], m)
    (tmp_path / "s0").write_text(ssh_sign(key, reg["entry_sha256"]))
    assert m.attach("registry", 0, str(tmp_path / "s0")) == 0
    m.ENTRIES.write_text("")
    args = type("A", (), dict(kind="action", operation="run", operator="Ada", system="x", via="y", action="test",
                              agent=None, amount=None, outcome="success", basis="observed", refers_to=None,
                              reference=None, source=None, source_id=None, time="2026-12-02T00:00:00+00:00",
                              time_quality="exact"))
    assert m.append(args) == 0
    e = m.load(m.ENTRIES)[0]
    (tmp_path / "s1").write_text(ssh_sign(key, e["entry_sha256"]))
    assert m.attach("entry", 0, str(tmp_path / "s1")) == 0
    assert m.verify() == 0
    other, _ = ssh_key(tmp_path, "other")
    (tmp_path / "s2").write_text(ssh_sign(other, e["entry_sha256"]))
    assert m.attach("entry", 0, str(tmp_path / "s2")) == 1


def test_second_algorithm_becomes_required(tmp_path):
    slh = pytest.importorskip("pqcrypto.sign.slh_dsa_sha2_128s")
    m = load_tool(tmp_path)
    key, pub = ssh_key(tmp_path, "op")
    pk, sk = slh.keygen()
    slh_pub = "slh-dsa-sha2-128s " + base64.b64encode(pk).decode()
    r0 = registry_entry(m, 0, None, "add", "Ada", pub, "Ada")
    r0["signatures"] = [{"alg": "ssh-ed25519", "public_key": pub, "sig": ssh_sign(key, r0["entry_sha256"])}]
    r1 = registry_entry(m, 1, r0["entry_sha256"], "add", "Ada", slh_pub, "Ada", "2026-12-01T01:00:00+00:00")
    r1["signatures"] = [{"alg": "ssh-ed25519", "public_key": pub, "sig": ssh_sign(key, r1["entry_sha256"])}]
    write(m.REGISTRY, [r0, r1], m)
    e = {"schema": m.SCHEMA, "seq": 0, "prev_entry_sha256": None, "time": "2026-12-02T00:00:00+00:00",
         "time_quality": "exact", "recorded_at": "2026-12-02T00:00:00+00:00", "kind": "action", "operation": "run",
         "action": "t", "operator": "Ada", "agent": None, "system": "x", "via": "y", "amount": None,
         "outcome": "success", "basis": "observed", "refers_to": None, "reference": None, "source": None,
         "source_id": None}
    e["entry_sha256"] = m.body_hash(e)
    e["signatures"] = [{"alg": "ssh-ed25519", "public_key": pub, "sig": ssh_sign(key, e["entry_sha256"])}]
    write(m.ENTRIES, [e], m)
    assert m.verify() == 1  # Ada now has an SLH-DSA key, so her entries need that signature too
    sig = slh.sign(sk, e["entry_sha256"].encode(), context=b"coeternal-operator")
    e["signatures"].append({"alg": "slh-dsa-sha2-128s", "public_key": slh_pub, "sig": base64.b64encode(sig).decode()})
    write(m.ENTRIES, [e], m)
    assert m.verify() == 0
