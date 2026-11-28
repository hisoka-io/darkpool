#!/usr/bin/env python3
"""Real-proof harness for the universal circle spend.

For each example policy circuit: prove it with native bb (target noir-recursive), feed its VK and proof into
circle_transfer, prove the outer with native bb (target evm) and verify. Then run the rejection cases, each of
which must fail at nargo execute or at bb verify. Prints one line per case and exits non-zero if any case
disagrees with its expectation. Needs nargo, bb (BB_NATIVE_PATH or PATH) and GNU time.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
OUT = HERE / "out"
BB = os.environ.get("BB_NATIVE_PATH", "bb")
FIELD_BYTES = 32
VK_LEN, PROOF_LEN, PI_LEN = 115, 458, 3

CX = "0x085ed469c9a9f102b6d4f6f909b8ceaf6ca49b39759ac2e0feb7e0aada8b7111"
CY = "0x245e25ab2bd42f0280a5ade750828dd6868f5225ae798d6b51c676f519c8f4e8"
RECIPIENT = {
    "x": "0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8",
    "y": "0x02d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdc",
}
ASSET = "0x1234567890123456789012345678901234567890"
NULLIFIER = "0x2761654f0b4e9f47ac9bafe900c723ead042a888da718a34b6ecc8036850755e"
CIRCLE_ID = "7"
HIDDEN = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"  # trufflehog:ignore


def note(value, owner, psi, parents, conditions="0"):
    return {
        "note_version": "1",
        "asset_id": ASSET,
        "note_type": "0",
        "conditions_hash": conditions,
        "value": str(value),
        "owner": owner,
        "psi": psi,
        "parents": parents,
    }


OWNER = "0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785"
MEMO = note(40, "0x1113074e2fb269d979ad2b64e6fe70b1967c67b007b706600603b847306aefe3",
            "0x017131231dbfc29f6bdfb775d6e859c148b7379acc2844380ff9f824fa7073ad", HIDDEN)


def change(conditions, value=60, owner=OWNER):
    return note(value, owner, "0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b", "0", conditions)


def spent(conditions, value=100):
    return note(value, OWNER, "0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731", "0", conditions)


def path(depth, first):
    return [first] + ["0"] * (depth - 1)


def policy_inputs(name, cond, nullifier=NULLIFIER, memo=MEMO, change_note=None, spent_note=None):
    base = {"circle_id": CIRCLE_ID, "nullifier": nullifier, "spent_note": spent_note or spent(cond),
            "memo_note": memo, "change_note": change_note or change(cond)}
    if name == "policy_payroll":
        return {**base, "line_index": "0", "line_path": path(32, "0x0def"), "period": "202611"}
    base = {**base, "member_index": "0", "member_path": path(16, "0x0abc"), "asset_id": ASSET, "cap": "1000"}
    if name == "policy_heavy":
        base["work_seed"] = "5"
    return base


def toml_value(v):
    if isinstance(v, dict):
        raise TypeError("tables are emitted by toml_dump")
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    return f'"{v}"'


def toml_dump(inputs):
    flat = [f"{k} = {toml_value(v)}" for k, v in inputs.items() if not isinstance(v, dict)]
    tables = [f"[{k}]\n" + "\n".join(f"{kk} = {toml_value(vv)}" for kk, vv in v.items())
              for k, v in inputs.items() if isinstance(v, dict)]
    return "\n".join(flat) + "\n\n" + "\n\n".join(tables) + "\n"


def run(cmd, log, timed=False):
    if timed:
        cmd = ["/usr/bin/time", "-v"] + cmd
    t0 = time.time()
    p = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    elapsed = time.time() - t0
    log.write(f"$ {' '.join(cmd)}\n{p.stdout}{p.stderr}\nrc={p.returncode} wall={elapsed:.2f}s\n\n")
    log.flush()
    rss = re.search(r"Maximum resident set size \(kbytes\): (\d+)", p.stderr)
    return p, elapsed, (int(rss.group(1)) // 1024 if rss else None)


def execute(pkg, inputs, tag, log):
    prover = HERE / pkg / f"Prover-{tag}.toml"
    prover.write_text(toml_dump(inputs))
    try:
        p, _, _ = run(["nargo", "execute", "--package", pkg, "-p", f"Prover-{tag}", tag], log)
    finally:
        prover.unlink()
    out = re.search(r"Circuit output: (.*)", p.stdout + p.stderr)
    return p.returncode, (out.group(1).strip() if out else ""), p.stdout + p.stderr


def fields(path_):
    raw = path_.read_bytes()
    return ["0x" + raw[i:i + FIELD_BYTES].hex() for i in range(0, len(raw), FIELD_BYTES)]


def policy_key(pkg, log):
    """(vk_hash, params_hash) before any proof: the key hash from the bytecode, params from a dry execute (params
    never depend on the notes)."""
    od = OUT / f"key-{pkg}"
    p, _, _ = run([BB, "write_vk", "-b", f"target/{pkg}.json", "-o", str(od), "-t", "noir-recursive"], log)
    if p.returncode != 0:
        raise RuntimeError(f"{pkg} write_vk failed rc={p.returncode}")
    rc, output, text = execute(pkg, policy_inputs(pkg, "0"), f"params-{pkg}", log)
    if rc != 0:
        raise RuntimeError(f"{pkg} execute failed: {text[-400:]}")
    return fields(od / "vk_hash")[0], re.findall(r"0x[0-9a-fA-F]+", output)[0]


def prove_policy(pkg, tag, log, cond, **notes):
    rc, output, text = execute(pkg, policy_inputs(pkg, cond, **notes), tag, log)
    if rc != 0:
        raise RuntimeError(f"{pkg} execute failed: {text[-400:]}")
    params_hash = re.findall(r"0x[0-9a-fA-F]+", output)[0]
    od = OUT / tag
    od.mkdir(parents=True, exist_ok=True)
    p, wall, rss = run([BB, "prove", "-b", f"target/{pkg}.json", "-w", f"target/{tag}.gz", "-o", str(od),
                        "-t", "noir-recursive", "--write_vk"], log, timed=True)
    if p.returncode != 0:
        raise RuntimeError(f"{pkg} prove failed rc={p.returncode}")
    vk, proof, pis = fields(od / "vk"), fields(od / "proof"), fields(od / "public_inputs")
    vk_hash = fields(od / "vk_hash")[0]
    if (len(vk), len(proof), len(pis)) != (VK_LEN, PROOF_LEN, PI_LEN):
        raise RuntimeError(f"{pkg} recursion widths vk={len(vk)} proof={len(proof)} pi={len(pis)}")
    return {"params_hash": params_hash, "vk": vk, "proof": proof, "vk_hash": vk_hash, "pis": pis,
            "prove_s": wall, "rss_mb": rss, "cond": cond}


def conditions(vk_hash, params_hash, log, tag):
    rc, output, text = execute("conditions_tool",
                               {"circle_id": CIRCLE_ID, "policy_vk_hash": vk_hash, "params_hash": params_hash},
                               tag, log)
    if rc != 0:
        raise RuntimeError(f"conditions_tool failed: {text[-400:]}")
    return re.findall(r"0x[0-9a-fA-F]+", output)[0]


def outer_inputs(cond, vk_hash, params_hash, vk, proof, memo=MEMO, change_note=None):
    return {
        "compliance_pubkey_x": CX, "compliance_pubkey_y": CY,
        "spend_scalar": "789", "old_note_index": "0", "old_note_path": ["0"] * 32,
        "memo_eph": "15", "change_eph": "9",
        "circle_id": CIRCLE_ID, "policy_vk_hash": vk_hash, "params_hash": params_hash,
        "policy_vk": vk, "policy_proof": proof,
        "recipient_spend_pub": RECIPIENT, "recipient_view_pub": RECIPIENT,
        "old_note": spent(cond), "memo_note": memo, "change_note": change_note or change(cond),
    }


def outer(inputs, tag, log):
    """Returns (stage, verified, prove_s, rss_mb, vk_hash, reason): stage is 'execute' when nargo rejects."""
    rc, _, text = execute("circle_transfer", inputs, tag, log)
    if rc != 0:
        why = re.search(r"error: (.*)", text)
        return "execute", False, None, None, None, why.group(1).strip() if why else text[-200:]
    od = OUT / tag
    od.mkdir(parents=True, exist_ok=True)
    p, wall, rss = run([BB, "prove", "-b", "target/circle_transfer.json", "-w", f"target/{tag}.gz", "-o", str(od),
                        "-t", "evm", "--write_vk"], log, timed=True)
    if p.returncode != 0:
        return "prove", False, wall, rss, None, "bb prove aborted"
    v, _, _ = run([BB, "verify", "-k", str(od / "vk"), "-p", str(od / "proof"), "-i", str(od / "public_inputs"),
                   "-t", "evm"], log)
    vk_hash = fields(od / "vk_hash")[0] if (od / "vk_hash").exists() else None
    return "verify", v.returncode == 0, wall, rss, vk_hash, "" if v.returncode == 0 else "bb verify rejected"


def main():
    OUT.mkdir(exist_ok=True)
    log = open(OUT / "harness.log", "w")
    results, ok = [], True

    def record(case, expect_ok, got_ok, **kw):
        nonlocal ok
        agree = expect_ok == got_ok
        ok = ok and agree
        results.append({"case": case, "expect_ok": expect_ok, "got_ok": got_ok, "agree": agree, **kw})
        print(json.dumps(results[-1]), flush=True)

    p, _, _ = run(["nargo", "compile", "--workspace"], log)
    if p.returncode != 0:
        print("compile failed; see out/harness.log")
        return 1
    blank, _, _ = run([BB, "write_vk", "-b", "target/circle_transfer.json", "-o", str(OUT / "blank"), "-t", "evm"],
                      log)
    blank_vk_hash = fields(OUT / "blank" / "vk_hash")[0] if blank.returncode == 0 else None
    print(json.dumps({"outer_vk_hash_from_bytecode": blank_vk_hash}), flush=True)

    pol = {}
    for pkg in ["policy_members", "policy_payroll", "policy_heavy"]:
        vk_hash, params_hash = policy_key(pkg, log)
        pol[pkg] = prove_policy(pkg, pkg, log, conditions(vk_hash, params_hash, log, f"cond-{pkg}"))
        if pol[pkg]["vk_hash"] != vk_hash or pol[pkg]["params_hash"] != params_hash:
            raise RuntimeError(f"{pkg} proven key or params differ from the bytecode key")
        print(json.dumps({"inner": pkg, "vk_hash": pol[pkg]["vk_hash"], "prove_s": round(pol[pkg]["prove_s"], 2),
                          "rss_mb": pol[pkg]["rss_mb"]}), flush=True)

    outer_hashes = set()
    for pkg, pr in pol.items():
        stage, good, wall, rss, vkh, why = outer(outer_inputs(pr["cond"], pr["vk_hash"], pr["params_hash"], pr["vk"],
                                                             pr["proof"]), f"outer-{pkg}", log)
        outer_hashes.add(vkh)
        record(f"honest spend with {pkg}", True, good, stage=stage, reason=why, prove_s=round(wall or 0, 2),
               rss_mb=rss, outer_vk_hash=vkh)
    record("one outer VK for every policy and for the bytecode-only key", True,
           len(outer_hashes) == 1 and blank_vk_hash in outer_hashes, outer_vk_hashes=sorted(h or "" for h in
                                                                                             outer_hashes))

    def reject(case, pkg_proof, inputs_kw, tag):
        stage, good, _, _, _, why = outer(outer_inputs(vk=pkg_proof["vk"], proof=pkg_proof["proof"], **inputs_kw),
                                          tag, log)
        record(case, False, good, stage=stage, reason=why)

    m, pay = pol["policy_members"], pol["policy_payroll"]
    bad_hash = hex(int(m["vk_hash"], 16) + 1)
    cond_bad = conditions(bad_hash, m["params_hash"], log, "cond-badhash")
    reject("key hash that the VK does not hash to",
           prove_policy("policy_members", "members-badhash", log, cond_bad),
           {"cond": cond_bad, "vk_hash": bad_hash, "params_hash": m["params_hash"]}, "reject-key-hash")

    reject("self-consistent foreign policy against this circle's note",
           prove_policy("policy_payroll", "payroll-on-members-note", log, m["cond"]),
           {"cond": m["cond"], "vk_hash": pay["vk_hash"], "params_hash": pay["params_hash"]},
           "reject-foreign-circle-open")

    cond_mixed = conditions(m["vk_hash"], pay["params_hash"], log, "cond-mixed")
    reject("foreign circle's VK and proof under this circle's key hash",
           prove_policy("policy_payroll", "payroll-mixed", log, cond_mixed),
           {"cond": cond_mixed, "vk_hash": m["vk_hash"], "params_hash": pay["params_hash"]}, "reject-foreign-vk")

    member_kw = {"cond": m["cond"], "vk_hash": m["vk_hash"], "params_hash": m["params_hash"]}
    reject("policy proof made for another spend",
           prove_policy("policy_members", "replay-members", log, m["cond"], nullifier=hex(int(NULLIFIER, 16) + 1)),
           member_kw, "reject-replayed-policy")

    reject("policy proof that judged a different input note",
           prove_policy("policy_members", "other-input-members", log, m["cond"],
                        spent_note=spent(m["cond"], value=999)),
           member_kw, "reject-other-input")

    drain_memo = {**MEMO, "value": "0"}
    drain_change = change(m["cond"], value=100, owner="0xdead")
    reject("change sent to another owner (members policy ignores the change)",
           prove_policy("policy_members", "drain-members", log, m["cond"], memo=drain_memo, change_note=drain_change),
           {**member_kw, "memo": drain_memo, "change_note": drain_change}, "reject-change-owner")

    plain_change = change("0")
    reject("change that drops the circle condition",
           prove_policy("policy_members", "drop-members", log, m["cond"], change_note=plain_change),
           {**member_kw, "change_note": plain_change}, "reject-change-drops-condition")

    tampered = list(m["proof"])
    tampered[40] = hex((int(tampered[40], 16) + 1))
    reject("tampered policy proof (commitment word)", {"vk": m["vk"], "proof": tampered}, member_kw,
           "reject-tampered-proof")

    tampered = list(m["proof"])
    tampered[150] = hex((int(tampered[150], 16) + 1))
    reject("tampered policy proof (sumcheck scalar word)", {"vk": m["vk"], "proof": tampered}, member_kw,
           "reject-tampered-scalar")

    (OUT / "results.json").write_text(json.dumps(results, indent=2))
    print("ALL CASES AGREE" if ok else "SOME CASES DISAGREE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
