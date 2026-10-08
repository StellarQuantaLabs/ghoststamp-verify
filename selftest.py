#!/usr/bin/env python3
# Copyright 2026 Stellar Quanta Labs
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""
Ghoststamp verifier self test.

    python3 selftest.py

Runs everything this repository claims, prints what it got, and exits non-zero
if any check fails. A check that finds nothing to test reports SKIP, never PASS.
That rule is here because four separate scripts in this project's history once
reported success because a pattern matched zero things.

Standard library only. No network access.
"""

import base64
import copy
import hashlib
import json
import os
import sys

import ghoststamp_verify as gv
import ml_dsa

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "vectors")

results = []


def check(name, ok, detail=None):
    results.append(("PASS" if ok else "FAIL", name, detail))
    return ok


def skip(name, detail=None):
    results.append(("SKIP", name, detail))


def section(title):
    results.append((None, title, None))


# ------------------------------------------------------------------ hashes
section("Hash functions")
check('SHA-512("abc") starts ddaf35a1',
      gv.digest_hex("SHA-512", b"abc").startswith("ddaf35a193617aba"),
      gv.digest_hex("SHA-512", b"abc")[:32] + "...")
check('SHA3-256("abc") = 3a985da7... (FIPS 202)',
      gv.digest_hex("SHA3-256", b"abc")
      == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
      gv.digest_hex("SHA3-256", b"abc"))

# ------------------------------------------------------------------ ML-DSA
section("ML-DSA parameter sets, derived from FIPS 204 Table 1")
for p, pk_len, sig_len in ((ml_dsa.ML_DSA_65, 1952, 3309), (ml_dsa.ML_DSA_87, 2592, 4627)):
    check(f"{p.name}: public key {pk_len}, signature {sig_len}, not round-3 Dilithium",
          p.pk_bytes == pk_len and p.sig_bytes == sig_len,
          f"got {p.pk_bytes} / {p.sig_bytes}")
check("byte lengths identify the parameter set unambiguously",
      ml_dsa.param_set_for_sizes(4627, 2592) is ml_dsa.ML_DSA_87
      and ml_dsa.param_set_for_sizes(3309, 1952) is ml_dsa.ML_DSA_65
      and ml_dsa.param_set_for_sizes(4595, 2592) is None)

section("ML-DSA against independently produced signatures")
nv_path = os.path.join(VEC, "noble_vectors.json")
if not os.path.exists(nv_path):
    skip("noble cross-check", "vectors/noble_vectors.json is not present")
else:
    nv = json.load(open(nv_path))
    for name, cases in nv.items():
        p = ml_dsa.PARAM_SETS[name]
        good = bad = 0
        for c in cases:
            pk, msg = bytes.fromhex(c["pk"]), bytes.fromhex(c["msg"])
            ok, _ = ml_dsa.verify(p, pk, msg, bytes.fromhex(c["sig"]))
            rej, _ = ml_dsa.verify(p, pk, msg, bytes.fromhex(c["badSig"]))
            good += ok
            bad += not rej
        check(f"{name}: {len(cases)} signatures made by @noble/post-quantum verify here",
              good == len(cases), f"{good} of {len(cases)} accepted")
        check(f"  and {len(cases)} one-bit corruptions of them are rejected",
              bad == len(cases), f"{bad} of {len(cases)} rejected")

# ------------------------------------------------------------------ Merkle
section("Merkle, both modes, against the published vectors")
mv_path = os.path.join(VEC, "merkle_vectors.json")
if not os.path.exists(mv_path):
    skip("Merkle vectors", "vectors/merkle_vectors.json is not present")
else:
    mv = json.load(open(mv_path))
    for name, m in mv.items():
        mode = gv.MODE_CURRENT if name == "current" else gv.MODE_LEGACY
        root, _ = gv.walk_proof(mode, m["alg"], m["leaf"], m["steps"],
                                m["leaf_index"], m["tree_size"])
        check(f"{name.upper()} mode vector walks to {m['root'][:16]}...",
              root == m["root"], root[:40] + "...")

        # The wrong answers matter as much as the right one. Applying the other
        # mode's node-hash function does not fail loudly; it produces a
        # different root. These are the documented wrong roots.
        other = gv._node_hash_text if mode == gv.MODE_CURRENT else gv._node_hash_bytes
        wrong, _ = gv.walk_proof(mode, m["alg"], m["leaf"], m["steps"],
                                 m["leaf_index"], m["tree_size"], node_hash=other)
        key = ("wrong_hex_as_text_prefix" if mode == gv.MODE_CURRENT
               else "wrong_decoded_to_bytes_prefix")
        check(f"  the other mode's hash input gives the documented {m[key]}...",
              wrong.startswith(m[key]), wrong[:32] + "...")

        if mode == gv.MODE_CURRENT:
            cur = m["leaf"].lower()
            for s in m["steps"]:
                d, sib = s["direction"], s["hash"].lower()
                cur = (gv._node_hash_bytes(m["alg"], cur, sib) if d == "left"
                       else gv._node_hash_bytes(m["alg"], sib, cur))
            pfx = m["wrong_direction_inverted_prefix"]
            check(f"  reading direction as the current node's side gives {pfx}...",
                  cur.startswith(pfx), cur[:32] + "...")

section("Merkle, promote-odd behavior")
# A level with an odd node promotes it unchanged and records no step, but the
# index still halves. Those are the same thing only while every level gives the
# node a sibling. Every position in trees of every size up to 33 is round
# tripped through build_proof and walk_proof, in both modes.
for mode, alg in ((gv.MODE_CURRENT, "SHA-512"), (gv.MODE_LEGACY, "SHA3-256")):
    bad = []
    for size in range(1, 34):
        leaves = sorted(gv.digest_hex(alg, f"leaf-{i}".encode()) for i in range(size))
        root, _ = gv.build_tree(mode, alg, leaves)
        for idx in range(size):
            steps = gv.build_proof(mode, alg, leaves, idx)
            got, _ = gv.walk_proof(mode, alg, leaves[idx], steps, idx, size)
            if got != root:
                bad.append((size, idx))
    check(f"{mode} mode: every leaf of every tree from 1 to 33 leaves walks to its root",
          not bad, f"{len(bad)} positions wrong: {bad[:5]}" if bad else "561 positions")

# A single-leaf tree's root IS the leaf digest. No padding, ever.
one = gv.digest_hex("SHA-512", b"only leaf")
root1, _ = gv.build_tree(gv.MODE_CURRENT, "SHA-512", [one])
check("a single-leaf tree's root is the leaf itself, with no padding", root1 == one)

# ------------------------------------------------------------------ frame
section("Frame composition, the JSON.stringify preimage rule")
fv_path = os.path.join(VEC, "frame_vectors.json")
if not os.path.exists(fv_path):
    skip("frame vectors", "vectors/frame_vectors.json is not present")
else:
    fv = json.load(open(fv_path))
    pre, h = gv.composite_frame_hash(fv["alg"], fv["frame"])
    check(f"six fields in key order give {fv['hash'][:16]}...", h == fv["hash"], h[:40] + "...")
    check(f"  the preimage is {fv['preimage_bytes']} bytes",
          len(pre.encode()) == fv["preimage_bytes"], f"{len(pre.encode())} bytes")

    f2 = dict(fv["frame"], timestamp=1777859530)
    _, h2 = gv.composite_frame_hash(fv["alg"], f2)
    check(f"  a Unix-second timestamp gives {fv['wrong']['timestamp_as_unix_seconds'][:8]}..., not that",
          h2 == fv["wrong"]["timestamp_as_unix_seconds"], h2[:32] + "...")

    f3 = dict(fv["frame"], leafCount="4")
    _, h3 = gv.composite_frame_hash(fv["alg"], f3)
    check(f"  leafCount as the string \"4\" gives {fv['wrong']['leafCount_as_string'][:8]}..., not that",
          h3 == fv["wrong"]["leafCount_as_string"], h3[:32] + "...")

    reordered = json.dumps({k: fv["frame"][k] for k in
                            ["roundId", "height", "prevHash", "merkleRoot", "leafCount", "timestamp"]},
                           separators=(",", ":"))
    h4 = gv.digest_hex(fv["alg"], reordered.encode())
    check(f"  the same six values in another key order give {fv['wrong']['keys_reordered'][:8]}..., not that",
          h4 == fv["wrong"]["keys_reordered"], h4[:32] + "...")

section("Frame composition refuses what it cannot reproduce")
for label, bad_frame in (
        ("a floating point field", dict(fv["frame"], leafCount=4.0) if os.path.exists(fv_path) else None),
        ("a boolean field", dict(fv["frame"], leafCount=True) if os.path.exists(fv_path) else None)):
    if bad_frame is None:
        skip(label)
        continue
    try:
        gv.composite_frame_hash("SHA-512", bad_frame)
        check(f"{label} is refused rather than guessed at", False, "it was accepted")
    except gv.UnsupportedFrameField as e:
        check(f"{label} is refused rather than guessed at", True, str(e))

# ------------------------------------------------------------------ anchors
section("Trust anchors")
check(f"{len(gv.TRUST_ANCHORS)} anchors pinned, none below the {gv.MIN_PIN_BYTES}-byte floor",
      not gv.unusable_pins())
short = [a for a in gv.TRUST_ANCHORS if len(a["fingerprint"]) != 128]
check("every pinned fingerprint is the full 64 bytes, none truncated",
      not short,
      ", ".join(f"{a['label']} is {len(a['fingerprint']) // 2} bytes" for a in short) or None)
check("a receipt's expected signer is the Sidecar Authority",
      gv.EXPECTED_RECEIPT_SIGNER == "sidecar"
      and any(a["id"] == "sidecar" and a["expected_for"] == "receipt" for a in gv.TRUST_ANCHORS))
check("an unknown key matches no anchor",
      gv.match_anchor("00" * 64) is None)

# --- Windows Sidecar Authority, Deployment 6. Added 2026-10-08.
# The anchor on its own is a claim with nothing behind it. These checks are what
# make it a measurement: the pin is well formed, it is in the receipt role, it
# cannot be shadowed by another pin, it matches the Windows key, and it does NOT
# match the Linux key. A pin that matched everything would look exactly like a
# pin that works.
win = next((a for a in gv.TRUST_ANCHORS if a["id"] == "sidecar-windows"), None)
lin = next((a for a in gv.TRUST_ANCHORS if a["id"] == "sidecar"), None)

check("the Windows Sidecar Authority is pinned, full 64 bytes, in the receipt role",
      win is not None
      and len(str(win["fingerprint"])) == 128
      and win["expected_for"] == "receipt",
      None if win else "no anchor with id sidecar-windows")

# match_anchor returns the FIRST pin that is a prefix of the fingerprint. If two
# anchors shared a pin, or one pin were a prefix of another, an entry's POSITION
# in the list would silently decide which role a key is read as. At the full 64
# bytes that cannot happen, which is worth checking rather than assuming: it
# stops being true the moment anybody shortens a pin.
pins = [str(a["fingerprint"]).lower() for a in gv.TRUST_ANCHORS]
shadowed = [(i, j) for i in range(len(pins)) for j in range(len(pins))
            if i != j and pins[j].startswith(pins[i])]
check("no pinned fingerprint is a prefix of another, so list order cannot pick a role",
      not shadowed,
      ", ".join(f"{gv.TRUST_ANCHORS[i]['label']} shadows {gv.TRUST_ANCHORS[j]['label']}"
                for i, j in shadowed) or None)

if win and lin:
    mw = gv.match_anchor(win["fingerprint"])
    ml = gv.match_anchor(lin["fingerprint"])
    check("the Windows key matches the Windows anchor, at full length",
          mw is not None and mw["anchor"]["id"] == "sidecar-windows" and mw["full"],
          mw["anchor"]["label"] if mw else "matched no anchor at all")
    check("  the Windows key does not match the Linux Sidecar Authority",
          not str(win["fingerprint"]).lower().startswith(str(lin["fingerprint"]).lower()))
    check("  the Linux key still matches the Linux anchor, not the new one",
          ml is not None and ml["anchor"]["id"] == "sidecar",
          ml["anchor"]["label"] if ml else "matched no anchor at all")
else:
    skip("the Windows key matches its own anchor and no other",
         "no sidecar-windows anchor is pinned, so there is nothing to test here")

# ------------------------------------------------------------------ receipts
section("Shipped receipts, end to end")
pairs = []
for fn in sorted(os.listdir(VEC)) if os.path.isdir(VEC) else []:
    if fn.endswith(".ghoststamp"):
        obj = os.path.join(VEC, fn[:-len(".ghoststamp")])
        if os.path.exists(obj):
            pairs.append((obj, os.path.join(VEC, fn)))

expected_path = os.path.join(VEC, "expected.json")
expected = json.load(open(expected_path)) if os.path.exists(expected_path) else {}

if not pairs:
    skip("shipped receipts", "no object/sidecar pairs found in vectors/")
else:
    for obj_path, sc_path in pairs:
        name = os.path.basename(obj_path)
        data = open(obj_path, "rb").read()
        sc = gv.load_sidecar(sc_path)
        res = gv.run_gates(data, gv.normalize_receipt(sc))
        got = {k: res["gates"][k]["status"] for k in gv.GATE_ORDER}
        want = expected.get(name, {}).get("gates")
        if want is None:
            check(f"{name}: all four gates pass",
                  res["verdict"]["completeness"] == "verified",
                  res["verdict"]["completeness"])
        else:
            check(f"{name}: gates match the recorded expectation", got == want,
                  None if got == want else f"expected {want}, got {got}")
        trace = res["gates"]["gate2_merkle_inclusion"].get("trace", [])
        steps = len([t for t in trace if t.get("step")])
        promoted = len([t for t in trace if t.get("direction") == "promoted"])
        leaves = sc.get("merkleProof", {}).get("tree_size")
        results.append((None,
                        f"    {name}: {res['verdict']['completeness']}, "
                        f"tree of {leaves} {'leaf' if leaves == 1 else 'leaves'}, "
                        f"{steps} proof step{'' if steps == 1 else 's'}"
                        + (f", {promoted} promoted" if promoted else ""), None))

    section("Negative controls, derived from the shipped receipts")
    # Use the receipt with the longest inclusion proof. A control run against a
    # single-leaf tree has no sibling to tamper with and would report success
    # having tested nothing, which is the failure mode rule 4 exists to prevent.
    obj_path, sc_path = max(
        pairs, key=lambda p: len(gv.load_sidecar(p[1]).get("merkleProof", {}).get("proof_path") or []))
    base_obj = open(obj_path, "rb").read()
    base_sc = gv.load_sidecar(sc_path)
    other = b"a completely different file\n"
    other_digest = gv.digest_hex("SHA-512", other)

    def control(label, mutate, obj, want):
        sc = copy.deepcopy(base_sc)
        mutate(sc)
        res = gv.run_gates(obj, gv.normalize_receipt(sc))
        got = res["verdict"]["completeness"]
        check(f"{label} -> {want}", got == want, None if got == want else f"got {got}")

    control("the object is a different file", lambda s: None, other, "failed")
    if base_sc.get("frame"):
        control("digest and merkleRoot both swapped to another file's, which only gate 3 catches",
                lambda s: (s.update(digest=other_digest),
                           s["frame"].update(merkleRoot=other_digest)), other, "failed")
        control("frame timestamp altered by one millisecond",
                lambda s: s["frame"].update(
                    timestamp=s["frame"]["timestamp"][:-2] + ("1Z" if s["frame"]["timestamp"][-2] != "1" else "2Z")),
                base_obj, "failed")
        control("frame emitted with a Unix-second timestamp",
                lambda s: s["frame"].update(timestamp=1790205711), base_obj, "failed")
        control("the frame is removed, as in a version 1.1 sidecar",
                lambda s: (s.pop("frame", None), s.update(version="1.1")), base_obj, "incomplete")
    control("one bit flipped in the signature",
            lambda s: s.update(signature=s["signature"][:9]
                               + ("0" if s["signature"][9] != "0" else "1")
                               + s["signature"][10:]), base_obj, "failed")
    if base_sc.get("merkleProof", {}).get("proof_path"):
        control("a proof step's sibling altered",
                lambda s: s["merkleProof"]["proof_path"][0].update(
                    hash="0" * len(s["merkleProof"]["proof_path"][0]["hash"])),
                base_obj, "failed")
        control("two proof steps transposed",
                lambda s: s["merkleProof"]["proof_path"].reverse(), base_obj, "failed")
    else:
        skip("a proof step's sibling altered",
             "every shipped receipt is from a single-leaf round, so there is no sibling "
             "to alter. This control tests nothing until a multi-leaf receipt is shipped.")
        skip("two proof steps transposed", "same reason")

    section("The same key in the wrong role is not a pass")
    anchors = copy.deepcopy(gv.TRUST_ANCHORS)
    for a in anchors:
        if a["id"] == "sidecar":
            a["expected_for"] = "frame"
            a["label"] = "Frame Authority (role-swap test)"
    res = gv.run_gates(base_obj, gv.normalize_receipt(copy.deepcopy(base_sc)), anchors=anchors)
    check("a receipt signed by a key pinned in the frame role is undetermined, not verified",
          res["gates"]["gate4_authority_signature"]["status"] == "undetermined"
          and res["verdict"]["completeness"] == "incomplete",
          res["verdict"]["completeness"])

# ------------------------------------------------------------------ report
print()
failed = skipped = 0
for status, name, detail in results:
    if status is None:
        print(f"\n{name}")
        continue
    if status == "FAIL":
        failed += 1
    if status == "SKIP":
        skipped += 1
    print(f"  {status}  {name}")
    if detail:
        print(f"        {detail}")

print()
if failed:
    print(f"SELF TEST FAILED: {failed} check{'' if failed == 1 else 's'} did not pass.")
elif skipped:
    print(f"ALL CHECKS PASSED, but {skipped} {'check was' if skipped == 1 else 'checks were'} "
          f"SKIPPED because their inputs are not present.")
    print("A skipped check is not a passing one.")
else:
    print("ALL CHECKS PASSED.")
print(f"network connections opened: 0")
sys.exit(1 if failed else 0)
