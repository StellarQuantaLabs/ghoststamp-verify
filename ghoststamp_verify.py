#!/usr/bin/env python3
# Copyright 2026 Stellar Quanta Labs
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""
Ghoststamp four-gate verification.

Standard library only. No pip install, no vendored third-party source, no
network access at any point. hashlib supplies SHA-512 and SHA3-256; ml_dsa.py
beside this file supplies ML-DSA verification written from FIPS 204.

THE FOUR GATES

  1  Object integrity     the file hashes to the digest the receipt records
  2  Merkle inclusion     that digest is a leaf of the round's tree
  3  Frame composition    the round's Merkle root is inside the signed frame
  4  Authority signature  a published authority signed that frame

Gate 3 is the hinge. Without it gates 2 and 4 are two true statements that are
not attached to each other: a root, and a signature over something. Swap the
digest and the root together for a different file and gates 1, 2 and 4 all
still hold. Only gate 3 catches it.

VERDICTS

  verified    all four gates ran and all four passed
  failed      a gate ran and did not hold
  incomplete  nothing failed, but a gate could not be evaluated

A gate that could not be evaluated is 'undetermined' and carries a reason. No
gate ever reports a pass it did not perform, and no gate reports a failure for
a check it did not actually run.
"""

import base64
import hashlib
import json

import ml_dsa

# ---------------------------------------------------------------- hashing

HASH_ALGS = {
    "SHA-512": {"byte_len": 64, "profile": "CNSA-2.0"},
    "SHA3-256": {"byte_len": 32, "profile": "PQC-DEV"},
}


def canonical_hash_alg(raw):
    if raw is None:
        return None
    k = str(raw).strip().lower().replace("_", "-").replace(" ", "-")
    if k in ("sha-512", "sha512"):
        return "SHA-512"
    if k in ("sha3-256", "sha3256"):
        return "SHA3-256"
    return None


def digest_bytes(alg, data):
    if alg == "SHA-512":
        return hashlib.sha512(data).digest()
    if alg == "SHA3-256":
        return hashlib.sha3_256(data).digest()
    raise ValueError(f"unsupported hash algorithm: {alg}")


def digest_hex(alg, data):
    return digest_bytes(alg, data).hex()


# ---------------------------------------------------------------- Merkle
# THERE ARE TWO MERKLE MODES AND THEY ARE OPPOSITE ON THE HASH INPUT.
# They are not unified here on purpose. The mode is selected from the receipt,
# never guessed, and applying the wrong one produces a wrong root silently.
#
#   CURRENT (CNSA-2.0, sidecar 1.1 and later)
#     proof steps : {hash, direction}, direction naming THE SIBLING'S side
#     node hash   : SHA-512 over the two hex values DECODED TO RAW BYTES
#
#   LEGACY (pre-CNSA-2.0, sidecar 1.0)
#     proof steps : bare hex strings, no direction
#     direction   : from leaf_index; odd index means the sibling is on the left
#     node hash   : SHA3-256 over the HEX CONCATENATION AS UTF-8 TEXT
#
# Shared: leaves are sorted lexicographically, there is no padding, an odd node
# is promoted unchanged to the next level, and depth is dynamic.

MODE_CURRENT = "current"
MODE_LEGACY = "legacy"


def _node_hash_bytes(alg, left_hex, right_hex):
    return digest_hex(alg, bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def _node_hash_text(alg, left_hex, right_hex):
    return digest_hex(alg, (left_hex + right_hex).encode("utf-8"))


def _is_hex(s):
    return len(s) > 0 and all(c in "0123456789abcdef" for c in s)


def walk_proof(mode, alg, leaf_hex, steps, leaf_index=None, tree_size=None,
               node_hash=None):
    """Walk an inclusion proof to a root. Returns (root, trace)."""
    nh = node_hash or (_node_hash_bytes if mode == MODE_CURRENT else _node_hash_text)
    cur = str(leaf_hex).lower()
    trace = [{"step": 0, "direction": None, "sibling": None, "value": cur}]

    if mode == MODE_LEGACY:
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or leaf_index < 0:
            raise ValueError("legacy proofs need an integer leaf_index to derive direction from")
        if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 1:
            raise ValueError("legacy proofs need tree_size to place the leaf within each level")
        if leaf_index >= tree_size:
            raise ValueError(f"leaf_index {leaf_index} is outside a tree of {tree_size} leaves")

        # The index halves at every LEVEL of the tree, not at every step. Those
        # are the same thing only while every level gives the node a sibling. A
        # level with an odd node promotes it unchanged and records no step, but
        # the index still halves. Tracking the level width alongside the index
        # keeps the two in step.
        idx, width, si = leaf_index, tree_size, 0
        while width > 1:
            has_sibling = idx % 2 == 1 or idx + 1 < width
            if has_sibling:
                if si >= len(steps):
                    raise ValueError(
                        f"legacy proof is short: tree_size {tree_size} and leaf_index "
                        f"{leaf_index} need more than {len(steps)} steps")
                s = steps[si]
                if not isinstance(s, str):
                    raise ValueError(f"legacy proof step {si} should be a hex string")
                sib = s.lower()
                if not _is_hex(sib):
                    raise ValueError(f"legacy proof step {si} is not hex")
                sibling_left = idx % 2 == 1
                cur = nh(alg, sib, cur) if sibling_left else nh(alg, cur, sib)
                trace.append({"step": si + 1, "direction": "left" if sibling_left else "right",
                              "from_index": idx, "level_width": width,
                              "sibling": sib, "value": cur})
                si += 1
            else:
                trace.append({"step": None, "direction": "promoted", "from_index": idx,
                              "level_width": width, "sibling": None, "value": cur})
            idx //= 2
            width = -(-width // 2)
        if si != len(steps):
            raise ValueError(
                f"legacy proof has {len(steps)} steps but this position consumes {si}")
        return cur, trace

    for i, s in enumerate(steps):
        if not isinstance(s, dict):
            raise ValueError(f"proof step {i} should be a {{hash, direction}} object")
        direction = str(s.get("direction", "")).strip().lower()
        sib = str(s.get("hash", "")).lower()
        if direction not in ("left", "right"):
            raise ValueError(f'proof step {i}: unknown direction "{s.get("direction")}"')
        if not _is_hex(sib):
            raise ValueError(f"proof step {i}: sibling is not hex")
        cur = nh(alg, sib, cur) if direction == "left" else nh(alg, cur, sib)
        trace.append({"step": i + 1, "direction": direction, "sibling": sib, "value": cur})
    return cur, trace


def build_tree(mode, alg, leaf_hexes):
    """Used by the self test to construct trees from scratch."""
    nh = _node_hash_bytes if mode == MODE_CURRENT else _node_hash_text
    if not leaf_hexes:
        raise ValueError("build_tree: need at least one leaf")
    level = sorted(str(h).lower() for h in leaf_hexes)
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(nh(alg, level[i], level[i + 1]))
            else:
                nxt.append(level[i])      # odd node promoted unchanged, no padding
        levels.append(nxt)
        level = nxt
    return level[0], levels


def build_proof(mode, alg, leaf_hexes, index):
    _, levels = build_tree(mode, alg, leaf_hexes)
    steps = []
    idx = index
    for l in range(len(levels) - 1):
        level = levels[l]
        is_right = idx % 2 == 1
        sib = idx - 1 if is_right else idx + 1
        if sib < len(level):
            steps.append(level[sib] if mode == MODE_LEGACY
                         else {"hash": level[sib], "direction": "left" if is_right else "right"})
        idx //= 2
    return steps


# ---------------------------------------------------------------- frame preimage
# The composite frame hash preimage is JSON.stringify over exactly six fields in
# this key order. That serialization is defined by JavaScript, which is the one
# place a Python reimplementation can silently diverge, so it is reproduced here
# explicitly rather than by handing the object to json.dumps and hoping.
#
# json.dumps would in fact agree for every value Ghoststamp actually puts in a
# frame. It would also quietly agree-or-not for values it does not, which is the
# problem: a float, a bool or a lone surrogate would serialize differently in the
# two languages and produce a wrong preimage with no warning. This function
# refuses those instead. A refusal makes gate 3 undetermined, never a failure.

FRAME_FIELDS = ["height", "prevHash", "roundId", "merkleRoot", "leafCount", "timestamp"]

_JS_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
               "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class UnsupportedFrameField(Exception):
    pass


def _js_string(s):
    out = ['"']
    for ch in s:
        if ch in _JS_ESCAPES:
            out.append(_JS_ESCAPES[ch])
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            # A lone surrogate. JavaScript emits \udXXX here; rather than
            # reproduce that corner exactly, refuse, because no Ghoststamp frame
            # field contains one and a silent divergence is the failure mode
            # this whole function exists to prevent.
            raise UnsupportedFrameField("frame field contains an unpaired surrogate")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _js_value(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        raise UnsupportedFrameField("frame field is a boolean; no Ghoststamp frame field is")
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _js_string(v)
    if isinstance(v, float):
        raise UnsupportedFrameField(
            "frame field is a floating point number; JavaScript and Python do not "
            "always print those identically, so the preimage cannot be reproduced safely")
    raise UnsupportedFrameField(f"frame field has unsupported type {type(v).__name__}")


def composite_frame_preimage(frame):
    """JSON.stringify over the six FIG 6B fields, in key order, compact."""
    parts = [f"{_js_string(k)}:{_js_value(frame.get(k))}" for k in FRAME_FIELDS]
    return "{" + ",".join(parts) + "}"


def composite_frame_hash(alg, frame):
    pre = composite_frame_preimage(frame)
    return pre, digest_hex(alg, pre.encode("utf-8"))


def normalize_frame(raw):
    """Accept a frame in the local (camelCase) or remote (snake_case) shape.
    Nothing absent is invented."""
    if not isinstance(raw, dict):
        return None

    def pick(*names):
        for n in names:
            if n in raw:
                return raw[n]
        return None

    remote_keys = ("prev_hash", "round_id", "merkle_root", "leaf_count", "tree_size")
    shape = "remote" if any(k in raw for k in remote_keys) else "local"
    present = {k: (k in raw or alt in raw)
               for k, alt in (("height", "frameHeight"), ("prevHash", "prev_hash"),
                              ("roundId", "round_id"), ("merkleRoot", "merkle_root"),
                              ("leafCount", "leaf_count"), ("timestamp", "timestamp"))}
    return {
        "height": pick("height", "frameHeight", "blockHeight"),
        "prevHash": pick("prevHash", "prev_hash"),
        "roundId": pick("roundId", "round_id"),
        "merkleRoot": pick("merkleRoot", "merkle_root"),
        "leafCount": pick("leafCount", "leaf_count", "tree_size", "treeSize"),
        "timestamp": pick("timestamp"),
        "shape": shape,
        "_present": present,
    }


# ---------------------------------------------------------------- trust anchors
# Fingerprints are SHA-512 over the raw (decoded) subject public key, as
# published at trust.ghostledger.network, which is static content served from
# infrastructure separate from the ledger API. A verifier must not accept a key
# merely because it arrived in the same file as the signature it validates.
#
# All four are pinned at the full 64 bytes. The prefix path below is kept as a
# guard: a pin shorter than 64 bytes is matched as a prefix and labeled as
# such, and anything under 32 bytes is refused outright rather than silently
# accepted. That path should never fire, and the self test checks that it does
# not.

MIN_PIN_BYTES = 32

TRUST_ANCHORS = [
    {
        "id": "master",
        "label": "Master Authority",
        "fingerprint": "14e7eaca7b33ef8bab0de66ddfc9ccbc0316a2ba18e9591202510b5d13ed5cbc"
                       "051afd6b08365eb532668b07fab5726d7cfba342d75a23499b9068c6279f5d33",
        "published": "trust.ghostledger.network",
        "role": "Self-signed root of the hierarchy. Authorizes the delegation "
                "certificates; does not sign receipts or frames itself.",
        "expected_for": None,
    },
    {
        "id": "frame",
        "label": "Frame Authority",
        "algorithm": "ML-DSA-87",
        "fingerprint": "03280c161931bafac6e1f347376f5afe62f254c507fa32be65d018f09b98e612"
                       "e832533c5dfc4ea7979a3a9856d41c428e67e4f56bcf3cf4bd3e57cda6f87ab4",
        "published": "trust.ghostledger.network",
        "role": "Signs frames on the remote GhostLedger.",
        "expected_for": "frame",
    },
    {
        "id": "sidecar",
        "label": "Sidecar Authority, Linux",
        "algorithm": "ML-DSA-87",
        "fingerprint": "7daa6e9d9d6768e26c9c3aa89b6b7be7dbd9654647c2efae9f2382ac083dddc4"
                       "d79a337fb7474695948b7891703e6d39693a623e6946843d02d2371491144369",
        "published": "trust.ghostledger.network",
        "role": "Signs receipts produced on Linux. Authorized by Certificate B-Sidecar from the "
                "May 2026 Master Key Ceremony, which is in turn authorized by "
                "the self-signed master certificate.",
        "expected_for": "receipt",
    },
    {
        "id": "sidecar-windows",
        "label": "Sidecar Authority, Windows",
        "algorithm": "ML-DSA-87",
        "fingerprint": "bcedfe561361a4f3d291d9a6a5184b5ce333f691d822709d09e8147fae68fd22"
                       "00bb95871777a250e0e50fe76fcaff5592326ffa8ce80f34b9082d496f9e9780",
        "published": "trust.ghostledger.network",
        "role": "Signs receipts produced on the Windows platform. Authorized by "
                "delegation certificate 0605650ac97b9a137b66e44811fbd8895f063e96 "
                "from the June 2026 issuance ceremony, which is in turn authorized "
                "by the self-signed master certificate.",
        "expected_for": "receipt",
    },
]

# The expected signer of a receipt is a ROLE, not a single key, and the role now
# holds more than one: Deployment 4 on Linux and Deployment 6 on Windows, with
# macOS pre-implied as Deployment 7. Gate 4 reads "expected_for" off whichever
# anchor matched, so more than one anchor may carry "receipt". This constant
# names the Linux anchor and is used only by the self test.
EXPECTED_RECEIPT_SIGNER = "sidecar"


def match_anchor(fingerprint, anchors=None):
    for a in (anchors or TRUST_ANCHORS):
        pin = str(a["fingerprint"]).lower()
        if len(pin) < MIN_PIN_BYTES * 2 or len(pin) % 2:
            continue
        if fingerprint.startswith(pin):
            return {"anchor": a, "matched_bytes": len(pin) // 2, "full": len(pin) == 128}
    return None


def unusable_pins(anchors=None):
    return [a for a in (anchors or TRUST_ANCHORS)
            if len(str(a["fingerprint"])) < MIN_PIN_BYTES * 2
            or len(str(a["fingerprint"])) % 2]


# ---------------------------------------------------------------- receipt
SCHEMA_VERSIONS = {"1.0": "legacy", "1.1": "current", "1.2": "current"}


def canonical_sig_alg(raw):
    if raw is None:
        return None
    k = str(raw).strip().upper().replace("_", "-").replace(" ", "-")
    if k in ("ML-DSA-87", "MLDSA-87", "ML-DSA87"):
        return "ML-DSA-87"
    if k in ("ML-DSA-65", "MLDSA-65", "ML-DSA65"):
        return "ML-DSA-65"
    return None


def normalize_receipt(raw):
    if not isinstance(raw, dict):
        raise ValueError("sidecar is not a JSON object")

    version = raw["version"].strip() if isinstance(raw.get("version"), str) else None
    family = SCHEMA_VERSIONS.get(version) if version else None

    mp = raw.get("merkleProof") or {}
    proof_path = mp.get("proof_path", mp.get("proofPath"))
    if not isinstance(proof_path, list):
        proof_path = None

    # The shape of the proof steps is a second, independent signal for the mode.
    shape = None
    if proof_path:
        if all(isinstance(s, str) for s in proof_path):
            shape = "legacy"
        elif all(isinstance(s, dict) for s in proof_path):
            shape = "current"
        else:
            shape = "mixed"

    # Never guess the mode. Version decides; shape must agree; a disagreement is
    # reported rather than resolved, because the two modes are opposite on the
    # hash input and picking wrong silently produces a wrong root.
    merkle_mode = None
    mode_conflict = None
    if family and shape and family != shape:
        mode_conflict = (f"Sidecar declares version {version}, which uses the {family} "
                         f"Merkle mode, but its proof_path has the "
                         f"{'mixed/unrecognised' if shape == 'mixed' else shape} shape.")
    elif family:
        merkle_mode = MODE_LEGACY if family == "legacy" else MODE_CURRENT
    elif shape in ("legacy", "current"):
        merkle_mode = MODE_LEGACY if shape == "legacy" else MODE_CURRENT

    is_legacy = merkle_mode == MODE_LEGACY
    raw_hash_field = raw.get("hashAlgorithm", raw.get("algorithm"))
    stated_hash = canonical_hash_alg(raw_hash_field)
    stated_sig = canonical_sig_alg(raw.get("signatureAlgorithm"))
    composite = raw.get("compositeFrameHash", raw.get("blockHash"))
    embedded = raw.get("frame") if isinstance(raw.get("frame"), dict) else None

    return {
        "version": version,
        "schema_family": family,
        "merkle_mode": merkle_mode,
        "mode_conflict": mode_conflict,
        "proof_shape": shape,
        "hash_alg": stated_hash or "SHA3-256",
        "hash_alg_stated": stated_hash is not None,
        "sig_alg": stated_sig,
        "unknown_hash": str(raw_hash_field) if raw_hash_field is not None and stated_hash is None else None,
        "unknown_sig": (str(raw["signatureAlgorithm"])
                        if raw.get("signatureAlgorithm") is not None and stated_sig is None else None),
        "digest": raw["digest"].lower() if isinstance(raw.get("digest"), str) else None,
        "composite_frame_hash": str(composite).lower() if isinstance(composite, str) else None,
        "composite_field_name": "compositeFrameHash" if "compositeFrameHash" in raw else "blockHash",
        "frame_height": raw.get("frameHeight", raw.get("blockHeight")),
        "round_id": raw.get("roundId"),
        "signature": raw.get("signature") if isinstance(raw.get("signature"), str) else None,
        "public_key": raw.get("publicKey") if isinstance(raw.get("publicKey"), str) else None,
        "leaf_index": mp.get("leaf_index", mp.get("leafIndex")),
        "tree_size": mp.get("tree_size", mp.get("treeSize")),
        "proof_path": proof_path,
        "embedded_frame": embedded,
        "filename": raw.get("filename"),
        "submitted_at": raw.get("submittedAt") or (raw.get("timestamp") if is_legacy else None),
        "raw": raw,
    }


# ---------------------------------------------------------------- gates
def PASS(**d):
    return dict(status="pass", **d)


def FAIL(reason, **d):
    return dict(status="fail", reason=reason, **d)


def UNDET(reason, **d):
    return dict(status="undetermined", reason=reason, **d)


GATE_ORDER = ["gate1_object_digest", "gate2_merkle_inclusion",
              "gate3_frame_composition", "gate4_authority_signature"]

GATE_LABELS = {
    "gate1_object_digest": (1, "Object integrity",
                            "Is this file byte for byte the file that was stamped?"),
    "gate2_merkle_inclusion": (2, "Merkle inclusion",
                               "Was this file one of the objects committed in that round?"),
    "gate3_frame_composition": (3, "Frame composition",
                                "Does the round's commitment sit inside the frame that was signed?"),
    "gate4_authority_signature": (4, "Authority signature",
                                  "Did a published authority sign that frame, and is it the key you would expect?"),
}


def run_gates(object_bytes, receipt, frame=None, anchors=None):
    anchors = anchors or TRUST_ANCHORS
    r = receipt
    g = {}

    # A frame supplied by the evaluator takes precedence over one embedded in a
    # 1.2 sidecar, so the sidecar's own claim can always be checked against a
    # frame obtained elsewhere.
    eff = frame or (normalize_frame(r["embedded_frame"]) if r["embedded_frame"] else None)
    frame_source = ("supplied" if frame else
                    "embedded in the sidecar" if r["embedded_frame"] else None)

    # ---- gate 1
    if object_bytes is None:
        g["gate1_object_digest"] = UNDET("No digital object supplied.")
    elif not r["digest"]:
        g["gate1_object_digest"] = UNDET('Sidecar carries no "digest" field.')
    elif r["unknown_hash"]:
        g["gate1_object_digest"] = UNDET(
            f'Sidecar names hash algorithm "{r["unknown_hash"]}", which this verifier '
            f"does not implement.")
    else:
        computed = digest_hex(r["hash_alg"], object_bytes)
        expect_len = HASH_ALGS[r["hash_alg"]]["byte_len"] * 2
        common = dict(computed=computed, recorded=r["digest"],
                      object_bytes=len(object_bytes), alg=r["hash_alg"])
        if len(r["digest"]) != expect_len:
            g["gate1_object_digest"] = FAIL(
                f"Recorded digest is {len(r['digest']) // 2} bytes; {r['hash_alg']} "
                f"produces {HASH_ALGS[r['hash_alg']]['byte_len']}.", **common)
        elif computed == r["digest"]:
            g["gate1_object_digest"] = PASS(**common)
        else:
            g["gate1_object_digest"] = FAIL(
                "The object does not hash to the digest in the sidecar. The file has "
                "changed, or this sidecar belongs to a different file.", **common)

    # ---- gate 2
    computed_root = None
    if r["mode_conflict"]:
        g["gate2_merkle_inclusion"] = UNDET(
            r["mode_conflict"] + " The two Merkle modes are opposite on the hash input, "
            "so this verifier will not pick one by guesswork.")
    elif not r["merkle_mode"]:
        g["gate2_merkle_inclusion"] = UNDET("Cannot tell which Merkle mode this receipt uses.")
    elif r["proof_path"] is None:
        g["gate2_merkle_inclusion"] = UNDET("Sidecar carries no merkleProof.proof_path.")
    elif not r["digest"]:
        g["gate2_merkle_inclusion"] = UNDET("No leaf digest in the sidecar to start the walk from.")
    elif r["unknown_hash"]:
        g["gate2_merkle_inclusion"] = UNDET(f'Unsupported hash algorithm "{r["unknown_hash"]}".')
    else:
        try:
            computed_root, trace = walk_proof(
                r["merkle_mode"], r["hash_alg"], r["digest"], r["proof_path"],
                r["leaf_index"] if isinstance(r["leaf_index"], int) else None,
                r["tree_size"] if isinstance(r["tree_size"], int) else None)
        except ValueError as e:
            g["gate2_merkle_inclusion"] = FAIL(f"Malformed inclusion proof: {e}")
        else:
            expected = (str(eff["merkleRoot"]).lower()
                        if eff and isinstance(eff.get("merkleRoot"), str) else None)
            common = dict(computed_root=computed_root, trace=trace,
                          leaf_index=r["leaf_index"], tree_size=r["tree_size"],
                          mode=r["merkle_mode"], alg=r["hash_alg"], frame_source=frame_source)
            if not expected:
                g["gate2_merkle_inclusion"] = UNDET(
                    "The inclusion proof walks to a root, but there is no independent Merkle "
                    "root to compare it against. Sidecars of version 1.0 and 1.1 do not carry "
                    "the round's merkleRoot; version 1.2 and later do. Supply the frame record "
                    "for this round and the gate completes.", **common)
            elif computed_root == expected:
                g["gate2_merkle_inclusion"] = PASS(expected_root=expected, **common)
            else:
                g["gate2_merkle_inclusion"] = FAIL(
                    "The inclusion proof does not reproduce the frame's Merkle root.",
                    expected_root=expected, **common)

    # ---- gate 3
    if not r["composite_frame_hash"]:
        g["gate3_frame_composition"] = UNDET(f"Sidecar carries no {r['composite_field_name']}.")
    elif not eff:
        g["gate3_frame_composition"] = UNDET(
            "The composite frame hash is built from six frame fields: "
            + ", ".join(FRAME_FIELDS)
            + ". Sidecars of version 1.0 and 1.1 carry only height and roundId; version 1.2 "
            "and later carry all six. Supply the frame record for this round and the gate "
            "completes.", recorded=r["composite_frame_hash"])
    elif eff.get("shape") == "remote":
        # The remote GhostLedger composes its frame hash by a rule this verifier
        # does not implement. Running the local rule over a remote frame would
        # produce a mismatch, and calling that a failure would be a claim not
        # earned: nothing was disproved, the check simply was not performed.
        g["gate3_frame_composition"] = UNDET(
            "This frame record is in the remote GhostLedger's shape (snake_case keys). The "
            "remote ledger composes its frame hash by a different rule from the local one, "
            "and only the local rule is implemented here, so this gate is not evaluated "
            "rather than reported against.",
            recorded=r["composite_frame_hash"], frame_source=frame_source)
    else:
        missing = [f for f in FRAME_FIELDS if not eff["_present"].get(f)]
        if missing:
            g["gate3_frame_composition"] = UNDET(
                f"The frame record is missing: {', '.join(missing)}.",
                recorded=r["composite_frame_hash"], missing=missing, frame_source=frame_source)
        else:
            try:
                preimage, computed = composite_frame_hash(r["hash_alg"], eff)
            except UnsupportedFrameField as e:
                g["gate3_frame_composition"] = UNDET(
                    f"The frame could not be serialized the way the ledger serializes it: {e}. "
                    "Rather than risk a preimage that differs from JavaScript's, this gate is "
                    "not evaluated.", recorded=r["composite_frame_hash"], frame_source=frame_source)
            else:
                mismatch = []
                if r["round_id"] and eff["roundId"] and str(eff["roundId"]) != str(r["round_id"]):
                    mismatch.append(f"roundId ({eff['roundId']} vs {r['round_id']})")
                if (r["frame_height"] is not None and eff["height"] is not None
                        and int(eff["height"]) != int(r["frame_height"])):
                    mismatch.append(f"height ({eff['height']} vs {r['frame_height']})")
                common = dict(preimage=preimage, computed=computed,
                              recorded=r["composite_frame_hash"], alg=r["hash_alg"],
                              frame_source=frame_source)
                if mismatch:
                    g["gate3_frame_composition"] = FAIL(
                        "The frame record is not the frame this receipt refers to: "
                        + ", ".join(mismatch) + ".", **common)
                elif computed == r["composite_frame_hash"]:
                    g["gate3_frame_composition"] = PASS(**common)
                else:
                    # The commonest cause of a mismatch on a frame that is
                    # otherwise the right one is a field whose TYPE changed in
                    # transcription. JSON distinguishes 1 from "1".
                    hints = []
                    if isinstance(eff["timestamp"], int) and not isinstance(eff["timestamp"], bool):
                        hints.append("timestamp is a number here; a local frame's timestamp "
                                     "is an ISO 8601 string")
                    if isinstance(eff["leafCount"], str):
                        hints.append("leafCount is a string here; it is a number in the frame")
                    if isinstance(eff["height"], str):
                        hints.append("height is a string here; it is a number in the frame")
                    g["gate3_frame_composition"] = FAIL(
                        "The six frame fields do not reproduce the composite frame hash "
                        "recorded in the sidecar."
                        + (" Check the field types before the values: " + "; ".join(hints) + "."
                           if hints else ""), **common)

    # ---- gate 4
    # Two conditions, both required:
    #   4a the signature verifies under the embedded public key
    #   4b that key matches a fingerprint published independently of this file
    # 4a alone proves only that whoever produced this sidecar held a matching
    # key, which is exactly the silent trust this gate exists to prevent.
    key_info = None
    if not r["signature"] or not r["public_key"]:
        g["gate4_authority_signature"] = UNDET("Sidecar carries no signature and/or publicKey.")
    elif r["unknown_sig"]:
        g["gate4_authority_signature"] = UNDET(
            f'Sidecar names signature algorithm "{r["unknown_sig"]}", which this verifier '
            f"does not implement.")
    elif not r["composite_frame_hash"]:
        g["gate4_authority_signature"] = UNDET(
            "No composite frame hash in the sidecar for the signature to be checked over.")
    else:
        try:
            sig = bytes.fromhex(r["signature"])
        except ValueError as e:
            g["gate4_authority_signature"] = FAIL(f"signature is not valid hex: {e}")
            sig = None
        if sig is not None:
            try:
                pk = base64.b64decode(r["public_key"], validate=True)
            except Exception as e:
                g["gate4_authority_signature"] = FAIL(f"publicKey is not valid base64: {e}")
                pk = None
            if pk is not None:
                inferred = ml_dsa.param_set_for_sizes(len(sig), len(pk))
                stated = ml_dsa.PARAM_SETS.get(r["sig_alg"]) if r["sig_alg"] else None
                p = stated or inferred
                if p is None:
                    g["gate4_authority_signature"] = FAIL(
                        f"Signature is {len(sig)} bytes and the public key is {len(pk)}. "
                        f"That matches neither ML-DSA-87 (4627 / 2592) nor "
                        f"ML-DSA-65 (3309 / 1952).")
                elif stated and inferred and stated is not inferred:
                    g["gate4_authority_signature"] = FAIL(
                        f"Sidecar states {stated.name}, but the {len(sig)}-byte signature and "
                        f"{len(pk)}-byte key are {inferred.name}.")
                elif len(sig) != p.sig_bytes or len(pk) != p.pk_bytes:
                    g["gate4_authority_signature"] = FAIL(
                        f"{p.name} expects a {p.sig_bytes}-byte signature and a {p.pk_bytes}-byte "
                        f"public key; this receipt has {len(sig)} and {len(pk)}.")
                else:
                    fingerprint = digest_hex("SHA-512", pk)
                    m = match_anchor(fingerprint, anchors)
                    role_mismatch = None
                    if m and m["anchor"]["expected_for"] and m["anchor"]["expected_for"] != "receipt":
                        role_mismatch = (
                            f"This receipt was signed by the {m['anchor']['label']}, whose role "
                            f"is to sign {m['anchor']['expected_for']}s. The expected signer for "
                            f"a receipt is the Sidecar Authority.")
                    key_info = dict(fingerprint=fingerprint, match=m, sig_bytes=len(sig),
                                    pk_bytes=len(pk), algorithm=p.name,
                                    algorithm_inferred=r["sig_alg"] is None,
                                    role_mismatch=role_mismatch)
                    msg = bytes.fromhex(r["composite_frame_hash"])
                    valid, reason = ml_dsa.verify(p, pk, msg, sig)
                    if not valid:
                        g["gate4_authority_signature"] = FAIL(
                            f"The signature does not verify over the composite frame hash under "
                            f"the embedded public key ({reason}).", **key_info)
                    elif not m:
                        g["gate4_authority_signature"] = UNDET(
                            "The signature is cryptographically valid, but the key that made it "
                            "is not one of the published trust anchors this verifier pins. "
                            "Receipts issued before the May 2026 Master Key Ceremony were signed "
                            "by an operational key that predates the published hierarchy; for "
                            "those this is the expected result.", **key_info)
                    elif role_mismatch:
                        # The question this gate asks is not only whether a
                        # published key signed, but whether it is the key you
                        # would expect. Two ledgers, two keys, per FIG 6A.
                        g["gate4_authority_signature"] = UNDET(
                            role_mismatch + " The signature itself is valid and the key is "
                            "published, so this is not a failure; it is a gate that did not get "
                            "the answer it asks for.", **key_info)
                    else:
                        g["gate4_authority_signature"] = PASS(**key_info)

    return {"gates": g, "verdict": compute_verdict(g), "key_info": key_info,
            "computed_root": computed_root, "frame_source": frame_source, "frame": eff}


def compute_verdict(gates):
    vals = list(gates.values())
    failed = [v for v in vals if v["status"] == "fail"]
    passed = [v for v in vals if v["status"] == "pass"]
    undet = [v for v in vals if v["status"] == "undetermined"]
    all_passed = len(vals) == 4 and len(passed) == 4
    return {
        "completeness": "failed" if failed else ("verified" if all_passed else "incomplete"),
        "gates_total": len(vals), "passed": len(passed),
        "failed": len(failed), "undetermined": len(undet),
        "verified": all_passed and not failed,
    }


def load_sidecar(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)
