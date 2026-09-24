#!/usr/bin/env python3
# Copyright 2026 Stellar Quanta Labs
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""
Ghoststamp receipt verifier.

    python3 verify.py OBJECT SIDECAR [--frame FRAME.json] [--trace] [--json]

Arguments may be given in any order; a file named *.ghoststamp, or any JSON
object carrying a "digest" or "merkleProof" key, is treated as the sidecar.

Exit codes
    0   verified     all four gates ran and all four passed
    1   failed       a gate ran and did not hold
    2   incomplete   nothing failed, but a gate could not be evaluated
    3   the input could not be read at all

Standard library only. This program opens no network connection.
"""

import argparse
import json
import sys

import ghoststamp_verify as gv


# ---------------------------------------------------------------- presentation
class Style:
    def __init__(self, enabled):
        self.on = enabled

    def _w(self, code, s):
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s):
        return self._w("1", s)

    def dim(self, s):
        return self._w("2", s)

    def green(self, s):
        return self._w("32", s)

    def red(self, s):
        return self._w("31", s)

    def yellow(self, s):
        return self._w("33", s)

    def status(self, st):
        word = {"pass": "PASS", "fail": "FAIL", "undetermined": "UNDETERMINED"}[st]
        return {"pass": self.green, "fail": self.red,
                "undetermined": self.yellow}[st](word)


def wrap(text, width=78, indent="    "):
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width - len(indent):
            lines.append(indent + cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(indent + cur)
    return "\n".join(lines)


VERDICT_TEXT = {
    "verified": ("VERIFIED", "All four gates ran and all four passed."),
    "incomplete": ("INCOMPLETE", "Nothing failed, but not every gate could be evaluated. "
                                 "An unchecked gate is never reported as a pass."),
    "failed": ("FAILED", "At least one gate ran and did not hold. A failed gate is a "
                         "positive result, not a missing one."),
}


def report(res, receipt, args, st):
    v = res["verdict"]
    head, blurb = VERDICT_TEXT[v["completeness"]]
    color = {"verified": st.green, "incomplete": st.yellow, "failed": st.red}[v["completeness"]]

    print()
    print(color(st.bold(head)) + "   " + st.dim(
        f"{v['passed']} passed, {v['failed']} failed, {v['undetermined']} undetermined, "
        f"of {v['gates_total']} gates"))
    print(wrap(blurb, indent="  "))
    print()

    print(st.bold("Receipt"))
    fam = receipt["schema_family"]
    rows = [
        ("sidecar version", f"{receipt['version']}"
            + (f"  ({fam} schema)" if fam else "  (unrecognised)")),
        ("Merkle mode", receipt["merkle_mode"] or "NOT DETERMINED"),
        ("hash algorithm", receipt["hash_alg"]
            + ("  stated" if receipt["hash_alg_stated"] else "  DEFAULTED, receipt states none")),
        ("signature algorithm", (res["key_info"]["algorithm"] +
                                 ("  inferred from sizes" if res["key_info"]["algorithm_inferred"]
                                  else "  stated")) if res["key_info"] else (receipt["sig_alg"] or "not stated")),
        ("round", receipt["round_id"]),
        ("frame height", receipt["frame_height"]),
        ("stamped as", receipt["filename"]),
        ("frame record", res["frame_source"]),
    ]
    for k, val in rows:
        if val is not None:
            print(f"  {k:<22} {val}")
    print()

    for key in gv.GATE_ORDER:
        g = res["gates"][key]
        n, title, asks = gv.GATE_LABELS[key]
        print(f"{st.bold(f'GATE {n}')}  {st.bold(title):<28} {st.status(g['status'])}")
        print(st.dim(wrap(asks, indent="    ")))
        if g.get("reason"):
            print(wrap(g["reason"], indent="    "))

        d = []
        if key == "gate1_object_digest":
            if g.get("object_bytes") is not None:
                d.append(("object size", f"{g['object_bytes']:,} bytes"))
            d += [(f"computed {g.get('alg','')}".strip(), g.get("computed")),
                  ("recorded digest", g.get("recorded"))]
        elif key == "gate2_merkle_inclusion":
            if g.get("mode"):
                d.append(("mode", f"{g['mode']} / {g['alg']}"))
            d += [("leaf index", g.get("leaf_index")), ("tree size", g.get("tree_size")),
                  ("computed root", g.get("computed_root")),
                  ("frame merkleRoot", g.get("expected_root")),
                  ("frame record", g.get("frame_source"))]
        elif key == "gate3_frame_composition":
            d += [("recorded frame hash", g.get("recorded")),
                  ("computed frame hash", g.get("computed")),
                  ("frame record", g.get("frame_source"))]
            if g.get("missing"):
                d.append(("fields not available", ", ".join(g["missing"])))
        elif key == "gate4_authority_signature":
            if g.get("algorithm"):
                d.append(("algorithm", g["algorithm"]))
            if g.get("sig_bytes"):
                d += [("signature", f"{g['sig_bytes']:,} bytes"),
                      ("public key", f"{g['pk_bytes']:,} bytes")]
            if receipt["composite_frame_hash"]:
                d.append(("signed over", f"the {receipt['composite_field_name']}, "
                                         f"decoded from hex to raw bytes"))
            d.append(("signing key SHA-512", g.get("fingerprint")))
        for k, val in d:
            if val is not None:
                print(st.dim(f"      {k:<22} ") + str(val))

        if args.trace and key == "gate2_merkle_inclusion" and g.get("trace"):
            print()
            print(st.dim("      Merkle walk"))
            print(st.dim(f"      leaf                 {g['trace'][0]['value']}"))
            for t in g["trace"][1:]:
                if t["direction"] == "promoted":
                    print(st.dim(f"      level width {t['level_width']:>3}      odd node at index "
                                 f"{t['from_index']}, promoted unchanged, no proof step"))
                    continue
                frm = (f" (index {t['from_index']} of {t['level_width']})"
                       if t.get("from_index") is not None else "")
                print(st.dim(f"      sibling ({t['direction']}){frm}"))
                print(st.dim(f"                           {t['sibling']}"))
                print(st.dim(f"        -> level {t['step']}          {t['value']}"))
        if args.trace and key == "gate3_frame_composition" and g.get("preimage"):
            print()
            print(st.dim("      preimage"))
            print(st.dim("      " + g["preimage"]))
        print()

    ki = res["key_info"]
    print(st.bold("Which key signed this"))
    if not ki:
        print(wrap("No usable public key was found in the receipt.", indent="  "))
    else:
        m = ki["match"]
        if m:
            print("  " + st.green(f"MATCH  {m['anchor']['label']}"))
            print(wrap("Full 64-byte fingerprint match." if m["full"] else
                       f"Matched as far as the fingerprint is published: {m['matched_bytes']} of "
                       f"64 bytes, so {m['matched_bytes'] * 8} bits of agreement.", indent="  "))
            print(wrap(m["anchor"]["role"], indent="  "))
            print(wrap(f"Fingerprint published at {m['anchor']['published']}, on infrastructure "
                       f"separate from the receipt.", indent="  "))
            if ki["role_mismatch"]:
                print(wrap(st.yellow(ki["role_mismatch"]), indent="  "))
        else:
            print("  " + st.yellow("NOT A PUBLISHED ANCHOR"))
            print(wrap("The signature may still be cryptographically valid, but a key that "
                       "cannot be tied to anything published independently of this file proves "
                       "nothing about who made it.", indent="  "))
    print()

    print(st.bold("What this does not tell you"))
    limits = [
        "It does not contact the GhostLedger. Corroborating a frame against the published "
        "ledger is a separate step and is deliberately not a prerequisite here.",
        "It checks one receipt. It says nothing about any other object in the round, or "
        "about any other round.",
        "A pinned key proves which key signed. It does not prove the authority was honest.",
    ]
    if not res["frame"]:
        limits.insert(0, "Without a frame record, gates 2 and 3 have nothing independent to "
                         "check against.")
    elif res["frame_source"] == "embedded in the sidecar":
        limits.insert(0, "The frame came from the sidecar itself, so gate 2 compared the root "
                         "it walked against a root in the same file. That is not circular, "
                         "because gate 3 shows those six fields hash to the composite frame "
                         "hash and gate 4 shows an authority signed exactly that hash. Pass "
                         "--frame to override it with one obtained elsewhere.")
    for item in limits:
        print(wrap("- " + item, indent="  "))
    print()


# ---------------------------------------------------------------- entry point
def classify(paths):
    obj = obj_name = sidecar = frame = None
    for p in paths:
        try:
            with open(p, "rb") as fh:
                data = fh.read()
        except OSError as e:
            print(f"cannot read {p}: {e}", file=sys.stderr)
            sys.exit(3)
        parsed = None
        if p.lower().endswith((".ghoststamp", ".json")):
            try:
                parsed = json.loads(data.decode("utf-8"))
            except Exception:
                parsed = None
        if isinstance(parsed, dict) and ("digest" in parsed or "merkleProof" in parsed):
            if sidecar is None:
                sidecar = parsed
                continue
        if isinstance(parsed, dict) and frame is None and sidecar is not None:
            frame = parsed
            continue
        obj, obj_name = data, p
    return obj, obj_name, sidecar, frame


def main():
    ap = argparse.ArgumentParser(
        description="Verify a Ghoststamp receipt. No network access is performed.")
    ap.add_argument("files", nargs="+", metavar="FILE",
                    help="the digital object and its .ghoststamp sidecar, in any order")
    ap.add_argument("--frame", metavar="FRAME.json",
                    help="a frame record for this round; overrides one embedded in the sidecar")
    ap.add_argument("--trace", action="store_true",
                    help="show the Merkle walk and the frame hash preimage")
    ap.add_argument("--json", action="store_true", dest="as_json",
                    help="emit machine-readable results instead of the report")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    obj, obj_name, sidecar, frame_obj = classify(args.files)
    if args.frame:
        try:
            with open(args.frame, "r", encoding="utf-8") as fh:
                frame_obj = json.load(fh)
        except Exception as e:
            print(f"cannot read frame record {args.frame}: {e}", file=sys.stderr)
            sys.exit(3)
    if sidecar is None:
        print("No sidecar found. Pass the .ghoststamp file alongside the object.", file=sys.stderr)
        sys.exit(3)

    try:
        receipt = gv.normalize_receipt(sidecar)
    except ValueError as e:
        print(f"unreadable receipt: {e}", file=sys.stderr)
        sys.exit(3)

    res = gv.run_gates(obj, receipt,
                       gv.normalize_frame(frame_obj) if frame_obj else None)

    if args.as_json:
        slim = {k: {kk: vv for kk, vv in g.items() if kk != "trace"}
                for k, g in res["gates"].items()}
        print(json.dumps({"verdict": res["verdict"], "gates": slim,
                          "frame_source": res["frame_source"],
                          "object": obj_name}, indent=2, default=str))
    else:
        report(res, receipt, args, Style(sys.stdout.isatty() and not args.no_color))

    sys.exit({"verified": 0, "failed": 1, "incomplete": 2}[res["verdict"]["completeness"]])


if __name__ == "__main__":
    main()
