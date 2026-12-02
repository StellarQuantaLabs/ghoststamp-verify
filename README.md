# Ghoststamp receipt verifier

Check a Ghoststamp receipt yourself, against a key published on infrastructure
that is not this repository, without contacting Stellar Quanta Labs.

A Ghoststamp receipt claims that a specific file existed at a specific time and
was committed to a ledger. This repository checks that claim arithmetically. It
never asks anyone whether the claim is true, because it never talks to anyone.

Two independent verifiers are included. They share no code.

| | `verify.py` | `ghoststamp-verifier.html` |
|---|---|---|
| runs in | python3, 3.8 or later | any modern browser |
| ML-DSA comes from | this repository, written from FIPS 204 | vendored `@noble/post-quantum` |
| SHA-512 comes from | `hashlib` | WebCrypto |
| SHA3-256 comes from | `hashlib` | vendored `@noble/hashes` |
| third-party source | none | about 100 KB, inlined in readable form |
| to audit it you | read roughly 1,100 lines | diff the vendored block against npm |
| network access | none | none, and the page counts attempts |

Running both is the point. They were written against the same specification by
different routes, so agreement between them is evidence in a way that either one
alone is not. `selftest.py` checks the Python implementation against signatures
produced by the JavaScript one, and against every vector the page publishes.

---

## What you need

Python 3.8 or later, and nothing else. There is no `pip install`, no virtual
environment, no lockfile, and no vendored third-party source in the Python path.
`hashlib` supplies SHA-512, SHA3-256, SHAKE128 and SHAKE256, which is everything
ML-DSA requires.

For the browser verifier, a browser. Save the file and open it with the network
disconnected if you would rather not take its word for making no requests.

---

## Quick start

```bash
git clone https://github.com/StellarQuantaLabs/ghoststamp-verify.git
cd ghoststamp-verify

python3 selftest.py
python3 verify.py vectors/VECTOR_D.txt vectors/VECTOR_D.txt.ghoststamp
```

The self test ends with:

```
ALL CHECKS PASSED.
network connections opened: 0
```

and exits 0. If any check reports `SKIP`, the summary says so and says plainly
that a skipped check is not a passing one.

The verification ends with:

```
VERIFIED   4 passed, 0 failed, 0 undetermined, of 4 gates
```

and exits 0. Add `--trace` to watch the Merkle walk step by step and to see the
exact bytes that were hashed to produce the composite frame hash.

To see a failure rather than take one on faith:

```bash
cp vectors/VECTOR_D.txt /tmp/tampered.txt
printf 'x' >> /tmp/tampered.txt
python3 verify.py /tmp/tampered.txt vectors/VECTOR_D.txt.ghoststamp
```

Gate 1 fails, the verdict is `FAILED`, and the exit code is 1.

---

## Contents

```
verify.py               the command line verifier
ghoststamp_verify.py    the four gates, both Merkle modes, the frame preimage rule,
                        the pinned trust anchors, the verdict rule
ml_dsa.py               ML-DSA-65 and ML-DSA-87 verification, written from FIPS 204
selftest.py             every claim this repository makes, checked and printed
ghoststamp-verifier.html  the browser verifier, one self-contained file

vectors/
  VECTOR_*.txt              objects that were stamped
  VECTOR_*.txt.ghoststamp   their receipts
  expected.json             the gate outcome recorded for each receipt
  merkle_vectors.json       both published Merkle vectors, and the documented wrong roots
  frame_vectors.json        the frame composition rule, and three documented wrong hashes
  noble_vectors.json        ML-DSA signatures produced by @noble/post-quantum
```

---

## The test vectors

Six files, stamped together into one attestation round on 2026-09-24. Round
`round-1790222812759-72b54736`, frame height 62, six leaves.

Six and not one, because a receipt from a single-leaf round has an empty
inclusion proof: gate 2 passes on it without exercising the Merkle walk at all,
and a vector that does not test the thing is worse than no vector. With six
leaves the tree is 6 to 3 to 2 to 1, which means the middle level has an odd
node that gets promoted unchanged.

Leaves are sorted by digest before the tree is built, so the order in the tree
is not the order they were submitted:

| File | Leaf index | Proof steps |
|---|---|---|
| `VECTOR_D.txt` | 0 | 3 |
| `VECTOR_E.txt` | 1 | 3 |
| `VECTOR_F.txt` | 2 | 3 |
| `VECTOR_C.txt` | 3 | 3 |
| `VECTOR_B.txt` | 4 | 2 |
| `VECTOR_A.txt` | 5 | 2 |

`VECTOR_A` and `VECTOR_B` consume two steps rather than three because their
position is promoted unchanged at the middle level and no step is recorded for
it. That is the case the two Merkle modes treat differently and the one that has
historically been got wrong, so it is worth having in a published vector.

All six receipts carry the same signature. That is correct and not a defect:
they are six leaves of one frame, and the authority signs the frame, not each
object. Rebuilding the tree from all six digests reproduces the `merkleRoot`
inside that signed frame, which the self test checks.

Each receipt also carries a `timestampMetadata` block recording the NTP source,
stratum, measured clock offset, and the basis for the stated precision. It is
not used by any gate. It is there so that a reader can see what the recorded
time is actually worth rather than being asked to take the timestamp on trust.

---

## Where each gate is implemented

Line numbers are as of the current revision. Run `python3 selftest.py` if you
would rather confirm the behavior than read the source.

| What | File | Line |
|---|---|---|
| Gate 1, object integrity | `ghoststamp_verify.py` | 493 |
| Gate 2, Merkle inclusion | `ghoststamp_verify.py` | 518 |
| Gate 3, frame composition | `ghoststamp_verify.py` | 559 |
| Gate 4, authority signature | `ghoststamp_verify.py` | 628 |
| Inclusion proof walk, both modes | `ghoststamp_verify.py` | 102 |
| CURRENT mode node hash | `ghoststamp_verify.py` | 90 |
| LEGACY mode node hash | `ghoststamp_verify.py` | 94 |
| The `JSON.stringify` preimage rule | `ghoststamp_verify.py` | 257 |
| Pinned trust anchors | `ghoststamp_verify.py` | 312 |
| Verdict aggregation | `ghoststamp_verify.py` | 714 |
| ML-DSA.Verify, FIPS 204 Algorithm 3 | `ml_dsa.py` | 340 |
| ML-DSA.Verify_internal, Algorithm 8 | `ml_dsa.py` | 300 |
| pkDecode, Algorithm 22 | `ml_dsa.py` | 186 |
| sigDecode, Algorithm 26 | `ml_dsa.py` | 223 |
| SampleInBall, Algorithm 29 | `ml_dsa.py` | 237 |
| ExpandA, Algorithm 32 | `ml_dsa.py` | 267 |
| UseHint, Algorithm 40 | `ml_dsa.py` | 285 |
| Parameter sets, FIPS 204 Table 1 | `ml_dsa.py` | 69 |

---

## How the four gates chain together

**Gate 1** hashes your file and compares it with the digest in the receipt.

**Gate 2** walks the inclusion proof from that digest to a Merkle root, which
shows the file was one of the objects committed in its round.

**Gate 3** rebuilds the composite frame hash from the frame's six fields, which
is the step that puts the round's Merkle root inside the thing that gets signed.

**Gate 4** checks that a published authority signed exactly that composite frame
hash, and that the key which signed it matches a fingerprint published
independently of the receipt.

Gate 3 is the hinge. Without it, gates 2 and 4 are two true statements that are
not attached to each other: a root, and a signature over something. Swap the
digest and the Merkle root together for a different file and gates 1, 2 and 4
all still hold. Only gate 3 catches it. That control is in the self test, so you
can watch it catch it.

---

## Verdicts and exit codes

| Verdict | Meaning | Exit code |
|---|---|---|
| `VERIFIED` | all four gates ran and all four passed | 0 |
| `FAILED` | a gate ran and did not hold | 1 |
| `INCOMPLETE` | nothing failed, but a gate could not be evaluated | 2 |

Nothing less than four passes earns the word verified. A gate that could not be
evaluated is reported as undetermined, with the reason, and pulls the verdict
down to incomplete. An unchecked gate is never reported as a pass, and a check
that was not performed is never reported as a failure.

A skipped self test check is reported as `SKIP` and is never counted as a pass.

---

## Sidecar versions

| Version | Merkle mode | Self-contained |
|---|---|---|
| 1.0 | legacy, SHA3-256 over the hex concatenation as text | no |
| 1.1 | current, SHA-512 over the hex decoded to bytes | no |
| 1.2 | current | yes |

A version 1.2 receipt carries the six frame fields, so all four gates run from
the receipt alone with no second input. Earlier receipts record the composite
frame hash but not the fields that produce it, so gates 2 and 3 report
undetermined until a frame record is supplied with `--frame`.

A frame supplied with `--frame` always overrides one embedded in a 1.2 receipt,
so a receipt's own claim about its frame can be checked against a frame obtained
elsewhere.

---

## Two Merkle modes

Receipts come in two eras and they are opposite on the hash input, so the mode is
selected from the receipt and never guessed.

**Current** receipts, version 1.1 and later, carry `{hash, direction}` proof
steps where `direction` names the sibling's side, and each node hash decodes both
hex values to raw bytes before hashing with SHA-512.

**Legacy** receipts, version 1.0, carry a bare array of hashes with no direction
at all. Direction is derived from `leaf_index`, odd meaning the sibling is on the
left, and each node hash takes SHA3-256 over the concatenated hex as text.

Applying the wrong mode does not fail loudly. It produces a different root. Both
published vectors and both documented wrong answers are in `selftest.py`, so you
can watch the code get them right and get the wrong ones wrong.

Shared by both modes: leaves are sorted lexicographically before the tree is
built, there is no padding, an odd node is promoted unchanged to the next level,
and depth is dynamic. In legacy mode the index halves once per level of the tree,
not once per proof step. Those are the same thing only while every level gives
the node a sibling. The self test round trips every leaf position of every tree
size from 1 to 33 leaves, in both modes, which is 561 positions each.

---

## Trust anchors

Four fingerprints are pinned, as published at `trust.ghostledger.network`, which
is static content served from infrastructure separate from the ledger API. A
verifier must not accept a key merely because it arrived in the same digital
object as the signature it validates.

| Anchor | Role |
|---|---|
| Master Authority | Self-signed root. Authorizes the delegation certificates; signs no receipts or frames itself. |
| Frame Authority | Signs frames on the remote GhostLedger. |
| Sidecar Authority, Linux | Signs receipts produced on Linux. |
| Sidecar Authority, Windows | Signs receipts produced on Windows. |

Two ledgers, two signing roles. A receipt is expected to be signed by a Sidecar
Authority, on either platform; the two are separate keys holding the same role,
each authorized by its own delegation certificate, and a key that matches one
does not match the other. Role is part of the check: a receipt signed by the
Frame Authority is a valid signature by a published key in the wrong position of
the hierarchy, and is reported as undetermined rather than as a pass.

All four fingerprints are pinned at their full 64 bytes. A pin shorter than that
would be matched as a prefix and labeled with how many bytes were actually
compared, and anything under 32 bytes is refused outright. That path should never
fire, and the self test checks that it does not.

Receipts issued before the May 2026 Master Key Ceremony were signed by an
operational key that predates this published hierarchy. Their signatures are
checked and may well be valid, but there is no published fingerprint to tie them
to, so gate 4 is undetermined for them by design rather than by failure.

---

## The composite frame hash preimage

The preimage is `JSON.stringify` over exactly six fields in this key order:

```
height, prevHash, roundId, merkleRoot, leafCount, timestamp
```

That serialization is defined by JavaScript, which is the one place a Python
reimplementation can quietly diverge. `ghoststamp_verify.py` reproduces it
explicitly rather than handing the object to `json.dumps` and hoping, and refuses
outright on any value type that the two languages do not print identically. A
refusal makes gate 3 undetermined; it never makes it a failure.

Field types are part of the answer. A local frame's `timestamp` is an ISO 8601
string; the remote ledger uses Unix seconds. JSON distinguishes `1` from `"1"`,
so a field whose type changed in transcription produces a different hash. The
self test carries the correct hash and three documented wrong ones: a
Unix-second timestamp, a `leafCount` given as a string, and the same six values
in a different key order.

The remote GhostLedger composes its frame hash by a different rule, which this
repository does not implement. A remote-shaped frame record is reported as
undetermined rather than run through the local rule and reported against.

---

## Cryptography

ML-DSA-87 and ML-DSA-65 as implemented here use the FIPS 204 final parameter
sets: 4627-byte signatures with 2592-byte keys, and 3309 with 1952. Round-3
Dilithium would be 4595 and 3293. The self test checks those lengths, because a
verifier that silently accepted a round-3 signature would be checking the wrong
thing.

`ml_dsa.py` performs verification only. There is no signing code and no code path
that touches a secret key. Verifying one ML-DSA-87 signature takes about 15
milliseconds.

The browser verifier vendors `@noble/hashes` 2.4.0 and `@noble/post-quantum`
0.7.1, both MIT, inlined in readable source rather than compiled to a binary.
These are published packages. Fetch them and diff:

```bash
npm pack @noble/hashes@2.4.0 @noble/post-quantum@0.7.1
```

---

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.

Apache rather than MIT for one reason that is specific to this being a verifier:
section 4(b) requires anyone who modifies a file to carry a prominent notice
saying that they changed it. The obvious attack on a verifier is a fork quietly
edited to report VERIFIED whatever it is given, and this license obliges whoever
does that to say so. MIT carries no such requirement.

The vendored JavaScript in `ghoststamp-verifier.html` remains under its own MIT
license, reproduced in `THIRD_PARTY_LICENSES.md` and in the page itself.

---

## What this does not tell you

It does not contact the GhostLedger. Corroborating a frame against the published
ledger is a separate step and is deliberately not a prerequisite here, because
adding a network call would mean the answer depends on a server being reachable
and honest, which is the dependency the whole design exists to remove.

It checks one receipt. It says nothing about any other object in the round, or
about any other round.

A pinned key proves which key signed. It does not prove the authority was honest,
only that the signature is theirs and that the key was published somewhere this
repository does not control.
