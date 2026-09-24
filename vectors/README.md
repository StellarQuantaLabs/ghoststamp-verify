# Test vectors

`VECTOR_A.txt` through `VECTOR_F.txt` are objects that were stamped, each with
its `.ghoststamp` receipt beside it. All six went into a single attestation
round: `round-1790222812759-72b54736`, frame height 62, six leaves, 2026-09-24.

Six and not one, deliberately. A receipt from a single-leaf round has an empty
inclusion proof, so gate 2 passes on it without walking anything. With six
leaves the tree is 6 to 3 to 2 to 1, the middle level has an odd node that is
promoted unchanged, and the receipts at leaf index 4 and 5 carry two proof steps
where the rest carry three.

All six share one signature. The authority signs the frame, not each object.
Rebuilding the tree from all six digests reproduces the `merkleRoot` inside that
signed frame.

`expected.json` records the gate outcome, leaf index, tree size and proof length
for each receipt, so `selftest.py` checks against a recorded expectation rather
than against whatever the code produces today.

`merkle_vectors.json`, `frame_vectors.json` and `noble_vectors.json` carry the
published Merkle vectors with their documented wrong roots, the frame
composition rule with three documented wrong hashes, and ML-DSA signatures
produced by the JavaScript implementation. Every value in `merkle_vectors.json`
also appears in `ghoststamp-verifier.html`, so both verifiers are demonstrably
fed the same inputs.

These files contain no secret material. A receipt is designed to be shown.
