# Security Policy

## Supported versions

This project is versioned by release tag, and every release publishes the SHA-256
digest of each file in it. The digests are what identify a build; a version number
on its own does not.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Earlier releases | Fixes land in a new release, not as patches to old tags |

Release tags are immutable. A published tag is never moved to a different commit,
and release assets are never modified after publication. If a fix is needed, a new
release is published and the old one stays exactly as it was.

## Reporting a vulnerability

**Please do not report a suspected verification flaw through a public GitHub
issue.** A verifier that can be made to say VERIFIED when it should not is worth
coordinating on before it is published, and a public issue removes that option for
everyone.

Report privately through either channel:

1. **GitHub private vulnerability reporting (preferred).** The Security tab of
   this repository, then "Report a vulnerability". It is private to the maintainer
   and does not appear on the issue tracker.
2. **Email:** compliance@stellarquantalabs.org, with `[SECURITY]` at the start of
   the subject line.

### What to include

The more of this you can give me, the faster I can tell you whether you are right:

- **What you believe is wrong**, in one sentence
- **Which verifier**, the browser page or the Python one, and which version or
  release tag
- **The files that reproduce it.** An object and sidecar pair is ideal, even a
  synthetic one. If you cannot share them, the construction in words
- **Step by step instructions** to reproduce, including the exact command
- **What it printed** and what it should have printed
- **Which gate** you believe is at fault, if you know
- **Your assessment of impact**, in your own words

Proof-of-concept code is welcome but not required. A clear description of a
construction I can build myself is just as useful.

### What to expect

1. **Acknowledgment within seven days.** A window that will be kept, rather than
   a shorter one that reads better.
2. **A plain answer on reproduction.** I will tell you whether I could reproduce
   it, and if I could not, what I tried, so you can correct me.
3. **A severity call**, using the ordering below rather than a score.
4. **Progress updates** while a fix is being written, without you having to chase.
5. **Ninety days before public disclosure.** If a fix is not ready in that window
   I will tell you so rather than quietly asking for more time, and you are free
   to publish.
6. **Credit** in the advisory and the release notes, unless you would rather not
   be named.

There is no paid bounty program at this time. That may change, and a significant
finding may be recognized case by case. Valid reports are credited in the security
advisory and in the release notes that carry the fix.

## Scope

**In scope.** The files published in this repository:

- `ghoststamp-verifier.html`, the browser verifier
- `verify.py`, `ghoststamp_verify.py`, `ml_dsa.py`, the command line verifier
- `selftest.py`
- the test vectors under `vectors/`

**Out of scope.** Please do not test against production infrastructure. The
GhostLedger, the Ghoststamp daemon, the trust anchor and authority archive sites,
and ghoststamp.tech are not part of this repository and are not covered by the
safe harbor below. Reports about them are still welcome by email; just do not
probe them.

## What counts as a vulnerability here

Ordered by severity. There is no CVSS score, because CVSS is built for networked
services and does not describe a local verifier returning the wrong answer.

1. **False accept.** An object and sidecar pair, or a crafted sidecar, that makes
   either verifier report `VERIFIED` when a gate should have failed. This is the
   one that matters most.
2. **Gate bypass.** Any path where a gate that could not be evaluated is reported
   as a pass rather than as undetermined, or where the verdict is `verified` with
   fewer than four gates passing.
3. **Anchor confusion.** A public key that matches the wrong trust anchor, or a
   key in the wrong role accepted as a pass rather than reported as undetermined.
4. **Merkle proof forgery.** Any construction that walks to the recorded root
   without genuine inclusion, including abuse of odd-node promotion, direction
   handling, or a mode mismatch between the two Merkle modes.
5. **Frame substitution.** A frame whose six fields hash to the recorded composite
   frame hash while differing from the frame that was signed.
6. **Crashes and resource exhaustion** in either verifier. Lower severity, since
   both are local tools operating on data you already chose to open, but still
   worth reporting.

A **false reject**, where a genuine record fails to verify, is a correctness bug
rather than a security issue. Please open a normal issue; it is still something I
want to know about.

## Properties that are already known and considered

Please read these before reporting. Each is a real property of the design, each is
documented here deliberately, and none is treated as a finding on its own.

- **No Merkle domain separation.** Certificate Transparency prefixes leaf hashes
  with `0x00` and internal node hashes with `0x01` so a leaf can never be
  reinterpreted as an internal node. Ghoststamp does not. Exploiting the
  difference requires a SHA-512 preimage, so it is not a live weakness, but it is
  a genuine difference from CT and it is stated here rather than left to be found.
  A demonstration rather than an observation would of course be a finding.
- **Prefix matching on trust anchors.** A pinned fingerprint shorter than 64 bytes
  is matched as a prefix and labeled with how many bytes were compared; anything
  under 32 bytes is refused outright. All four pins currently shipped are the full
  64 bytes, and the self test checks that no pin is a prefix of another, so list
  order cannot decide which authority a key is attributed to.
- **The frame may come from the sidecar itself.** For a version 1.2 or later
  sidecar, gate 2 compares the root it walked against a root carried in the same
  file. That is not circular, because gate 3 shows those six fields hash to the
  composite frame hash and gate 4 shows an authority signed exactly that hash.
  Pass `--frame` to override it with a frame record obtained elsewhere.
- **Vendored cryptography is pinned, not resolved.** The browser verifier inlines
  `@noble/hashes` 2.4.0 and `@noble/post-quantum` 0.7.1 as readable source. No
  dependency scanner can see them, so advisories against those versions are
  tracked manually. `npm pack @noble/hashes@2.4.0 @noble/post-quantum@0.7.1` and a
  diff will confirm the inlined copies match the published packages.
- **Neither verifier contacts the GhostLedger.** Corroborating a frame against the
  published ledger is a separate step and is deliberately not a prerequisite. A
  stated limit, not an oversight.
- **A pinned key proves which key signed.** It does not prove the authority was
  honest. Also a stated limit.

## Verifying what you downloaded

Every file here is also served from <https://ghoststamp.tech/verify/> with its
SHA-256 digest published beside it, and each release lists the same digests. A copy
obtained anywhere else can be checked against those. GitHub's auto-generated source
archives are not covered by those digests, because archiving produces different
bytes; hash the individual files.

The Apache 2.0 license obliges anyone who modifies a file to state that they did.

## Safe harbor

I will not pursue legal action over good-faith security research carried out within
the scope above: against the files in this repository, run on your own machine,
using data you created or the test vectors published here. Do not access data that
is not yours, do not test production infrastructure, and give me a reasonable
opportunity to respond before publishing.

This safe harbor covers only claims Stellar Quanta Labs could itself bring. It
does not waive the rights of any third party, and it does not authorize activity
that is unlawful independently of it.

---

**Last updated:** 2026-12-03
