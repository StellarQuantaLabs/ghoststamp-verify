# Contributing

Thank you for looking at this closely enough to want to change something. That is
the point of publishing it.

## What is most useful

**Telling me it is wrong.** A case where either verifier reaches the wrong verdict
is the most valuable thing you can send. If it is a false accept, where a verifier
says `VERIFIED` when a gate should have failed, please read
[SECURITY.md](SECURITY.md) and report it privately first rather than opening an
issue.

**Telling me it is unclear.** If a gate's explanation, an error message or the
README led you to the wrong conclusion about what was actually checked, that is a
real defect in a tool whose whole purpose is to be understood. Open an issue.

**A second opinion from a third implementation.** Two verifiers agreeing means
something. Three would mean more. If you write one, independently, from the
specification and the published vectors, I would like to know, and I would like to
know first about anything where it disagrees with these two.

## About pull requests

Pull requests are open and you are welcome to send one. Please read this first,
because I may not merge it, and I would rather you know why before you spend the
time than after.

A nonprovisional patent application covering this system is being prepared. Until
it is filed, I am not merging third-party code into the verifiers. Apache 2.0
section 5 already places any contribution under the license, so this is not about
rights in your code; it is about keeping the inventorship record clean while an
application is in preparation, and that is a question of who conceived what rather
than who wrote what.

So, in practice:

- A pull request that **demonstrates a bug** is extremely welcome. I will read it,
  reproduce it, credit you in the fix and in the release notes, and then most
  likely reimplement the fix myself rather than merge the diff.
- A pull request that **changes verification behavior** will probably be closed
  with an explanation rather than merged, for the reason above.
- Typos, broken links, documentation and build or packaging fixes that do not
  touch verification logic are straightforward and I will merge them.

None of that is a comment on the quality of your work. After the application is
filed this section will be rewritten and the answer will be different.

## Ground rules

- Do not test against production infrastructure. See the scope section of
  [SECURITY.md](SECURITY.md).
- The verifiers take no dependencies. `verify.py` uses the Python standard library
  and nothing else; the browser page vendors its cryptography inline and makes no
  network request. A change that adds a dependency to either will not be accepted,
  whatever else it does.
- The self test must pass. `python3 selftest.py` ends with `ALL CHECKS PASSED.`
  and `network connections opened: 0`. A check that finds nothing to test reports
  SKIP, never PASS, and a skipped check is not a passing one.

## Contact

Issues and pull requests for anything public. `compliance@stellarquantalabs.org`
for anything that should not be public yet.
