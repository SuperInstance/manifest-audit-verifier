# Real-stack MAV1 conformance run

This directory holds a **real** dogfood of MAV1 (`manifest-audit-verifier`
0.1.0) against artifacts that actually exist in the SuperInstance fleet. It
is not a fixture: every digest below is the sha256 of bytes taken from a
repository checkout or from a published `crates.io` tarball.

> The **MAV2** run (0.1.1) is in [`mav2/`](mav2/): the same artifacts,
expressed with a tree digest over the 481-file P2 corpus, a consumer on
every edge and shape-level relation edges. This directory stays as the
MAV1 back-compatibility evidence.

## Contents

| File | What it is |
|---|---|
| `weightloom-stack.mav` | MAV1 manifest over the weightloom stack (weight-journal 0.1.1, verdict-weight 0.1.1, tensor-region-merge 0.1.0, weight-lattice 0.1.0, determinism-harness 0.1.0, verdict-log 0.1.4): 20 pins, 20 edges. |
| `camel-conformance.mav` | MAV1 manifest over the camel conformance corpus (camel 0.1.3): 25 pins, 25 edges, 1 declaration. |
| `cratesio-snapshot.txt` | The registry snapshot used for every run: one `<crate> <version>` per line, fetched 2026-12-30 from `https://crates.io/api/v1/crates/<name>` with user-agent `superinstance-research-staging`. |
| `api/` | The raw crates.io API responses the snapshot was derived from (one JSON per crate). |
| `verify.log` | The clean runs: both manifests as one set, each manifest alone, and the camel manifest with no registry snapshot. |
| `tamper.log` | One byte flipped in a copy of the tree; the verifier names the exact record that no longer holds. |

## Reproducing the clean run

```text
mav-verify weightloom-stack.mav camel-conformance.mav \
    --registry cratesio-snapshot.txt --root <root>
exit: 0        errors: 0   warnings: 0
```

`<root>` is a directory holding the pinned artifacts under the paths the
manifests use: one directory per fleet repository (`weight-journal/`,
`verdict-weight/`, ...) and, for the camel manifest, a `conformance/`
directory laid out as in the camel repository. The camel manifest verifies
in situ in the camel repository:

```text
cd camel
mav-verify conformance/MAV/camel-conformance.mav \
    --registry cratesio-snapshot.txt --root .
exit: 0        errors: 0   warnings: 0
```

## Reproducing the tamper

Flip one byte of `verdict-weight/tests/golden/verdict-weight.golden.jsonl`
in a copy of the tree (byte 100, `0x3a` -> `0x3b`, length unchanged at
60407 bytes) and re-run the same command. The manifest is not modified, so
the verifier reports the record that no longer holds:

```text
mav-verify: weightloom-stack.mav:45: DIGEST-MISMATCH
  verdict-weight/tests/golden/verdict-weight.golden.jsonl:
  expected sha256 26c9f388efaf5528a61361d281981aa385e0bc8b600ee23b69c773caf1631fa5
  but verdict-weight/tests/golden/verdict-weight.golden.jsonl hashes to
  496a3368c0364cffbbfdc5ae4e644dfb4662c777ddf53ee540bc13ffe070b5c5 (60407 bytes)
exit: 1
```

## What MAV1 could not say

The manifests are clean, but three things had to be worked around. They are
the input to a 0.1.1 requirements list.

1. **No tree/directory digest.** The camel P2 corpus is 480 fixtures whose
   authoritative digest is the tree digest
   `6acd927778a1175ad44caa4ebd850a0ea4c6121f749820b085074d878aa6ea0d`.
   MAV1 has no directive for it, so the corpus is pinned per file (the
   index, the golden, the generator, the results file and a deterministic
   20-fixture sample) plus one `declares` line for the directory. The
   tree digest itself lives in a **comment**, where it is not
   machine-checked.
2. **One subject per manifest, and the subject is one crate@version.** A
   manifest about a set of crates has to name a pseudo-crate: this stack
   manifest declares `manifest weightloom-stack@0.1.0`, which is not a
   published crate.
3. **Edge records carry no consumer.** `requires <crate>@<range> artifact
   <path>` names the producer and the path but not the consumer, so the
   consuming crate can only live in a comment. The stack's real coupling
   is by documented shape (verdict-weight mirrors the journal record
   layout; tensor-region-merge uses the same merge discipline;
   weight-lattice is the state-side companion) and no crate in the stack
   depends on another, so there is no byte-level dependency to pin.
