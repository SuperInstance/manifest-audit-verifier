# Real-stack MAV2 conformance run

This directory holds a **real** dogfood of MAV2 (`manifest-audit-verifier`
0.1.1) against artifacts that actually exist in the SuperInstance fleet. It
is the MAV2 counterpart of the MAV1 run next door (`..`), and it closes the
three gaps that run could not close.

## Contents

| File | What it is |
|---|---|
| `weightloom-stack.mav` | MAV2 manifest over the weightloom stack (weight-journal 0.1.1, verdict-weight 0.1.1, tensor-region-merge 0.1.0, weight-lattice 0.1.0, determinism-harness 0.1.0, verdict-log 0.1.4): the same 20 pins and 20 edges as the MAV1 manifest, plus a consumer id on every edge and 3 relation edges. |
| `camel-conformance.mav` | MAV2 manifest over the camel conformance corpus (camel 0.1.3): 5 pins, 5 edges, 2 relation edges and **1 tree digest** covering all 481 files of the P2 corpus. |
| `verify.log` | The clean runs: both manifests as one set, each manifest alone, and the camel manifest with no registry snapshot. |
| `tamper.log` | One bit flipped in a copy of the P2 corpus: the tree digest moves and the verifier names the exact record that no longer holds. |

The registry snapshot and the raw crates.io API responses are shared with the
MAV1 run: `../cratesio-snapshot.txt` and `../api/`.

## What MAV2 adds over the MAV1 run

1. **A tree digest (G1).** The MAV1 camel manifest could not express a
   directory digest, so the P2 corpus (481 files) was pinned by a
   deterministic 20-file sample plus a `declares` line: 20 of 480 fixtures,
   4.2 percent, and the authoritative corpus digest
   `6acd927778a1175ad44caa4ebd850a0ea4c6121f749820b085074d878aa6ea0d`
   lived in a **comment**, where it was not machine-checked. The MAV2
   manifest pins the whole corpus with one directive:

   ```text
   tree p2-corpus root=conformance/fixtures/p2 files=481 sha256=cb37dd5270cdad02ec2105c3fdb5f1d450b7ffc75967a97107dee7000f968eb4
   ```

   The digest is computed by the verifier from the bytes on disk: sha256
   over the sorted concatenation of `<relpath> NEWLINE <sha256hex> NEWLINE`
   lines, with `<relpath>` relative to the tree root. **This is MAV2's own
   convention, not camel's**: camel's `gen_pairs.py` folds `<sha256>  <relpath>`
   lines, so the two digests describe the same 481 files but differ in
   value. Do not compare them.

2. **A consumer on every edge (G2).** MAV1 edge records name the producer
   and the path but not the consumer, so the consuming crate could only
   live in a comment above the edge. The MAV2 edges carry the consumer
   inline:

   ```text
   requires tensor-region-merge@^0.1.0 artifact tensor-region-merge/src/merge.rs by weight-lattice@0.1.0
   ```

   The consumer is documentation only: it changes no check outcome, and it
   is rejected in a `MAV1` manifest.

3. **Relation edges (G3).** The stack's real coupling is by documented
   shape, not by a file-level dependency (no crate in the stack depends on
   another). MAV2 names that coupling with `conforms-to` and `mirrors`
   edges. A relation needs no local bytes: the verifier checks the named
   crate against the registry snapshot and, where the artifact is also
   pinned locally, that the pin carries the same schema.

## Reproducing the clean run

```text
mav-verify weightloom-stack.mav camel-conformance.mav \
    --registry ../cratesio-snapshot.txt --root <root>
exit: 0        errors: 0   warnings: 0
```

`<root>` is a directory holding the pinned artifacts under the paths the
manifests use: one directory per fleet repository (`weight-journal/`,
`verdict-weight/`, ...) and, for the camel manifest, a `conformance/`
directory laid out as in the camel repository.

## Reproducing the tamper

Flip one bit of `conformance/fixtures/p2/valid/v0000.pair` in a copy of the
tree (byte 12, `0x69` -> `0x68`, length unchanged at 732 bytes) and re-run
the same command. The manifest is not modified, so the verifier reports the
record that no longer holds:

```text
mav-verify: camel-conformance.mav:37: TREE-DIGEST-MISMATCH conformance/fixtures/p2:
  expected sha256 cb37dd5270cdad02ec2105c3fdb5f1d450b7ffc75967a97107dee7000f968eb4
  but tree p2-corpus under conformance/fixtures/p2 hashes to
  000fac62777a9e901d5abbc7209269a0c78b3180bb6bca8bfdf3998add25a479 (481 files)
exit: 1
```

## The MAV1 run is still here

The MAV1 manifests and logs stay in `..` unchanged: they are the
back-compatibility evidence for 0.1.1 (MAV1 files parse and verify exactly
as they did under 0.1.0, and a MAV1 manifest rejects the MAV2 directives
with a typed error).
