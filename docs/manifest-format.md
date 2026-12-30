# The MAV1/MAV2 manifest format

`MAV1` is a line-oriented format for **reproducibility manifests**: documents
that record which crate at which version produced which artifact, what that
artifact hashes to, and which consumption edges an audit claims.

The format is deliberately small. There is no nesting, no escaping, no
quoting and no JSON: a reader can check a claim by eye, and every rejection
carries the line number of the offending directive.

**Revisions.** This document describes **REV 2**, which adds the tree
digest, the consumer field and the two relation edges to the frozen REV 1
(`MAV1`) grammar. A REV 1 manifest is still valid, byte for byte: the
magic line selects the grammar.

| Revision | Magic | Adds |
|---|---|---|
| REV 1 | `MAV1` | `manifest`, `schema`, `generated_ms`, `provides`, `requires`, `declares` |
| REV 2 | `MAV2` | `tree`, the `by <consumer-id>` field on `requires`, `conforms-to`, `mirrors` |

A `MAV1` manifest that uses a REV 2 directive is rejected with
`REQUIRES-MAV2`; a `MAV2` manifest may use every REV 1 directive. The
directives added in REV 2 are described in
[REV 2 additions](#rev-2-additions) below.

## Lexical structure

A manifest is a sequence of lines, each terminated by `\n`. The final line
must be newline-terminated: a file whose last line lacks `\n` is rejected
with `MISSING-TRAILING-NEWLINE`.

A line is:

- **blank** — ignored;
- a **comment** — starts with `#` after leading whitespace; ignored;
- a **directive** — the first whitespace-separated token selects the
  directive, the rest are its fields.

Fields are separated by one or more spaces or tabs. There are no quotes and
no escape sequences: a field is exactly the run of non-whitespace characters.

## Directives

### `manifest <crate>@<version>`

Names the crate the manifest describes. Required, exactly once.

```text
manifest claim-surface@0.1.4
```

The crate name must match `[A-Za-z0-9_-]{1,64}` — the shape crates.io
accepts. The version must be `major.minor.patch`.

### `schema <namespace>/<kind>/v<n>`

The schema id of the manifest document itself. Required, exactly once. The
shape is three `/`-separated segments; the first two are
`[A-Za-z0-9_-]+`, the last starts with `v`.

```text
schema claim-surface/manifest/v1
```

### `generated_ms <milliseconds>`

When the manifest was generated, in milliseconds since the Unix epoch.
Required, exactly once. The value must be a non-negative integer.

```text
generated_ms 1767225600000
```

### `provides <crate>@<version> artifact <path> sha256 <64 hex> schema <schema-id>`

Pins a local artifact. The field order is fixed:

| Field | Meaning |
|---|---|
| `<crate>@<version>` | The crate that produced the artifact, at an exact version |
| `artifact` | The literal keyword |
| `<path>` | The artifact's path, relative to the manifest's root directory |
| `sha256` | The literal keyword |
| `<64 hex>` | The artifact's SHA-256 digest, 64 lowercase hexadecimal characters |
| `schema` | The literal keyword |
| `<schema-id>` | The artifact's schema id, in the same shape as the manifest's |

```text
provides claim-surface@0.1.4 artifact evidence/decls.jsonl sha256 8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302 schema claim-surface/declarations/v1
```

The verifier checks that the file at `<path>` exists and that its SHA-256
equals the declared digest. A path must be relative, must not contain a
`..` segment, and may contain only `[A-Za-z0-9._-]` and `/`.

Each artifact may be pinned by at most one `provides` directive in a
manifest; a second pin of the same path is a `DUPLICATE-ARTIFACT` error.

### `requires <crate>@<range> artifact <path>`

A consumption edge that a local pin must satisfy.

```text
requires claim-surface@^0.1.4 artifact evidence/decls.jsonl
```

The edge is satisfied when some `provides` record **in the verified manifest
set** pins the same artifact path from the same crate at a version inside the
range. A `requires` with no matching record is an error
(`REQUIREMENT-UNSATISFIED`); one matched only by versions outside its range
is an error (`REQUIREMENT-OUT-OF-RANGE`).

### `declares <crate>@<range> artifact <path>`

An edge that is acknowledged but **not** pinned locally: the bytes are not
materialized in this tree, so only the registry snapshot can vouch for it.

```text
declares tensor-region-merge@^0.1.0 artifact artifacts/merge.jsonl
```

When a registry snapshot is supplied, the crate must be known to it and some
published version must satisfy the range. A `declares` edge never requires a
local `provides` record.

## REV 2 additions

Everything below requires the `MAV2` magic line. A `MAV1` manifest that
uses any of it is rejected with `REQUIRES-MAV2`, naming the line.

### `tree <name> root=<relpath> files=<N> sha256=<64 hex>`

Pins a **directory** with one number. A corpus of hundreds of files can
be certified with one directive, instead of one `provides` line per file.

| Field | Meaning |
|---|---|
| `<name>` | An identifier for this tree, unique within the manifest: `[A-Za-z0-9_-]{1,64}` |
| `root=<relpath>` | The directory the tree is rooted at, relative to the manifest root. The same safety rules as an artifact path: relative, no `..` segment, `[A-Za-z0-9._-]` and `/` |
| `files=<N>` | How many files the tree holds. A non-negative integer |
| `sha256=<64 hex>` | The tree digest, in the same shape as every other digest |

```text
tree camel-p2-corpus root=conformance/fixtures/p2 files=481 sha256=cb37dd5270cdad02ec2105c3fdb5f1d450b7ffc75967a97107dee7000f968eb4
```

**The tree digest, exactly.** The digest is the SHA-256 of a
concatenation built from the files under the tree root:

1. Take every **regular file** under `root`. Symbolic links and other
   non-regular entries are not covered.
2. Compute the SHA-256 of each file's bytes.
3. Sort the files by their path **relative to the tree root**, ascending
   byte order. The relative path uses `/` as the separator and never
   starts with `./`, so the digest does not depend on where the tree is
   mounted.
4. Concatenate, for each file in that order, the bytes
   `<relpath>\n<sha256hex>\n`: the relative path, one newline, the 64
   lowercase hexadecimal characters of the file's digest, one newline.
5. The tree digest is the SHA-256 of that concatenation.

```text
a.txt\n<sha256 of a.txt>\n
b.txt\n<sha256 of b.txt>\n
nested/c.txt\n<sha256 of nested/c.txt>\n
```

Sorting before folding is what makes the digest independent of the order
a filesystem hands out directory entries. The crate exposes this fold as
`manifest_audit_verifier::tree_digest`, which takes the `(path, digest)`
pairs and needs no filesystem at all; `mav-verify` walks the tree when it
has filesystem access.

A tree that cannot be walked is an error, never a silent pass:
`MISSING-TREE`, `UNREADABLE-TREE` or `UNVERIFIABLE-TREE`. A tree whose
bytes do not fold to the declared digest is `TREE-DIGEST-MISMATCH`, and a
tree whose file count differs from `files=<N>` is
`TREE-FILE-COUNT-MISMATCH`.

### `requires <crate>@<range> artifact <path> by <consumer-id>`

The `requires` edge may name the consumer:

```text
requires verdict-log@^0.1.4 artifact verdict-log/schema/verdict-log.run.v1.schema.json by weight-journal@0.1.1
```

The consumer id is a free-form token: it has no whitespace and no control
characters. **The field is documentation.** It changes nothing about what
the edge means or how it is checked — the edge is still satisfied by a
`provides` record for the same crate and artifact at a version inside the
range — and it round-trips through the parser unchanged.

### `conforms-to` and `mirrors`

Two relation edges record a coupling by **shape**, not by bytes: the
consumer implements the same record layout as the named artifact without
reading that artifact's bytes.

```text
conforms-to weight-journal@^0.1.1 artifact weight-journal/src/adapter.rs schema verdict-log/run/v1
mirrors weight-journal@^0.1.1 artifact weight-journal/src/adapter.rs
```

| Directive | Meaning |
|---|---|
| `conforms-to <crate>@<range> artifact <path> [schema <schema-id>]` | The consumer's artifact conforms to the named schema |
| `mirrors <crate>@<range> artifact <path> [schema <schema-id>]` | The consumer's artifact mirrors the layout of the named artifact |

A relation edge needs **no local pin**: it is not a claim that the bytes
are present. What it does need is:

- the crate on the other side to be in the registry snapshot
  (`RELATION-CRATE-UNKNOWN`), and the range to be satisfiable by a
  published version (`RELATION-VERSION-UNPUBLISHED`); and
- when the manifest names a `schema` and the same crate and artifact are
  *also* pinned locally, the pinned artifact to carry that schema
  (`RELATION-SCHEMA-MISMATCH`).

The edge direction is implied by the manifest that holds it: the
consumer is the manifest's subject.

## Version ranges

Ranges read the way Cargo reads requirements:

| Syntax | Meaning |
|---|---|
| `^1.2.3` | `>=1.2.3` and below the next incompatible release: `<2.0.0` |
| `^0.1.4` | `>=0.1.4, <0.2.0` |
| `^0.0.3` | `>=0.0.3, <0.0.4` |
| `=1.2.3` | exactly `1.2.3` |
| `>=1.2.3` | `1.2.3` or newer |
| `>1.2.3` | strictly newer |
| `<=1.2.3` | `1.2.3` or older |
| `<1.2.3` | strictly older |
| `*` | any version |
| `1.2.3` | a bare version is a caret requirement |
| `>=1.0.0, <2.0.0` | comma-separated comparators are a conjunction |

Versions are `major.minor.patch` decimal components only. Pre-release and
build metadata are rejected: a range check that quietly ignores a
pre-release suffix is exactly the kind of check that produces a wrong
"pass".

## The registry snapshot

The registry snapshot is a separate file, one `<crate> <version>` pair per
line. Blank lines and `#` comments are ignored; a comment is the natural
place to record the fetch date and the source URL.

```text
# crates.io snapshot, fetched 2026-12-30
# source: https://crates.io/api/v1/crates/weight-journal
weight-journal 0.1.0
```

The verifier performs no network access. The snapshot is an input, and the
freshness of the registry view is exactly the freshness of that file.

## Error names

Every parse rejection is a typed variant, and every one carries a line
number:

| Error | Cause |
|---|---|
| `EMPTY` | the manifest has no content |
| `BAD-MAGIC` | the first non-blank line is not `MAV1` |
| `UNKNOWN-DIRECTIVE` | a directive the grammar does not define |
| `MISSING-FIELD` | a required field is absent |
| `UNKNOWN-FIELD` | an unexpected field or keyword |
| `DUPLICATE-FIELD` | a single-occurrence directive appears twice |
| `BAD-DIGEST` | a digest that is not 64 lowercase hex characters |
| `BAD-VERSION` | a version that is not `major.minor.patch` |
| `BAD-VERSION-RANGE` | a range that cannot be parsed |
| `BAD-SCHEMA-ID` | a schema id of the wrong shape |
| `BAD-ARTIFACT-PATH` | an artifact path that is not a safe relative path |
| `BAD-CRATE-NAME` | a crate name crates.io would not accept |
| `DUPLICATE-ARTIFACT` | two `provides` directives claim the same artifact |
| `BAD-TIMESTAMP` | a timestamp that is not a non-negative integer |
| `MISSING-TRAILING-NEWLINE` | the final line is not newline-terminated |
