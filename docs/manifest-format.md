# The MAV1 manifest format

`MAV1` is a line-oriented format for **reproducibility manifests**: documents
that record which crate at which version produced which artifact, what that
artifact hashes to, and which consumption edges an audit claims.

The format is deliberately small. There is no nesting, no escaping, no
quoting and no JSON: a reader can check a claim by eye, and every rejection
carries the line number of the offending directive.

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
