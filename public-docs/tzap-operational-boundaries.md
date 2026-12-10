# tzap operational boundaries

This document keeps operator-facing boundary cases out of the project README.
The README is for the product promise, installation, and quick starts; this file
is for exact CLI behavior when a command asks for a shape outside the current
writer or reader path.

## Unsupported archive revision

Readers inspect the fixed archive header before applying revision-specific
layout rules. If an archive was written by a newer tzap format revision than
the installed reader supports, `tzap` exits with `12 unsupported-revision`
instead of reporting a wrong key or corrupt archive.

Example with a future archive revision:

```sh
tzap list --keyfile project.key future-v45.tzap
# exit 12: unsupported-revision
```

What to do:

- Upgrade tzap or use a reader that supports the archive's
  `volume_format_rev`.
- Do not repair, rewrite, or re-save the archive with the older reader.
- Treat this as a reader capability mismatch, not as evidence that the key,
  passphrase, or archive bytes are bad.
- Automation should key on exit code `12` / label `unsupported-revision` and
  surface the required reader upgrade action to the operator.
- `tzap verify --json` does not emit partial authentication, decryption, or
  RootAuth status fields for unsupported revisions. Its error object is limited
  to the observed revision, supported reader maximum, and upgrade action.

## Writer shape validation

The writer validates archive layout choices before writing bytes. If a request
cannot produce a valid v0.45 archive with this implementation, `tzap` exits with
`16 unsupported-feature`.

Examples:

```sh
tzap create --keyfile project.key --block-size 3 -o bad.tzap ./project
# exit 16: unsupported-feature
```

`--block-size` must be even and at least 4096 bytes.

```sh
tzap create \
  --keyfile project.key \
  --chunk-size 4M \
  --envelope-size 1M \
  -o bad.tzap \
  ./project
# exit 16: unsupported-feature
```

`--chunk-size` must be non-zero and no larger than `--envelope-size`.

```sh
tzap create \
  --keyfile project.key \
  --volume-size 1K \
  -o split.tzap \
  ./project
# exit 16: unsupported-feature
```

`--volume-size` must have room for per-volume metadata and at least one block.

What to do:

- Use the default `--block-size`, `--chunk-size`, and `--envelope-size` unless
  you need a specific profile.
- Keep `--chunk-size <= --envelope-size`.
- Increase very small `--volume-size` values.
- Large regular-file input sets are supported. The writer emits multiple
  IndexShard objects and directory-hint shards when the v0.45 layout requires
  them.
- If `tzap create` still returns `unsupported-feature`, check the exact resource
  choice in the diagnostic and the additional boundaries below.

## Bootstrap sidecars and multi-volume inputs

Bootstrap sidecars are created and consumed only with single-volume CLI paths:

```sh
tzap create \
  --keyfile project.key \
  --bootstrap-out archive.tzap.bootstrap \
  -o archive.tzap \
  ./project

tzap list \
  --keyfile project.key \
  --bootstrap archive.tzap.bootstrap \
  archive.tzap
```

Do not request `--bootstrap-out` while creating multi-volume output:

```sh
tzap create \
  --keyfile project.key \
  --volumes 2 \
  --bootstrap-out archive.tzap.bootstrap \
  -o archive.tzap \
  ./project
# exit 16: unsupported-feature
```

Do not combine `--bootstrap` with a multi-volume open input set:

```sh
tzap list \
  --keyfile project.key \
  --bootstrap archive.tzap.bootstrap \
  archive.vol000.tzap \
  --volume archive.vol001.tzap
# exit 16: unsupported-feature
```

This is a preflight CLI rejection: it happens before archive paths, sidecar
paths, or key material are read. The diagnostic says multi-volume inputs with
`--bootstrap` are unsupported and tells callers to pass volume files without the
sidecar.

What to do:

- For single-volume workflows, use `--bootstrap-out` on create and `--bootstrap`
  on list, verify, or extract when the sidecar is useful.
- For multi-volume workflows, pass the available volume files and omit
  `--bootstrap-out` and `--bootstrap`.

## Root-authenticated v45 archives

The core library and CLI can create and verify root-authenticated v45 archives
with the Ed25519 helper profile or an X.509 certificate profile. CLI Ed25519
signing uses a 32-byte signing seed and writes the derived 32-byte public key
through `signing-keygen`. CLI X.509 signing uses a leaf certificate plus its
private key, and verification uses supplied CA roots or OpenSSL default roots.

Example CLI flow:

```text
tzap signing-keygen \
  --secret-output root.signing.hex \
  --public-output root.public.hex

tzap create \
  --keyfile project.key \
  --signing-key root.signing.hex \
  -o archive.tzap \
  ./project

tzap create \
  --no-encryption \
  --signing-key root.signing.hex \
  -o public.tzap \
  ./project

tzap create \
  --keyfile project.key \
  --signing-cert signer.pem \
  --signing-private-key signer.key \
  --signing-chain intermediate.pem \
  -o archive-x509.tzap \
  ./project

tzap verify \
  --keyfile project.key \
  --trusted-public-key root.public.hex \
  archive.tzap

tzap verify \
  --public-no-key \
  --trusted-public-key root.public.hex \
  archive.tzap

tzap verify \
  --keyfile project.key \
  --trusted-ca-cert root-ca.pem \
  archive-x509.tzap
```

Operational shape:

- `--signing-key` may be combined with raw-key, passphrase,
  `--no-encryption`, dictionary, and normal volume options.
- `--signing-cert` uses the leaf certificate as signer identity and stores the
  RootAuth signature plus optional `--signing-chain` intermediates in the
  authenticator value.
- Key-holding RootAuth verification is requested by adding
  `--trusted-public-key` to ordinary `tzap verify`.
- X.509 RootAuth verification is requested by adding `--trusted-ca-cert` and/or
  `--trusted-system-roots` to ordinary `tzap verify`.
- X.509 verification reports the certificate subject, issuer, serial number,
  certificate SHA-256, verified chain subjects, trust anchor subject, signature
  scheme, signer-claimed signing time, chain validation time, and verifier
  policy labels.
- Public no-key verification is requested with `--public-no-key` plus
  `--trusted-public-key`, `--trusted-ca-cert`, or `--trusted-system-roots`. It
  does not use `--keyfile`, `--password`, `--password-stdin`, or `--bootstrap`.
- X.509 RootAuth signing time is a signer-claimed timestamp embedded in the
  authenticator. Verification uses verifier current time for certificate
  validity checks unless a future trusted-timestamp profile supplies separate
  evidence. The signer-claimed time is not a trusted timestamp token,
  transparency log proof, notarization receipt, or revocation proof.
- Successful public no-key verification reports
  `public_data_block_commitment_verified`,
  `public_physical_completeness_unverified`, and
  `public_recovery_margin_unchecked`.

### X.509 trust boundary

The v45 X.509 verification profile does not enforce KeyUsage or
ExtendedKeyUsage on the signing leaf. A certificate that chains to a trusted
root verifies as a signing leaf when it has the plain `digitalSignature`
KeyUsage bit, when it carries no KeyUsage at all, or when it is itself a
CA:true certificate. This is an operational boundary of the current profile,
not a configuration error.

Consequences:

- Under `--trusted-system-roots`, any holder of the private key of a
  non-expired certificate that chains to an OS root — including a free TLS
  server certificate or a subordinate CA certificate — can sign an archive
  that verifies as trusted.
- Verification still requires a valid chain to the trusted roots and validity
  at verifier current time, and signing still requires the leaf's private key.

What to do:

- Prefer `--trusted-ca-cert` pinned to a CA you control, and issue
  document-signing certificates with a constrained profile for signing
  identities.
- Treat `--trusted-system-roots` verification as a scope-of-trust statement:
  it proves "a private key chaining to an OS root signed this archive", not
  "a dedicated signing certificate signed this archive".
- Do not rely on a certificate's EKU (such as `serverAuth`) to exclude
  certificates from archive signing under the current profile.
- A future plugin-spec revision that mandates a document-signing EKU and/or
  rejects CA:true leaves will lift this boundary.

## Explicit plaintext archives

`--no-encryption` is the v45 mode for workflows that intentionally publish
archive payloads and metadata without archive key material. It sets
`aead_algo = None`, `kdf_algo = None`, and uses unkeyed v45 integrity digests
for fixed metadata instead of HMAC.

Example:

```text
tzap create \
  --no-encryption \
  --signing-key root.signing.hex \
  -o public.tzap \
  ./project

tzap verify \
  --trusted-public-key root.public.hex \
  public.tzap

tzap verify \
  --public-no-key \
  --trusted-public-key root.public.hex \
  public.tzap
```

Operational shape:

- `--no-encryption` provides no confidentiality. Anyone with the archive bytes
  can read payloads and metadata.
- RootAuth signing can still authenticate archive integrity and signer
  provenance for plaintext archives.
- `tzap list`, `tzap extract`, and ordinary `tzap verify` open unencrypted
  archives without `--keyfile`, `--password`, or `--password-stdin`.
- `--public-no-key` remains separate because it verifies public RootAuth
  commitments without opening archive contents.
- The old `--insecure-zero-key` flag is no longer supported and now exits with a
  usage error; use `--no-encryption` for plaintext archives.

## Archive stdin and file paths

For `verify`, `list`, and extract-all, `-` is archive stdin for the live
non-seekable profile: single-volume archive streams with a raw `--keyfile` or
no key for an unencrypted archive. Dictionary-compressed streams require a matching
`--bootstrap` sidecar. `--password-stdin` reads passphrases for file-backed
archives; it cannot share stdin with archive bytes.

Example:

```sh
cat archive.tzap | tzap verify --keyfile project.key -
cat archive.tzap | tzap list --keyfile project.key -
cat archive.tzap | tzap extract --keyfile project.key -C restored -
cat public.tzap | tzap verify -
cat dictionary.tzap | tzap verify --keyfile project.key --bootstrap dictionary.tzap.bootstrap -
```

Unsupported stdin combinations:

- Selected-path extraction from `-` rejects with `unsupported-feature`.
- `extract - --stdout` rejects with `unsupported-feature`.
- Additional `--volume` inputs, passphrase modes, RootAuth external
  verification, public no-key verification, and multi-volume recovery are
  file-backed only.
- A real file named `-` can still be addressed as `./-`.

## File-backed random access

Key-holding `list`, `extract`, and `verify` open archive paths through the core
file-backed `ArchiveReadAt` reader. Opening authenticates the fixed headers and
terminal metadata, then reads index objects through positional reads. It does
not copy the whole archive into memory before an operation starts.

Operational shape:

- Default `tzap list` reads terminal and encrypted index metadata only.
- `tzap extract archive.tzap path/in/archive` reads the selected member's index
  metadata and payload envelopes. Unselected payload envelopes are not read as
  part of that targeted extraction.
- `tzap verify` is intentionally a full archive walk: it reads all relevant
  payload and metadata blocks to validate integrity.
- Public no-key verification still needs a complete volume set and validates
  public RootAuth data-block commitments rather than providing keyed extraction.

Recovery order for the core file-backed key-holding reader is:

1. Locate enough layout authority from physical startup metadata, terminal CMRA,
   locators, or an allowed bootstrap authority.
2. Repair and validate critical metadata before trusting payload locations:
   startup headers, CMRA rows, terminal metadata, IndexRoot, index shards,
   directory hints, and dictionary metadata when present.
3. Build the archive map from the repaired metadata, including block size, slot
   boundaries, object extents, parity classes, and file indexes.
4. Repair the main payload objects within their object-local FEC budget, then
   authenticate/decrypt/decompress before data is returned or written.

This sequencing lives in `tzap-core`, not only the CLI wrapper. Downstream
projects using the normal key-holding open, verify, list, extract, and
file-backed `ArchiveReadAt` APIs benefit from the same repair behavior.

## Verify repaired copies

Key-holding `tzap verify` can write separate fixed sibling copies for present
volumes with recoverable BlockRecord or critical-metadata damage, and can
reconstruct a missing volume when all required bytes are recoverable. For
file-backed v45 inputs, this includes CRC failures, malformed fixed slots such
as a damaged `TZBK` marker or reserved BlockRecord bytes, recovered critical
metadata, and CMRA/locator copies. A truncated final CMRA shard row can also be
recovered when the remaining CMRA parity is sufficient:

```sh
tzap verify --keyfile project.key --write-repaired archive.tzap
# writes archive.fixed.tzap when recoverable damage was found

tzap verify --keyfile project.key --write-repaired archive.vol003.tzap
# writes archive.fixed.vol003.tzap when that volume had recoverable damage
```

For a multi-volume archive, supply the complete set of existing volumes. If a
volume is absent but reconstructible, TZAP writes its fixed sibling, for
example `archive.fixed.vol003.tzap`; the absent original path remains absent.
After success, users can manually replace the corresponding damaged or missing
volume with its fixed copy.

Operational shape:

- Original archive files are never modified.
- Only damaged or missing volumes are emitted as fixed copies; intact volumes
  remain the original inputs.
- The command reopens the candidate set and runs full content verification
  before publishing any fixed copies. It also applies the requested RootAuth
  verification.
- Existing repaired output paths are not overwritten.
- `--write-repaired` requires key-holding, file-backed verify.
- `--write-repaired` is rejected with archive stdin, `--public-no-key`, and
  `--bootstrap`.
- If the archive cannot be completely repaired and verified, the command fails
  without publishing fixed outputs. This includes damage beyond the configured
  FEC budget or unrecoverable metadata.
- Exit behavior: `0` means verification succeeded; with no recoverable changes,
  no fixed copy is written. Unrecoverable archive damage returns exit `11`
  (`corrupt-archive`), with diagnostics such as `missing-volume` when relevant.
  If you switch to `extract --salvage`, exit `4` means partial salvage; inspect
  the extracted files and diagnostics before using them.
- Outputs are published only after validation, using collision-safe sibling
  files. If a filesystem error occurs during a multi-file publish, TZAP removes
  copies already published during that invocation when possible. A machine or
  process failure during that short publish phase can still leave a subset of
  verified copies; a successful command indicates the complete set was written.
- The reusable repair API is in `tzap-core`. Downstream callers should compute
  one `ArchiveRepairPlan` with `OpenedArchive::repair_plan()`, use that plan to
  write every fixed volume to an empty seekable sink, then reopen and verify
  their exact candidate set before treating it as fixed.

What to do:

- Run ordinary `tzap verify` first when you only need an integrity check.
- Add `--write-repaired` when you want clean sibling volume files to replace
  damaged or reconstructible missing volumes manually.
- If complete repair fails, use `extract --salvage` to retrieve independently
  recoverable files. Salvaged files are not a fixed archive and do not replace
  the original volume set.
- Bootstrap-assisted repair output is not supported by this mode.

## Sequential reader and provisional output

The core reader exposes live `Read` APIs for single-volume archive streams:
`verify_non_seekable_stream`, `list_non_seekable_stream`,
`extract_non_seekable_stream_to_dir`, and bootstrap-sidecar variants for
dictionary streams. They authenticate payload envelopes as bytes arrive, retain
bounded metadata and terminal-tail state, and return only after terminal
metadata and index content conformance pass.

Live filesystem extraction stages output in a private directory under the
destination parent. The final destination is committed only after terminal
verification and metadata/content conformance succeed. On payload, metadata, or
terminal failure, staged output is removed and final paths are not published.

The older `sequential_extract_tar_stream` helper remains a whole-buffer
compatibility API for dictionary-free single-volume non-seekable archive images.
That helper returns decoded tar bytes only after the terminal ManifestFooter and
VolumeTrailer authenticate. It is not a live stdout or filesystem extraction
API, so callers do not receive provisional bytes.

`tzap extract --stdout` remains file-backed only. It first opens and
authenticates an archive from file paths, then writes one selected regular-file
member to stdout.

For opened file-backed archives, selected regular-file payloads are streamed
from the selected payload envelopes to stdout or a destination file. The core
keeps extraction memory bounded by the current envelope plaintext, current
decompressed frame, and small tar metadata buffers; it still reads/decrypts
whole payload envelopes because envelopes are the authenticated AEAD/FEC object.

Examples:

```sh
tzap extract --keyfile project.key --stdout project.tzap project/readme.txt
# stdout receives bytes only after project.tzap has opened and authenticated

tzap verify --keyfile project.key -
# reads a single-volume archive stream from stdin and reports after EOF
```

What to do:

- Use `tzap verify --keyfile project.key -`, `tzap list --keyfile project.key
  -`, `tzap extract --keyfile project.key -C restored -`, or omit the archive
  key flags for unencrypted live single-volume archive streams.
- Provide `--bootstrap <path>` for dictionary-compressed archive streams.
- Store archive bytes in files when you need selected-path extraction,
  `--stdout`, passphrase KDF discovery, public no-key verification,
  RootAuth external verification, or multi-volume recovery.

## Extraction durability

`tzap extract` does not fsync restored files or their directory entries by
default. Each file is written and published (via an atomic same-directory
rename where the platform supports one) without waiting on storage durability,
matching the default behavior of `tar`, `unzip`, and `cpio`.

If the process or the machine crashes during or shortly after an extraction,
an already-published filename can point at incomplete or empty content, and
the extraction destination should not be treated as verified until a
subsequent successful run (or `tzap verify` against the source archive plus a
content check of the destination) confirms it. This is the same guarantee
those other tools give by default; it is a deliberate trade against the cost
of a synchronous write for every file, which on some filesystems dominates
total extraction time by an order of magnitude or more.

Pass `--fsync` to restore the stronger guarantee: each file's data, and its
parent directory entry, is made durable before the next file in that
directory is written. Use it for restores that must survive a crash mid-run
without a later verification pass, such as an unattended restore onto media
that will not be re-checked.

```sh
tzap extract --keyfile project.key -C restored project.tzap
# fast path: files are published without an fsync barrier between them

tzap extract --keyfile project.key --fsync -C restored project.tzap
# durable path: each file's data and directory entry are fsynced before
# extraction continues to the next file
```

What to do:

- Use the default (no `--fsync`) for interactive restores, CI artifact
  extraction, and any workflow where a failed or interrupted run will simply
  be re-run or is followed by a verification step.
- Pass `--fsync` when the destination volume may lose power or the process may
  be killed mid-restore, and no later step will verify the extracted content.

## Create outputs are archive files, not stdout

The convenience core writer APIs, such as `write_archive`, return completed
volume buffers. The lower-level core writer also exposes a sink API used by the
CLI's path-backed stdin create modes; those paths stream archive bytes into
temporary files and publish the final output path or volume set only after
terminal metadata and optional RootAuth signing finish. The CLI does not expose
archive stdout, multipart-upload sink, or pipe output modes for `tzap create`.
`-o -` is rejected instead of being treated as an archive stdout sentinel.

### Core writer progress phases

The file-backed core writer progress API is phase-native. Implementations of
`ArchiveWriteProgressSink` receive these phase transitions in the normal
sequence:

1. `PlanningPayload`: read and compress source payloads to determine the
   archive layout.
2. `PlanningMetadata`: build the index and metadata plan after payload layout
   is known.
3. `EmittingPayload`: read, compress, protect, and write payload blocks.
4. `EmittingMetadata`: protect and write indexes, recovery metadata, footers,
   and trailers.

Multi-pass writers report source bytes independently in `PlanningPayload` and
`EmittingPayload`. A caller must not treat completion of either source-byte
counter as completion of the archive. Single-pass and ordered-parallel writers
start at `EmittingPayload`. Archive publication or application-owned atomic
commit happens after the core writer returns and therefore remains the caller's
finalization phase.

When automatic volume sizing requires replanning, the writer reports one
`PlanningPayload` -> `PlanningMetadata` pair for each planning attempt before
moving to emission. Every `phase_started` callback begins a new phase
occurrence, even when the same phase was reported by an earlier attempt.
Consumers must reset phase-local counters for every occurrence; source-byte
caps apply per archive member and occurrence. This exposes the repeated reads
and compression work instead of hiding it from progress and ETA calculations.

`WriterTimings` provides the corresponding post-run timing breakdown for
diagnostics and estimator calibration. It is returned only after the writer
finishes and is not itself a live progress source.

Example:

```sh
tzap create --keyfile project.key -o - ./project
# exit 16: unsupported-feature
```

## Streaming create stdin modes

The CLI supports tar stdin create, known-size raw stdin create, and explicit
spooled raw stdin create with either one output file or a fixed `--volumes N`
output set. Unknown-size raw stdin is supported only through the explicit
plaintext spool path:

```sh
tar cf - ./project | tzap create --tar-stdin --keyfile project.key -o project.tzap -
tar cf - ./project | tzap create --tar-stdin --volumes 3 --keyfile project.key -o project.tzap -
cat disk.img | tzap create --raw-stdin --stdin-name disk.img --stdin-size "$(stat -c%s disk.img)" --keyfile project.key -o disk.tzap -
cat disk.img | tzap create --raw-stdin --stdin-name disk.img --stdin-size "$(stat -c%s disk.img)" --volumes 3 --keyfile project.key -o disk.tzap -
producer | tzap create --raw-stdin --stdin-name data/export.bin --spool-stdin --keyfile project.key -o export.tzap -
producer | tzap create --raw-stdin --stdin-name data/export.bin --spool-stdin --volumes 3 --keyfile project.key -o export.tzap -
```

Use a file-backed archive path with `-o`; `-o -` is not archive stdout. The
file-backed path is also much faster for later selected-file workflows because
seekable readers can use random access.

Known-size raw stdin (`--stdin-size`) is consumed once and archived as one
regular-file member in the standard tar-member v45 profile. With `--volumes N`,
the same member is striped across the fixed output volume set. Short stdin or
extra bytes after the declared size reject the create and remove the temporary
archive output or volume set.

### Entry kinds `--tar-stdin` accepts

Streamed tar input accepts **regular files, directories, and symlinks only**. A
tar stream carrying any other entry kind is rejected before any archive is
published:

| tar typeflag | Entry kind | `--tar-stdin` |
| --- | --- | --- |
| `0` / `\0` | regular file | accepted |
| `5` | directory | accepted |
| `2` | symlink | accepted |
| `1` | hardlink | rejected |
| `6` | FIFO | rejected |
| `3` / `4` | character / block device | rejected |

```sh
$ tar cf - ./project | tzap create --tar-stdin --keyfile project.key -o project.tzap -
tzap: unsupported-feature: writer unsupported case: streaming tar stdin supports
regular files, directories, and symlinks only: use a supported archive shape or
upgrade tzap
$ echo $?
16
```

The failure is closed: exit `16` (`unsupported-feature`), no archive file and no
volume set is left behind, and nothing is silently dropped from the stream.

**What to do instead.** Archive the directory directly rather than piping tar
through stdin:

```sh
tzap create --keyfile project.key -o project.tzap ./project
```

The file-list path captures hardlinks, FIFOs, and character and block devices,
and is also faster for later selected-file workflows because a file-backed
archive supports random access. Use `--tar-stdin` when the tar stream is the
only available input — for example when it arrives over a pipe from another
host — and when the tree holds none of the rejected kinds.

Unknown-size raw stdin is supported only with explicit `--spool-stdin`. That
mode writes plaintext stdin to a restrictive temporary file, then archives that
file as a regular tar-member v45 member. With `--volumes N`, tzap waits for EOF,
uses the file-backed spool size as the known raw member size, and stripes the
member across the fixed output volume set. The spool is removed after normal
success or normal failure, but the plaintext exists on local disk while the
command is running. The current CLI has no `--max-spool-size` flag, so the OS
temp directory must be able to hold the full raw stream. A hard kill, process
abort, or host crash can leave the plaintext temp file behind in the OS temp
directory.

The no-spool unknown-size raw profile remains reserved for future support:

```sh
producer | tzap create --raw-stdin --stdin-name data/export.bin --keyfile project.key -o export.tzap -
```

That accepted-looking no-spool raw stdin shape exits with
`16 unsupported-feature` until `raw_stream_v1` lands. Adding `--volumes > 1`
does not change that; no-spool unknown-size raw multi-volume remains future
work.

The following combinations are rejected before stdin payload bytes, keyfiles,
dictionaries, or ordinary input paths are read:

- `--password` or `--password-stdin` with `--tar-stdin` or `--raw-stdin`
- `--dictionary` with `--tar-stdin` or `--raw-stdin`
- `--volumes > 1` with no-size/no-spool `--raw-stdin`
- `--volume-size` with stdin create modes
- `--volume-loss-tolerance > 0` with stdin create modes
- ordinary input paths mixed with stdin create modes; use exactly one input
  path, `-`
- `-o -`; create output must remain a path-backed archive file

Raw stdin stores one archive member and therefore requires `--stdin-name PATH`.
`--stdin-size SIZE` declares a known raw stdin length. `--spool-stdin` is valid
only with unknown-size `--raw-stdin`; combining it with `--stdin-size` rejects.

Sidecar output is also file-path based:

```sh
tzap create \
  --keyfile project.key \
  --bootstrap-out - \
  -o archive.tzap \
  ./project
# exit 16: unsupported-feature
```

What to do:

- Write archive volumes to file paths, then copy or upload those files with
  tooling appropriate for the destination.
- Treat true append-only or multipart create output as a future writer API
  feature, not as behavior of the current CLI.

## Empty directory inputs

The CLI scanner emits an explicit v45 directory member before descending into
each selected directory. Empty directories therefore remain in the archive,
and directory mode, mtime, ownership, ACLs, xattrs, and supported native fields
use the same authenticated primary/auxiliary metadata model as files.

Example:

```sh
mkdir -p project/empty
tzap create --keyfile project.key -o project.tzap ./project
tzap list --keyfile project.key project.tzap
# project and project/empty are both listed
```

## Inputs `create` leaves out of an archive it still writes

`create` does not refuse a whole archive because one input could not be read.
An input discovered while walking a directory or named directly on the command
line is reported and passed over, the archive is written from everything else,
and the run exits `4`
(`incomplete-archive`) so a caller can tell that outcome from both plain success
and a failed run. GNU tar draws the same distinction with its exit `2`.

If directory enumeration fails after some children were discovered, those
children remain in the archive and TZAP reports that the directory scan was
incomplete. It does not claim that undiscovered children were individually
skipped. If every named input is skipped, TZAP can still write a valid empty
archive and returns `4`.

Three things end up in this category:

| Condition | Reported as | In the archive |
| --- | --- | --- |
| The input cannot be identified, opened, or read | `warning: skipped <path>: <reason>` | absent |
| Optional native metadata cannot be captured | `warning: <path>: optional native metadata was omitted; archived available portable metadata …` | present, with available portable metadata |
| A named path is missing or unreadable | `warning: skipped <path>: <reason>`; other inputs are still processed | absent |
| Directory enumeration stops after discovering some entries | `warning: could not fully enumerate <path>: <reason>; entries already discovered were retained` | directory and discovered entries remain |
| The input's name is not valid UTF-8, which a revision-45 member path must be | `warning: skipped <path>: file name is not valid UTF-8 …` | absent |
| A source cannot be opened or ends before its declared bytes are read | `warning: skipped <archive-path> during source-open/source-read: <reason>` | that member is omitted; independent entries remain |

```sh
$ tzap create --no-encryption -o tree.tzap ./tree
created 2 member(s), 4 bytes in, 396328 archive bytes, 1 volume(s), …
warning: skipped tree/locked: failed to read directory tree/locked: Permission denied (os error 13)
1 input(s) skipped, named above; 1 of them is a directory, so everything inside it was skipped too
$ echo $?
4
```

**A skipped directory takes its contents with it.** The scan never enumerated
them, so there is no count to report and the summary does not pretend
otherwise — it says a directory was skipped. `tzap list` on the resulting
archive is the authoritative answer to what was captured.

**`--dry-run` reports the same thing.** The scan has already run by then, so a
dry run names every input the real run would leave out, counts them as
`inputs skipped:`, and exits `4` as well. A pre-flight check that only reported
the good news would be worth nothing.

```sh
$ tzap create --no-encryption -o tree.tzap --dry-run ./tree
create dry-run summary:
  files: 2
  input bytes: 4
  inputs skipped: 1
  …
warning: skipped tree/locked: failed to read directory tree/locked: Permission denied (os error 13)
1 input(s) skipped, named above; 1 of them is a directory, so everything inside it was skipped too
$ echo $?
4
```

**Sparse files use the same source-failure behavior.** A file the host reports as
sparse — through `SEEK_HOLE` on Linux or allocated-range queries on Windows — is
read extent by extent. If an extent cannot be read, TZAP omits that member and
replans the archive around independent entries. It never fills missing source
bytes with zeros.

**Two names for one inode may be stored twice.** If the shared inode changes
between the two points in the scan that see it, the pair cannot be grouped from a
settled observation. The entry is then stored in full rather than as a hardlink
alias — larger, always correct — and reported with a `note:`. The restored tree
has two independent files where the source had two names for one.

**Metadata degradation keeps readable content.** If optional native metadata
cannot be captured, TZAP keeps the entry with the portable fields it could
obtain and writes a `warning:` naming the omitted layer. The archive remains
usable and exits `4` (`incomplete-archive`) so callers can distinguish
degradation from a complete capture. This applies to files, directories, and
symlinks; directory children remain independently included.

**The archive itself is structurally complete and verifiable.** Exit `4`
describes what was collected, not the integrity of what was written:
`tzap verify` succeeds on these archives, and every member in them is whole.

The cross-backend target for recoverable per-entry errors, including source
open failures, metadata degradation, and extraction continuation, is documented
in [`tzap-best-effort-policy.md`](tzap-best-effort-policy.md).

## Tar metadata profile

The v0.45 CLI create path emits complete `portable-v1` regular-file,
directory, and safe symbolic-link member groups. After zero or more auxiliary
member pairs, every group ends with the
mandatory canonical `TZAP-PAX/PRIMARY` record followed by the primary ustar
entry. Archive paths
are normalized safe relative NFC UTF-8 paths using `/` separators. The writer
captures source mtimes as signed Unix seconds plus nanoseconds, uses canonical
PAX `mtime` whenever the value is pre-epoch, too large for ustar, or has a
fraction, and rechecks size, mode, and mtime after the final source read.
Filesystem inputs also preserve native-vs-projected mode origin, POSIX numeric
UID/GID where applicable, and the Windows readonly/hidden/system/archive
portable projection. Symbolic links preserve their validated relative target,
portable ownership fields, mode projection, and nanosecond mtime without
following the target. Windows relative symlinks additionally retain their exact
validated reparse buffer and native basic/security metadata. Native capture
currently has these platform boundaries:

| Capture host | Captured for accepted regular files and directories | Rejected or not captured |
|---|---|---|
| Linux | Numeric ownership; no-follow symlink ownership and readable xattrs; canonical POSIX.1e access/default ACLs; inline and auxiliary xattrs; observed ctime; available creation time; exact Linux inode flags; optional project IDs; sparse allocation; FIFO, character-device, block-device, and whiteout descriptors; and selected regular-file hardlink topology. | Live sockets, unreadable privileged namespaces, filesystem metadata hidden from the caller, and source objects that keep changing faster than the scan can re-observe them — such an input is reported and skipped, not fatal to the run. A directory that will not hold still is archived with portable metadata and a note instead, so its contents are never skipped with it. Linux birth time is captured where exposed but cannot generally be assigned during restore. |
| Windows | Creation, access, write, and change times at 100-ns precision, including pre-1970 values; exact supported attributes; primary and alternate-stream sparse data; relative-symlink, junction, and opaque reparse buffers; directory case-sensitive state; selected hardlink topology; owner/group/DACL self-relative security descriptor plus SACL when available; raw EFS regular files where the Windows raw API accepts the source; native compression; and EA/property/object-ID backup streams when exposed. | Encrypted directories, offline/cloud placeholders without an explicit hydration policy, read-mutating streams, and transactional/ghosted or otherwise unregistered backup streams. These cases fail creation instead of silently discarding metadata. ReFS sparse layout is preserved logically but authenticated as partial because ReFS does not expose exact allocated ranges. |
| macOS | Numeric ownership; no-follow symlink ownership, xattrs, ACLs, flags, and timestamps; readable inline/auxiliary xattrs; recognized Darwin flags with unknown bits retained but not applied; observed ctime; available creation time; native ACL external form; FinderInfo; streamed resource forks; FIFO and device descriptors; selected regular-file hardlink topology; and APFS clone-group hints for selected clone partners, re-established on restore where the destination supports cloning. | Live sockets, unreadable privileged metadata, and source objects or resource forks that keep changing faster than the scan can re-observe them — such an input is reported and skipped, not fatal to the run. A directory that will not hold still is archived with portable metadata and a note instead, so its contents are never skipped with it. Device recreation and system Darwin flags require an authorized System restore with superuser privilege. |
| Other POSIX hosts | Portable regular-file, directory, and safe symlink fields. | Source-native profile capture is not yet implemented. |

Linux POSIX ACL backing xattrs are converted to canonical `SCHILY.acl.*`
records rather than duplicated as generic xattrs. Windows auxiliary payloads
are emitted as revision-45 `Z` members and hashed exactly; security descriptors
always use the captured `OWNER_SECURITY_INFORMATION`,
`GROUP_SECURITY_INFORMATION`, and `DACL_SECURITY_INFORMATION` mask and add
`SACL_SECURITY_INFORMATION` when the process can enable `SeSecurityPrivilege`
and reopen the same file object with `ACCESS_SYSTEM_SECURITY`.
Windows `LastAccessTime` is preserved
from the pre-content-read scan but is excluded from the final identity
comparison because the writer's own read may update it. Stable Windows identity
fields, including change time, attributes, file ID, link count, and volume
identity, are rechecked after the source read.
Ordinary alternate data streams are hashed during `BackupRead` enumeration,
then re-opened by their validated exact UTF-16 name during archive planning and
emission. Their bytes are streamed through bounded writer buffers rather than
retained in `NativeAuxiliaryMetadata`.
Encrypted Windows files accepted by the raw EFS API retain a portable decrypted primary projection and a
separate, hashed `windows.efs-raw` System record. Raw EFS bytes are exported
and imported through the Windows callback APIs without buffering the complete
payload. Authorized System restore imports into an unpublished temporary file,
re-exports and hash-verifies the native encrypted form, and only then publishes
the destination. The local Windows Server 2025 corpus exercises exact raw
export/import, including an encrypted alternate stream, on both NTFS and ReFS
under the owning EFS principal. Keyless import remains gated by
`SeRestorePrivilege` in the Windows API.

Library writers expose native primary-PAX and auxiliary records through
`NativeFileMetadata`, `NativeAuxiliaryMetadata`, and timestamps through
`ArchiveTimestamp`. The writer does not emit global PAX state, GNU long-name
records, legacy sparse formats, or the tar two-zero-block end marker. Tar-stdin
accepts canonical GNU sparse PAX 1.0 input and rewrites it to revision-45
canonical sparse framing. That rewrite includes the zero-length map entries GNU
tar and libarchive emit — the terminator at the logical size, and the leading
entry a file opening with a hole carries — which revision-45 framing has no
representation for and which are therefore dropped rather than refused. A map
whose remaining extents overlap, are unsorted, are left unmerged, or disagree
with the stored byte count is still rejected as malformed. On Unix and
Windows, selected regular-file aliases are grouped by stable object identity:
the lexicographically first selected path owns data/native metadata and the
remaining paths are zero-data aliases.

### Windows comparison with 7-Zip 26.01

The locally available 7-Zip 26.01 source is the reproducible Windows metadata
baseline for this review. The comparison follows its update scanner and
callbacks (`EnumDirItems`, `UpdateCallback`, `FileFind`, and
`ArchiveExtractCallback`) and its optional `-sns`, `-sni`, `-snh`, and `-snl`
paths. WinRAR is proprietary and no inspectable WinRAR source or test corpus was
provided, so this document does not claim an internal WinRAR equivalence.

| Windows capability | tzap create capture | 7-Zip 26.01 source baseline | Assessment |
|---|---|---|---|
| Regular-file times and attributes | Creation, access, write, and change times plus exact file and data-stream attributes | Creation, access, write times and Windows attributes | Meets or exceeds for accepted regular files; tzap additionally records change time and default-stream attributes. |
| NT security | Owner, group, and DACL; SACL when `SeSecurityPrivilege` can be enabled | Owner, group, and DACL with `-sni`; SACL under the same privilege condition | Capture parity. Authorized system restore applies and verifies descriptors only when `SeRestorePrivilege` and, for SACLs, `SeSecurityPrivilege` are available. |
| Alternate data streams | Exact UTF-16 stream name, streamed bytes, stream attributes, and sparse range maps | Named streams with `-sns` | Capture and restore parity for ordinary and sparse streams, including multiple and non-ASCII names. |
| Other backup streams | EA, property, and object-ID streams returned by `BackupRead`, restored with `BackupWrite` | No corresponding capture path identified in the reviewed scanner | Additional tzap capture/restore for streams exposed by the source filesystem. |
| Hard-link topology | Stores one canonical owner plus selected aliases, keyed by volume and file ID | Preserves topology with `-snh`, keyed by volume and file ID | Implemented for selected regular-file aliases; unselected aliases are outside capture scope. |
| Reparse points and symlinks | Portable relative-symlink projection plus exact symlink, junction, and opaque registered/user-defined reparse data | Stores exact reparse data with `-snl` | Implemented with safe skipped placeholders where no portable projection exists. |
| Standalone directories | Stores directory entries and their metadata, including junction placeholders | Stores directory entries and their metadata | Implemented with deepest-first finalization and on-host Windows coverage. |
| Sparse files, EFS, compression, and offline/cloud placeholders | Streams and natively restores NTFS sparse ranges; preserves ReFS logical sparse bytes with an authenticated `sparse-layout` omission; streams raw EFS; recreates native compression where supported; rejects offline/cloud inputs before any hydration-capable open | Not used as a parity claim here | Implemented with exact-versus-degraded results kept explicit. |

Consequently, tzap now reaches the reviewed 7-Zip metadata capture level for an
accepted ordinary Windows regular file, and captures some extra `BackupRead`
stream classes. Ordinary and sparse ADS and raw EFS are streamed during
capture, archive emission, and restoration and are verified byte-for-byte or
by authenticated size and SHA-256. Opaque reparse tags and registered
backup-stream classes are retained without semantic reinterpretation.
Structurally bounded auxiliary classes remain inline; large ADS and raw-EFS
records use the streamed auxiliary source contract.

The core reader implements the revision-45 member-group grammar for regular
files, directories, symlinks, hardlinks, character devices, block devices, and
FIFOs. It validates canonical primary and auxiliary PAX declarations, streamed
auxiliary hashes, sparse maps, capture reports, profile dependencies,
FileEntry flags, native-record framing, hardlink mirror metadata, and the final
selected path graph. Global PAX/GNU state, unregistered primary keys, legacy GNU
metadata records, and inconsistent profile cross-fields are malformed rather
than silently ignored.

Index-backed listing exposes authenticated FileEntry data without decoding
payload envelopes. `list_index_entries`, `lookup_index_entry`, and
`tzap list --json` include path, basename, logical payload size, revision-45
summary flags, member-group size, frame range, compressed frame size, and
touched envelope/block layout. Entry kind, mode, and mtime live in the
authenticated primary PAX/member header and are available from payload-decoding
list APIs and `tzap list --long`, not from the revision-45 FileEntry row. The
decoded mtime is an `ArchiveTimestamp`, so pre-epoch values and nanoseconds are
not truncated.

Extraction supports `--restore content` and the default `--restore portable`.
Content mode writes regular bytes and safe directories, skips symlinks and
special/reparse objects, and materializes hardlink aliases as independent
files. Seekable extraction reports policy-skipped entries separately from its
restored count. A hardlink alias requires its canonical target to be restored
during the same extraction. If the destination already contains that target,
use `--overwrite` to replace it or extract to a fresh directory.
Portable mode additionally restores safe symlinks and hardlinks,
symbolic-link mtimes through no-follow APIs, and ordinary file and post-order
directory mode/mtime metadata. Same-OS restore applies ordinary inline and
auxiliary xattrs, canonical Linux POSIX ACLs, modifiable Linux inode flags,
native Linux sparse allocation, and native Windows sparse allocation,
alternate data streams (including sparse streams), and exact supported basic
attributes/timestamps.
On macOS, same-OS restore applies and verifies inline and auxiliary xattrs,
FinderInfo, resource forks, the native Darwin ACL external form, creation time,
and recognized ordinary Darwin flags for regular files, directories, and
symlinks without following symlink targets. Unknown Darwin flag bits remain
authenticated but are not applied; when such a bit belongs to a required
same-OS scalar, strict restore rejects it unless `--allow-degraded` is explicit.
Resource-fork capture and archive emission
are streamed, restoration uses the native named fork, and exact bytes are read
back before publication. Directory metadata is finalized after descendants.
System restore, after explicit authorization, also applies numeric UID/GID,
set-ID modes, privileged xattr namespaces, Linux project IDs,
immutable/append-only Linux flags, Linux FIFO/device/whiteout objects, macOS
FIFO/device objects, and macOS immutable/append/system flags when the process
has the required superuser privilege. On
Windows, authorized system restore also recreates validated symlink, junction,
and opaque reparse buffers, restores raw EFS, applies directory case-sensitive
state and object-ID streams, and applies security descriptors when required
privileges are present. Same-OS restoration recreates ADS, EA, property-data,
native compression, and ordinary basic metadata. Application is
descriptor-based and ordered as
ownership, mode, ACL, xattrs, timestamps/attributes, then no-change flags.
Directory metadata is finalized deepest-to-root after children and hardlinks.
Both modes preflight selected random-access
restores before destination changes; sequential restores remain provisional
until terminal verification and commit. `--restore system` requires explicit
authorization, while unsupported native application remains a hard error unless
`--allow-degraded` is explicitly selected.

After preflight, a payload envelope failure is reported against each dependent
entry and extraction continues for entries backed by other readable envelopes.
The extraction report marks the operation Partial and lists restored paths and
failed entries. Archive open, key, index, and destination write failures remain
operation-wide errors. Unsafe paths and overwrite refusals are attributed to the
affected entry, which is skipped while safe siblings continue. A caller using
the report-returning library APIs can inspect per-entry outcomes; the
compatibility extraction APIs return the first entry error when any entry fails.
The CLI diagnostic fields, restore-phase numbers, repeated per-member warning
behavior, and the common Linux creation-time limitation are explained in
[`tzap-cli-reference.md`](tzap-cli-reference.md#reading-degraded-metadata-diagnostics).

Authenticated metadata outside the chosen policy is enumerated through
structured diagnostics. A partial capture, unsupported required extension
profile, skipped native stream, reparse placeholder, special object, or
storage-layout materialization cannot be reported as full fidelity.
`ArchiveContentVerification::metadata_report()` and
`SequentialVerifyReport.metadata` separately report capture completeness,
profiles and auxiliary kinds, all four restore-policy capabilities,
full-fidelity possibility, skipped/conversion diagnostics, and storage-layout
degradation. CLI `verify --json` exposes the same structure.

Library callers that only need authenticated index metadata may use
`list_index_entries` or `lookup_index_entry`. Library callers that only need
bytes may use `extract_file`, which is explicitly payload-only. Callers that
surface tar metadata fidelity should use `list_files`, `extract_member`,
`extract_file_with_diagnostics`, or `extract_file_to`.

### Published revision-45 conformance classes

- `tzap-core`: revision-45 Core reader and physical archive reader/writer for
  the documented archive workflows.
- CLI/core writer: complete `portable-v1` regular-file, directory, and safe
  symlink emission plus the declared Linux native records and Windows
  primary/auxiliary records listed above. It does not yet claim every OS backup
  reader/writer class because privileged conformance corpora and several
  non-Linux specialist classes remain incomplete.
- `tzap-plugin-keywrap`: `x509-hpke-recipient-v1` for revision 45.
- `tzap-plugin-signing`: `ed25519-archiveroot-v1` and the revision-45 X.509
  RootAuth profile.
- POSIX, Linux, macOS, and Windows backup reader/writer classes are not yet
  advertised. Linux implementation paths now cover regular files, directories,
  symlinks, hardlinks, sparse allocation, inline/auxiliary xattrs, POSIX ACLs,
  inode flags, project IDs, FIFO/device descriptors, and whiteouts as described
  above. The Linux class remains pending a published privileged on-host corpus
  for nonzero project IDs, device recreation, privileged namespaces, labels,
  capabilities, and immutable/append-only flags. Windows ordinary regular-file metadata
  and registered backup streams are captured, authenticated, parsed, and
  preserved. Sparse/reparse/basic metadata, case-sensitive directories,
  compression, EAs, property data, object IDs, raw EFS, and privilege-gated
  security application are implemented. The remaining Windows limitation is
  evidence for privilege-only combinations and filesystem-exposed property
  streams, not a known code-path omission.
  macOS regular-file, directory, symlink, and FIFO flags, xattrs, ACLs,
  FinderInfo, resource forks, creation/modify times, and ownership-policy gates
  are captured, validated, applied, and verified on-host. Privileged System
  flags and character-device capture/recreation have elevated on-host evidence.
  Block-device capture/recreation also passed a strict, zero-degradation System
  restore from `/dev/disk0` in a Full-Disk-Access Terminal context, including
  exact type, device identifier, mode, ownership, flags, mtime, and birth time.

### Remaining native-platform implementation plan

No registered revision-45 Windows metadata class remains knowingly
unimplemented. Release evidence still needs elevated CI for SACL/security,
object-ID, and raw-EFS import combinations and a filesystem fixture that
actually exposes `BACKUP_PROPERTY_DATA`.

No required macOS metadata code path is knowingly unimplemented, and the
privileged on-host corpus now covers System flags, character devices, and block
devices. APFS clone hints remain an optional storage-layout
optimization rather than a logical or metadata-fidelity requirement.
The remaining POSIX/BSD writer work includes native symlink
ownership/ACL/xattr fields, devices, FIFOs, hardlink topology, NFSv4 ACL
implementations, native BSD flags, and
large-xattr auxiliary fallback. Those implementations require their matching
host CI or fixtures; Windows-only tests cannot establish their API fidelity.

## Cloud directory-prefix optimization

The legacy cloud/object-store spec defines a directory-prefix optimization mode
that requires directory hints even for small archives. The current CLI/API does
not expose that mode and does not claim optimized directory-prefix operations.
Directory hints are emitted automatically for large regular-file archives when
the legacy threshold requires them.

Example:

```sh
tzap create --keyfile project.key -o project.tzap ./project
# no --cloud-directory-prefix or forced-hints mode exists today
```

What to do:

- Use exact-path `list`, `verify`, and `extract` operations with the current
  CLI.
- Treat future cloud directory-prefix optimization as a separate product
  feature that must force directory hints below the large-archive threshold.

## Multi-volume recovery budget

Recovery capacity is chosen when the archive is created. Ordinary extraction
requires the volume set to stay within that budget.
The default reader behavior is strict about identity: it authenticates each
supplied volume, rejects duplicate authenticated `volume_index` values even when
the bytes are identical, and does not expose a duplicate-copy recovery mode.
When the CLI discovers siblings by filename, the volume named on the command
line identifies the archive if its physical or terminal header is readable.
If neither header is readable, discovery stops with `corrupt-header` (exit
`11`). Pass a known surviving volume or list the intended survivors explicitly
with `--volume`.

Recovery modes in the current CLI/API are:

- Default strict open: recovery-enabled file-backed key-holding inputs recover
  startup metadata from terminal CMRA before trusting physical `VolumeHeader` or
  `CryptoHeader` copies; zero-budget archives keep strict physical-prefix error
  reporting. At least one terminal or CMRA-recovered ManifestFooter authority
  must authenticate for random-access bootstrap; BlockRecords must match their
  stripe position, and malformed known fixed slots are treated as repair
  erasures within the configured FEC budget; duplicate volume indexes reject.
- Missing-volume recovery: automatic only when the number of omitted volumes is
  no greater than `volume_loss_tolerance` and the per-object FEC records can
  repair the missing shards.
- Salvage extraction: `extract --salvage` can attempt recovery beyond
  `volume_loss_tolerance` for encrypted, seekable volume files. It reports
  unusable inputs and missing volume indexes. Once the required index and
  dictionary are recovered, it restores entries that pass integrity checks
  and satisfy the selected restore policy. It reports integrity, policy, and
  per-entry destination failures and continues with independent entries.
- Bit-rot repair: damaged physical headers on recovery-enabled archives, CMRA
  header/row slots, CRC-failed BlockRecords, and malformed known fixed
  BlockRecord slots are treated as erasures when an authenticated or CRC-valid
  recovery authority establishes the expected slot boundaries. Repair succeeds
  only while the affected object stays within its parity budget. Authenticated
  payload tamper with a recomputed CRC still fails AEAD/HMAC before plaintext is
  released.
- Duplicate-copy recovery: not implemented or claimed. Supply at most one file
  for each authenticated volume index.

Example with one recoverable missing volume:

```sh
tzap create \
  --keyfile project.key \
  --volumes 3 \
  --volume-loss-tolerance 1 \
  -o project.tzap \
  ./project

tzap verify --keyfile project.key project.vol000.tzap project.vol002.tzap
# success when the missing volume is within the configured tolerance
```

When the archive files use the CLI volume naming pattern, such as
`project.vol000.tzap`, passing any one volume discovers matching siblings in the
same directory. Use explicit additional archive paths when the volume files live
outside that directory or when you intentionally want a partial input set.

Example without enough recovery budget:

```sh
tzap create \
  --keyfile project.key \
  --volumes 2 \
  --volume-loss-tolerance 0 \
  --bit-rot-buffer-pct 0 \
  -o project.tzap \
  ./project

tzap extract \
  --keyfile project.key \
  --directory restored \
  project.vol001.tzap \
  project/file.txt
# exit 11: corrupt-archive, with a missing-volume diagnostic
```

To try recovering individual files from an encrypted six-volume archive with
two damaged volumes, give salvage a surviving volume and let it discover
siblings:

```sh
tzap extract --salvage --keyfile project.key -C salvaged project.vol000.tzap
```

Use repeated `--volume FILE` arguments to supply the remaining volumes
explicitly. Exit `0` means extraction completed under the selected restore
policy, even if the archive opened beyond its loss tolerance. Exit `4` means
extraction restored some entries and reported a partial result. If required
metadata cannot be reconstructed, extraction reports the rejected inputs,
known missing volume indexes, and failed stage before publishing any entries.
Insufficient shards report `missing-volume` with exit `11`. If none
of the requested entries can be recovered, the command reports a failed
restore using the underlying error. Missing selected paths are reported by name
while present paths are still attempted. If all selected paths are missing,
the command reports `missing-archive-path` with exit `1`. Destination write failures report `io-error`
with exit `3` when they prevent all requested entries from being restored.
Salvage requires encrypted archive files
and filesystem output. Plaintext archives report `unsupported-feature`
with exit `16`. The CLI rejects stdin, `--stdout`, `--dry-run`, and
`--bootstrap` in salvage mode.

Use `--password` or `--password-stdin` for a passphrase-protected archive.
When bit-rot recovery metadata survives, the reader can recover the passphrase
parameters from the terminal copy of the crypto header.

What to do:

- Set `--volume-loss-tolerance N` to the number of whole volumes the archive
  should survive losing.
- File-backed multi-volume create defaults to `N = 1`; pass
  `--volume-loss-tolerance 0` when a striped archive should not spend parity on
  whole-volume loss.
- Keep at least `N + 1` volumes available for recovery.
- Do not pass duplicate volume files as a recovery strategy; keep one trusted
  copy per volume index.
- Use `tzap verify` after copying, uploading, or moving volume sets.

Single-volume trusted bootstrap sidecars can recover random-access metadata
authority when that archive's terminal ManifestFooter/VolumeTrailer material is
corrupt or absent. Without a trusted sidecar, corrupt or missing terminal
ManifestFooter copies are corruption, not a recoverable condition.
Multi-volume archives can use another authenticated ManifestFooter copy when
one volume's footer copy is corrupt.
