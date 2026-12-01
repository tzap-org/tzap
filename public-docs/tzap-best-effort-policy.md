# TZAP archive rules: partial completion by default

## Decision guideline

TZAP should preserve as much usable content as possible and continue processing
independent entries. Use these rules when deciding whether an error ends a job:

1. If a comparable archive tool can continue or salvage useful work for the
   problem, TZAP must also continue or salvage useful work and report a partial
   result.
2. Keep a whole-job hard stop when comparable tools also stop because the
   requested operation is invalid or cannot produce a usable archive/result.
3. If the other tools have no comparable behavior, do not invent a TZAP-only
   hard-stop validation. Omit or skip the affected optional data, log the
   condition, and continue.

If comparable tools differ, prefer best effort whenever continuing is safe and
the remaining output is useful. A nonzero or warning status can still identify
a partial result; it must not erase or mislabel that result as total failure.

This policy applies to TZAP CLI, ZManager, and desktop callers. It defines
failure scope; it does not claim that every behavior is implemented yet.

## Decisions for the 17 areas

| # | Area | Comparable behavior | TZAP rule |
| ---: | --- | --- | --- |
| 1 | Directory scan or enumeration cannot inspect an input | 7-Zip records scan errors as warnings and continues. | **Best effort.** Skip that input, keep scanning, and report its path and reason. |
| 2 | A source file cannot be opened | 7-Zip warns and continues by default; `-sse` opts into stopping creation. | **Best effort.** Skip that entry and continue. |
| 3 | A source read fails after the file was opened | RAR/WinRAR offers Ignore, which can archive the portion read so far; it reports a read-error status. Other tools may stop. | **Best effort.** Keep only data that the format can represent honestly; otherwise omit the member and continue. Report incomplete or skipped content. |
| 4 | Optional/native metadata cannot be captured or restored | No directly comparable metadata model or shared validation rule. | **Best effort.** Preserve content and other available metadata; omit the unavailable property and log the degradation. |
| 5 | Portable and native timestamp samples disagree | Other formats/tools do not generally keep and compare these two TZAP representations. | **Best effort.** Do not compare them as a failure gate. Use an available representable value or omit the optional timestamp. |
| 6 | A source type, stream, or metadata feature is unsupported | Tools vary by format and option; unsupported ZIP compression, for example, can be skipped with a warning. | **Best effort.** Preserve readable content and supported fields; omit only the unsupported part and report it. |
| 7 | Optional metadata is malformed, unrecognized, or collides with a TZAP-owned optional field | No directly comparable TZAP metadata schema or collision validation. | **Best effort.** Drop the optional record, log it, and keep otherwise readable content. |
| 8 | One extraction entry is corrupt, has an entry-specific credential failure, cannot be written, or cannot restore optional properties | Info-ZIP can skip unsupported or undecryptable entries with warning status; bsdtar reports per-entry extraction errors and continues unless the error is fatal. | **Best effort.** Clean up only incomplete output for that entry when safe; continue with independent entries and report the failed entry. A TZAP archive-key failure occurs before entries can be opened and is archive-wide. |
| 9 | An extraction path is unsafe or violates overwrite policy | bsdtar refuses traversal paths and symlink escapes at the affected path; this protects the destination without requiring unrelated entries to be discarded. | **Best effort at job scope.** Refuse that entry, preserve the safety boundary, and continue safe entries. |
| 10 | A source changes while being archived | No comparable general identity-validation rule was found in the reviewed tools. | **Best effort.** Do not add an identity-validation hard stop. Archive the bytes successfully read; if the entry cannot be read safely, omit it and continue. |
| 11 | User options are invalid or incompatible | Archive tools reject invalid command lines or unsupported option combinations before meaningful work can begin. | **Hard stop.** Explain the invalid option/request and stop before writing output when possible. |
| 12 | Archive destination cannot be created, written, flushed, or committed | Archive tools report output-file and disk-write failures as operation errors; no usable archive can be delivered. | **Hard stop.** Stop the create job and preserve or clean temporary output according to safe-write behavior. |
| 13 | The archive cannot be opened or its required structure/index cannot be read sufficiently to process entries | Tools stop when the archive cannot be opened or parsed at all. Recoverable or entry-level damage is often reported while other entries continue. | **Hard stop only for archive-wide inability.** If entries remain independently processable, keep them and return Partial. |
| 14 | Required encryption, signing, or key setup cannot be established | A requested protection mode cannot be silently dropped while still claiming the requested operation succeeded. | **Hard stop** when required protection cannot be produced. A credential failure is per-entry only when the format identifies an independently protected entry; a TZAP archive-key failure follows area 13 and is archive-wide. |
| 15 | The user cancels | Archive tools stop on cancellation. | **Hard stop.** Stop promptly and report cancellation. Preserve completed work when the operation and format permit it. |
| 16 | A resource or format limit prevents the requested output | Tools stop when a requested archive shape is impossible, such as an unsupported volume/size request. | **Hard stop for an operation-wide limit.** If only one entry exceeds a limit and the rest can form a valid archive, skip that entry and return Partial. |
| 17 | An internal invariant failure prevents a valid archive or safe interpretation | Archive tools treat internal logic failures as fatal errors. | **Hard stop.** Report an implementation error neutrally. Do not mislabel it as user error or optional-feature validation. |

## Result and messaging rules

| Result | Meaning | Desktop presentation |
| --- | --- | --- |
| Complete | All requested entries were processed to the requested fidelity. | Completed. |
| Partial | Usable output exists, but one or more entries or optional properties were omitted or degraded. | Completed with warnings; list paths and actions. |
| Failed | An operation-wide blocker prevented usable output or a valid operation. | Could not complete; name the blocking operation and reason. |

Warnings describe the result and do not blame the user. Prefer “Could not read
`path`; skipped this entry. Other files were added.” Keep a usable partial
archive or completed extraction entries. CLI callers may receive a distinct
nonzero partial-result code so automation can distinguish Partial from
Complete while the output remains available.

Every entry must reach exactly one terminal progress state, including skipped
or failed entries. Error reporting must not trigger duplicate completion events.

## Evidence reviewed

- [7-Zip 26.01 update callback](https://github.com/ip7z/7zip/blob/26.01/CPP/7zip/UI/Console/UpdateCallbackConsole.cpp#L231-L263) records scan/open errors and returns success or `S_FALSE`; its [warning handling](https://github.com/ip7z/7zip/blob/26.01/CPP/7zip/UI/Console/Main.cpp#L443-L520) distinguishes those from failed operations. The [extraction callback](https://github.com/ip7z/7zip/blob/26.01/CPP/7zip/UI/Console/ExtractCallbackConsole.cpp#L465-L512) records per-entry errors.
- [Info-ZIP error-code documentation](https://infozip.sourceforge.net/FAQ.html) describes warning completion when entries are skipped for unsupported compression or an unknown password, plus separate input, output, format, and cancellation statuses.
- [RARLAB release notes](https://www.rarlab.com/rarnew.htm) document Ignore/Ignore All for read errors, partial input data, and a read-error exit status.
- [bsdtar extraction code](https://github.com/libarchive/libarchive/blob/master/tar/read.c#L1421-L1458) continues after nonfatal header problems and [per-entry extraction errors](https://github.com/libarchive/libarchive/blob/master/tar/read.c#L1633-L1672), while its [manual](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.1#L3731-L3750) documents refusing traversal and symlink-escape paths.

These tools differ in switches, exit codes, and metadata support. TZAP follows
their flexible failure scope, not each tool's exact command-line interface.
Optional timestamps and native metadata have no direct equivalent across all
these tools; their absence, conflict, or unsupported form must not block file
content.

## Current implementation gaps

- `tzap-cli` already skips inputs discovered during directory traversal and
  emits exit `4` (`incomplete-archive`). Desktop callers should present that as
  completed with warnings.
- ZManager's TZAP source collection currently propagates an individual
  `portable_file_metadata` error from `collect_archive_sources`; it should
  degrade or skip that entry and continue.
- ZManager's TZAP writer currently propagates an individual source-open error
  from `TzapRegularFileSource::open`; it should skip that entry and continue.
- The timestamp disagreement writer failure was removed in the current
  workspace changes. A usable native timestamp is selected; an unavailable
  optional timestamp is omitted.
- Per-entry create and extraction errors need one continue-and-report model
  across CLI, library, and desktop callers.
- Optional metadata parsing and collisions must not reject file content.
  Required archive structure and output invariants remain operation-level
  blockers only when they prevent a valid usable result.

Existing CLI behavior for skipped create inputs is described in
[`tzap-operational-boundaries.md`](tzap-operational-boundaries.md#inputs-create-leaves-out-of-an-archive-it-still-writes).
