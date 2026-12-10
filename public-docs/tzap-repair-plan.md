# TZAP Complete Repair Plan

## Goal

Write separate, replaceable fixed copies of every damaged or missing volume that TZAP can completely reconstruct. Never modify an input volume. A volume gets a `.fixed` name only after the entire supplied archive set has been reopened and verified as clean. If any required bytes cannot be recovered and validated, write no fixed outputs. Keep best-effort extraction on `extract --salvage` as a separate operation.

“100% correct” means the candidate volume set passes TZAP's complete format, authenticated metadata, payload, and applicable RootAuth checks. It does not promise recovery beyond the archive's redundancy or from data that fails authentication.

## Current implementation

The seekable reader retains the critical metadata image recovered through CMRA and recovers FEC-protected BlockRecords on demand. CMRA decoding treats a truncated final shard as an erasure and lets its parity budget determine whether the authenticated image can be recovered. `OpenedArchive::repair_plan()` computes all block and metadata patches once; downstream callers can reuse its volume list and write each corrected or reconstructed volume through the same plan. Reports include repaired block and metadata-region counts. The plan handles recovered metadata regions plus regenerated CMRA and locator copies, including locator bytes missing at EOF.

`tzap verify --write-repaired` stages each needed volume beside its destination, builds the exact mixed set from staged fixed copies and untouched source volumes, then reopens that set with the same credentials. It runs complete content verification, requested RootAuth verification, and confirms no further repairs are needed. Only then does it publish sibling files without overwriting existing paths. The input files remain untouched. A single-volume input such as `archive.tzap` produces `archive.fixed.tzap`; a damaged or missing member such as `archive.vol003.tzap` produces `archive.fixed.vol003.tzap`.

Publication uses collision-safe per-file moves with rollback if a later move fails. The integrity gate runs before publication, so unrecoverable damage does not produce fixed output. Multi-file publication is not crash-atomic as one filesystem transaction; a process or machine failure during the short publish phase can leave a subset of already verified fixed copies. Users should treat the verify command's successful completion as the complete-set signal.

## Design rules

- Put shared recovery, patch planning, record reconstruction, and volume writing in `tzap-core`; CLI code only stages, validates, and publishes outputs.
- Write a separate fixed copy for each damaged or missing volume. Never overwrite source files or existing fixed outputs.
- Reuse the reader's authenticated critical-metadata image and FEC results. Correct recovered headers, terminal metadata, indexes, dictionaries, RootAuth footer, CMRA, locators, and BlockRecords wherever the reader has authoritative bytes.
- Reconstruct a missing volume only when its required layout and BlockRecords can be derived from authenticated surviving metadata and configured redundancy. Reopen and full-set verification remains the final correctness test.
- Do not publish partial recovery as fixed. If a required record, metadata region, or authentication check cannot be recovered, fail without fixed outputs. Use `extract --salvage` when the goal is to retrieve independent intact files.
- Keep machine-readable repair counts and reconstructed-volume status so downstream projects can report exactly what the core wrote.

## Behavior and test coverage

1. **Correctable present volume:** corrupt payload BlockRecords, physical volume metadata, and CMRA bytes; write the fixed sibling; compare it to the pristine bytes; prove the source is unchanged; reopen and verify the fixed set.
2. **Fixable missing volume:** remove one volume within configured loss tolerance; reconstruct its `.fixed` sibling; verify the candidate set; prove the missing source is not recreated in place.
3. **Not fully fixable:** exceed the FEC budget or remove a volume beyond tolerance; require verification failure and no fixed output.
4. **Salvage remains useful:** when complete repair fails because one file exceeds the recovery budget, confirm `extract --salvage` still writes independently recoverable entries and omits the damaged entry.
5. **Publication safety:** existing fixed paths are never overwritten; candidate verification happens before publication; source bytes remain unchanged; ordinary publish errors roll back files already moved during that invocation.
6. **Reusable API:** core callers can build one repair plan, enumerate needed volume indexes, write present or reconstructed volumes to empty `Write + Seek` sinks without rescanning the archive for each volume, and inspect structured reports without depending on CLI code.

## Acceptance criteria

- A successful repair produces a separate complete fixed candidate set, and all source files remain unchanged.
- Every published candidate set reopens without recovery and passes full content verification and applicable requested RootAuth verification.
- Corrected metadata, CMRA, locator, and BlockRecord bytes are persisted to disk, not only repaired in reader memory.
- Missing volumes are emitted only when reconstructible and fully verified; otherwise no fixed output is published.
- Damage beyond the configured recovery capacity does not yield a fixed output or successful repair report. Salvage remains a separate, explicitly partial path.
- Shared repair and volume-writing behavior is reusable from `tzap-core` by downstream projects.
