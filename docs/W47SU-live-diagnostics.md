# W4.7SU-LIVE — Durable update diagnostics

Compatible source-only successor to `32b191e927077a1cc28d7248c8234710363f2d14`.
The existing v1 RPC and update engine remain unchanged at the wire-contract level.
Only `software_inventory.py`, its tests and this document change. No new runtime
files, installer changes, HTTP listener, monitor restart, or router build.

## Additive response fields

`software-update-status` retains the `update` object (or null). It adds
`recordedSeconds`, `timeline` (bounded to 16 recorded transitions), `verification`
and `backupPrepared` to the public job record. Recorded durations are wall-clock
differences between persisted phase timestamps, not live elapsed time or CPU time.
Negative/invalid durations are null. The final phase has zero recorded duration
until another event is recorded. Verification reflects the persisted transaction
outcome, not a fresh health probe. `backupPrepared=true` means that the worker
verified the backup against the plan before activation; it is not a fresh check
of backup contents. A legacy worker has no per-phase timestamps or backup flag;
its timeline is empty and backup flag is null. No invented measurements.

`software-inventory` and `software-check-updates` add `rfsUpdateHistory`, newest
record first, at most 16 jobs. Current state remains `rfsUpdate`. Historical
records are snapshotted under the existing update lock before a new job replaces
the current record. Missing historical snapshots from older engines are not
reconstructed. Snapshot drift denies launch. Reads do not mutate job state;
a history read error produces a warning and null history. Job tokens, raw
sources, logs, backups and other private state are not returned. Existing r1549
UI continues to use the original fields; diagnostics are accessible over the
existing RPC, richer UI is deferred.

## Live acceptance

Publish only RFS dev with the exact previous base, successful exact CI and
protected refs. The already installed base worker is responsible for the first
real update. A successful first transaction therefore has legacy timing data.
On an isolated test VPS installed at the base, explicitly obtain the plan and
verify the exact target and CI, launch once, capture the ID, poll status, close
and reconnect the UI, and verify exact runtime source parity, backup and target
revision. Do not repeat an ambiguous launch or delete the recovery state. A
controlled rollback test requires an isolated fixture; do not inject faults
on the production Master. This candidate alone does not establish live worker
or rollback acceptance. Third-party updates and actual APT installation remain
out of scope.
