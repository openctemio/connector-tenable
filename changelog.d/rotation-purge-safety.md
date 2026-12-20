### Fixed: licence rotation by purge never closes findings from the rotation repository

- `connector_sync` no longer reports mitigated results from the purge or
  recycle repositories: after a purge Tenable.sc may list the removed hosts'
  vulnerabilities as fixed. If the rotation repositories cannot be read, no
  mitigated result is reported and the sync carries a warning. Findings now
  carry `tenable_repository_id`.

### Changed: a purge succeeds once the addresses are gone

- A purge no longer needs the licence count to drop at once (Tenable.sc may
  refresh it later), which stopped rotation for no reason. The licence guard
  before each launch still refuses a batch that does not fit. The result
  reports `purged_repository_name`, `purged_repository_id`,
  `rotation_repository_id`, `rotation_repository_name` and
  `licence_count_pending`; a batch that fails after its purge names the
  removal (count and repository) in its error.
- The Tenable.sc mock gains `purge_as_fixed` and `licence_refresh_reads`.
