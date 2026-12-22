# Changelog

All notable changes to the OpenCTEM Tenable.sc connector are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

A release is a `vX.Y.Z` tag on `main`, created by the Release Tag workflow
from a merged release PR: `release.yml` publishes signed binaries
(GoReleaser) and `images.yml` the signed multi-arch image
`ghcr.io/openctemio/connector-tenable`.

Unreleased changes are kept one file per change in
[`changelog.d/`](changelog.d/README.md) and folded in here by the release
(Release Prepare).

## [Unreleased]

## [v0.4.0] — 2026-12-22

### Added: host checks, the proof a finding is fixed

- When the platform asks for them, a launched scan reports a check of every host it finished, and a sync a check of every machine whose vulnerabilities Tenable.sc marked mitigated: when it was scanned, whether the login worked, the plugin feed, the checks in the policy, the open ports and (for a scan) everything it reported. What is not known is sent as unknown.
- A failure to read this evidence never fails the sync or the scan.

### Added: the configured scope

- When the platform asks for it, a sync reports the scan definitions that import into an allowed repository and what they use (asset lists, repositories, zones), read only. Scans into other repositories are counted, never named. What the user cannot read is reported as such, never as empty.
- `allow.read_scope: false` turns it off.
- A sync result names the optional parts this connector supports (`features`), how many repositories the key reads beyond the allowed ones, and a digest of the Tenable.sc certificate's public key.

No change is needed on upgrade. A platform that does not ask gets the same reports as before.

### Changed: a purge succeeds once the addresses are gone

- A purge no longer needs the licence count to drop at once (Tenable.sc may
  refresh it later), which stopped rotation for no reason. The licence guard
  before each launch still refuses a batch that does not fit. The result
  reports `purged_repository_name`, `purged_repository_id`,
  `rotation_repository_id`, `rotation_repository_name` and
  `licence_count_pending`; a batch that fails after its purge names the
  removal (count and repository) in its error.
- The Tenable.sc mock gains `purge_as_fixed` and `licence_refresh_reads`.

### Fixed: licence rotation by purge never closes findings from the rotation repository

- `connector_sync` no longer reports mitigated results from the purge or
  recycle repositories: after a purge Tenable.sc may list the removed hosts'
  vulnerabilities as fixed. If the rotation repositories cannot be read, no
  mitigated result is reported and the sync carries a warning. Findings now
  carry `tenable_repository_id`.

## [v0.3.0] — 2026-12-18

### Security: Go 1.27.4

- Built and tested with Go 1.27.4 (go.mod, CI, builder image), which fixes GO-2026-6859 (net/http).

### Security: Go 1.27.5 and golang.org/x/net 0.64.0

- Built and tested with Go 1.27.5 (go.mod, CI, builder image) and golang.org/x/net 0.64.0, which fix GO-2026-7051 and GO-2026-7052 (HTTP/2).

### Security: rotation never deletes data before a verified replacement exists

- Recycle now uses two rotation repositories (`recycle.repository_names`, two names with the `openctem-` prefix). It reads the current one's definition from `typeFields` and `organizations[].groupAssign`, creates the other as a `universal` repository (6.8 allows only mobile or universal for new Local repositories), reads it back and checks the data format, IP range, lifetimes, group access, that the range covers the batch and that the scanning user can see it, and only then deletes the old one. Any failure stops the batch and deletes nothing. Before, a recycle on 6.8 or later could delete the repository and then fail to recreate it, and the recreated repository lost its IP range, lifetimes and group access.
- Upgrade: replace `recycle.repository_name` with `recycle.repository_names: [<existing name>, <second name>]`; the single-name form is refused at start.
- Every sync query names one repository in the documented filter form, and rows of any other repository are dropped and counted (`skipped.other_repository`), because Tenable.sc does not validate filter operators.

### Added

- The Tenable.sc mock (`internal/tenablesc/scmock`, `cmd/tenablesc-mock`) serves the mitigated (patched) database, the `lastSeen` and `lastMitigated` windows, timestamps in Unix seconds, seeded repository data and a server-side page cap, and can inject faults (HTTP 401, 429 with `Retry-After`, 5xx) by request number. A use-case suite runs the connector against it: connect, full and incremental sync over three or more pages, mitigated results, repository scoping, scan-now with a scan zone, rejected or revoked keys, TLS verification, rate limiting and an oversized result. Its reports are kept as `testdata/tenablesc/usecase_reports.json` for the platform's integration test.

### Added: managed mode, for the connector the platform runs itself

- `TENABLE_SC_MANAGED=1` lets the connector take jobs that name an organization's Tenable.sc endpoint (URL, optional CA, allowed operations, repositories and scan objects) in the signed payload, with the API keys delivered only as the job's sealed `connector_key` secret for that one task. Nothing is stored on the connector. `TENABLE_SC_DENY_RANGES` lists the installation's own address ranges: an endpoint inside them is refused before any connection. Rotation (recycle, purge) is refused in managed mode. A connector run with a config file refuses such jobs unless managed mode is on.
- Needs an OpenCTEM release that offers "This platform" for Tenable.sc integrations.
- A managed connector with no identity yet starts without an earlier pairing hold: its installer registers the enrollment token only once the installation has its organization, so a restart after that enrolls at once instead of waiting out the hold.

### Added: purge rotation mode (Beta, unverified)

- Operation `purge` with a `purge.repository_name` block: a batch may first remove the previous batch's addresses from that rotation repository by importing an empty `.nessus` whose `TARGET` lists exactly the hosts the previous batch imported, then confirms with an analysis query and the licence count that they are gone (`purge_unverified` otherwise). Refused for agent repositories and for hosts outside the previous batch. Needs no administrator key.

### Fixed

- An import `Blocked` by the licence fails with `IMPORT_BLOCKED` and `scan_result_id=<id>`; a later batch with `reimport_scan_result_id` imports that result again (`POST /rest/scanResult/{id}/import`) once the licence guard sees capacity.
- The licence guard refuses unless the licence status is `Valid` (Exceeded, Locked and Expired are refused with the status). On 6.9 and later it reads `/rest/v1/license` and falls back to `/rest/status`; results report `license_status` and `license_source`.
- `maxScanTime` is sent in whole hours (rounded up, at least 1), as the user guide names the setting; the connector's own stop still bounds the run. Rollover scans Tenable.sc creates at its maximum duration are deleted.
- HTTP 400 answers for rejected API keys or missing permissions are reported as rejected keys or forbidden (and stop a sync); a key database error is resubmitted.
- The mock (`scmock`) follows the documented shapes: `typeFields`, administrator-only `organizations`, the 6.8 create restriction, HTTP 400 for key and permission problems, `/rest/v1/license`, blocked re-import, purge import and rollover scans.

## [v0.2.0] — 2026-11-03

### Security: Go 1.27.3

- Built and tested with Go 1.27.3 (go.mod, CI, builder image), which fixes GO-2026-6809 (crypto/x509 certificate verification).

### Security: Go 1.26.10

- Go 1.26.10 for the build and the builder image (GO-2026-6809, crypto/x509 certificate verification).

### Security: SDK and CTIS updated to their current main

- sdk-go moves from v0.32.1-0.20261014164059 to v0.34.1-0.20261018012737 (sdk-go main): the outbound address guard now uses the same deny list as the platform (ctis addrscope), a confined task never dials an address no check has seen, and the job identification reaches every HTTP request of a task.
- ctis moves to its current main (v1.6.1-0.20261016194909); the CTIS report schema stays 1.6.
- No configuration change. Operators rebuild or pull the next image.

### Upgrade notes: reports are CTIS 2.0; upgrade together with the platform

- The connector now writes CTIS 2.0 documents only. A platform older than the CTIS 2.0 release rejects them, and a 2.0 platform rejects the previous reports, so upgrade the connector and the platform in the same maintenance window. There is no compatibility mode.
- Built on sdk-go with CTIS 2.0 (`github.com/openctemio/ctis/v2`) and the contract module; no configuration change.

### Changed: what a report carries

- `metadata.id` no longer holds the platform command id. The client stamps a producer UUIDv7 and the command binding stays in the transport. The documents carry `channel: integration`, the tool technique `va` and Tenable's own names as `source_refs`.
- Asset values are canonical. A finding on a port belongs to a `service` asset (`host:port/transport`) that its host `exposes`; a host-level finding belongs to the host. A host with a DNS name gets an `ip_address` asset linked by `resolves_to`.
- CVEs are `vulnerability.ids`, ratings are `scores[]` (CVSS v3/v2/v4 with version and vector, VPR as a `vendor` score, EPSS), exploit availability is a `public_exploit` threat signal, the patch date is `remediation.patch_published_at`, plugin output is a `raw_text` evidence item, and an accepted risk is a suppression.

### Changed: builder image from the ghcr mirror

- The builder image is pulled from `ghcr.io/openctemio/mirror` (same digest) instead of public.ecr.aws, whose rate limit (429) failed image builds.

### Fixed: deps-on-main check no longer fails on its own cleanup

- The CI check clones with background gc, maintenance and commit-graph writes off, and its cleanup retries and never changes the check exit status.

## [v0.1.0] — 2026-10-14

### Added: the Tenable.sc connector as its own image

- The Tenable Security Center connector moved out of the OpenCTEM sensor into this repository and the image `ghcr.io/openctemio/connector-tenable`: a sensor that runs nothing but the connector, so the Tenable.sc API keys never share a process or a container with scanners that parse scanned content. It pairs with OpenCTEM like any sensor, reports the tool `tenable_sc` with the capability `network_va.connector`, and serves `connector_sync` (pull) and `connector_scan` (launch, track, pull, clean up).
- Config: `-config`, `TENABLE_SC_CONFIG`, the `TENABLE_SC_*` shorthand or `/etc/openctem/connectors/tenable-sc.yaml`, with the same keys and allow-lists as the sensor's connector. Platform connection and policy settings are the sensor's (`SENSOR_*`).
- A scan reports liveness and per-target outcomes, a refused import fails with the reason, a restart follows the scan it already launched, and the platform's run and host keys in the payload are accepted.
- `cmd/tenablesc-mock`: a Tenable.sc API mock for tests and scratch end-to-end runs (not in the image).

### Added: licence guard and opt-in rotation-repository recycling for Tenable.sc coverage

- A `connector_scan` may carry `licence_guard {new_addresses, headroom}`: the connector launches only when Tenable.sc has that free licence capacity (read from `/rest/status` at launch), and otherwise fails with `LICENCE_CAPACITY` before creating anything. After the import it reports the licence count again (`active_ips`, `active_ips_before`).
- New operation `recycle` with a `recycle` block (rotation repository name with the `openctem-` prefix, administrator key files): a batch with `rotation_repository` scans into that repository, and with `recycle_repository` deletes and recreates it first, which frees its licence count at once. Off unless the owner configures it; no other repository is ever touched. The repository fields sent on create are not yet verified against a real Tenable.sc.
- The Tenable.sc mock serves repository creation and can require administrator keys for repository changes.

### Fixed: no tool-sandbox failure on the connector's health checks

- The connector runs no tool process, so it no longer sets up the tool sandbox: its preflight reported "tool sandbox: launcher: this program does not call executor.RunLauncherIfRequested" as a failed check on the sensor's Setup & health page.
