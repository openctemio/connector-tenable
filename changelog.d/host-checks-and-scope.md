### Added: host checks, the proof a finding is fixed

- When the platform asks for them, a launched scan reports a check of every host it finished, and a sync a check of every machine whose vulnerabilities Tenable.sc marked mitigated: when it was scanned, whether the login worked, the plugin feed, the checks in the policy, the open ports and (for a scan) everything it reported. What is not known is sent as unknown.
- A failure to read this evidence never fails the sync or the scan.

### Added: the configured scope

- When the platform asks for it, a sync reports the scan definitions that import into an allowed repository and what they use (asset lists, repositories, zones), read only. Scans into other repositories are counted, never named. What the user cannot read is reported as such, never as empty.
- `allow.read_scope: false` turns it off.
- A sync result names the optional parts this connector supports (`features`), how many repositories the key reads beyond the allowed ones, and a digest of the Tenable.sc certificate's public key.

No change is needed on upgrade. A platform that does not ask gets the same reports as before.
