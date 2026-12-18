### Added: managed mode, for the connector the platform runs itself

- `TENABLE_SC_MANAGED=1` lets the connector take jobs that name an organization's Tenable.sc endpoint (URL, optional CA, allowed operations, repositories and scan objects) in the signed payload, with the API keys delivered only as the job's sealed `connector_key` secret for that one task. Nothing is stored on the connector. `TENABLE_SC_DENY_RANGES` lists the installation's own address ranges: an endpoint inside them is refused before any connection. Rotation (recycle, purge) is refused in managed mode. A connector run with a config file refuses such jobs unless managed mode is on.
- Needs an OpenCTEM release that offers "This platform" for Tenable.sc integrations.
- A managed connector with no identity yet starts without an earlier pairing hold: its installer registers the enrollment token only once the installation has its organization, so a restart after that enrolls at once instead of waiting out the hold.
