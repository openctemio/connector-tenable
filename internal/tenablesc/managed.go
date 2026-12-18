package tenablesc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/openctemio/sdk-go/pkg/core"
)

// Managed mode: the connector bundled with the platform ("this platform" in
// the integration dialog). It holds no Tenable.sc instance of its own. Each
// signed job names the endpoint the organization entered in the console (URL,
// optional CA, the repositories and scan objects it may use) in the payload
// member "endpoint", and the API keys reach the connector only as the job's
// sealed connector_key secret, fetched for the task and forgotten after it.
//
// The rules that keep this safe on a connector that serves every
// organization of the installation:
//
//   - managed jobs are accepted only when the operator started the connector
//     managed (TENABLE_SC_MANAGED=1), and a managed connector never uses a
//     local instance for them;
//   - the keys come only from a verified signed job's connector_key ref for
//     the job's integration, and are sent only to the job's endpoint (TLS
//     verification always on, the integration's CA when it gave one);
//   - the endpoint may be a private address (Tenable.sc is internal), but
//     never loopback, link-local, metadata, CGNAT, multicast or unspecified,
//     nor an address in the installation's own ranges (TENABLE_SC_DENY_RANGES:
//     the platform's database, cache and API networks);
//   - repository rotation (recycle, purge) needs an administrator key, which
//     a managed job never carries: refused.

// Environment of managed mode.
const (
	EnvManaged    = "TENABLE_SC_MANAGED"
	EnvDenyRanges = "TENABLE_SC_DENY_RANGES"
)

// Managed is the managed-mode configuration.
type Managed struct {
	// Deny are the installation's own address ranges: a managed endpoint
	// that resolves into one is refused.
	Deny []netip.Prefix
}

// EndpointPayload is the endpoint of a managed job: what the organization
// entered for its integration. It is part of the signed payload.
type EndpointPayload struct {
	URL               string   `json:"url"`
	CAPEM             string   `json:"ca_pem,omitempty"`
	Operations        []string `json:"operations"`
	Repositories      []int    `json:"repositories"`
	ScanPolicies      []int    `json:"scan_policies,omitempty"`
	ScanRepositories  []int    `json:"scan_repositories,omitempty"`
	ScanZones         []int    `json:"scan_zones,omitempty"`
	MaxTargetsPerScan int      `json:"max_targets_per_scan,omitempty"`
	MaxScanSeconds    int      `json:"max_scan_seconds,omitempty"`
}

const maxManagedCABytes = 64 << 10

var integrationIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ErrManagedKey: the job's connector key could not be had.
var ErrManagedKey = errors.New("the platform did not deliver this integration's Tenable.sc API keys")

// LoadManaged reads managed mode from the environment: nil when it is off.
func LoadManaged(getenv func(string) string) (*Managed, error) {
	switch strings.ToLower(strings.TrimSpace(getenv(EnvManaged))) {
	case "", "0", "false", "no", "off":
		return nil, nil
	case "1", "true", "yes", "on":
	default:
		return nil, fmt.Errorf("%s must be 1 or 0", EnvManaged)
	}
	m := &Managed{}
	for _, s := range splitList(getenv(EnvDenyRanges)) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("%s: %q is not a CIDR range or an address", EnvDenyRanges, s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		m.Deny = append(m.Deny, p.Masked())
	}
	return m, nil
}

// denied reports whether ip is in one of the installation's ranges.
func (m *Managed) denied(ip net.IP) bool {
	if m == nil {
		return false
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	a = a.Unmap()
	for _, p := range m.Deny {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// managedInstance builds the instance of a managed job for op, without keys
// (keysFor adds them per task). The instance exists for this job only.
func (c *Config) managedInstance(ep *EndpointPayload, instance, integrationID, op string) (*Instance, error) {
	if c == nil || c.Managed == nil {
		return nil, fmt.Errorf("%w: this connector is not run by the platform for organizations (managed mode is off); "+
			"it takes jobs only for its configured instances", ErrRefused)
	}
	if instance != "" {
		return nil, fmt.Errorf("%w: a managed job names an endpoint, not an instance", ErrRefused)
	}
	if !integrationIDRE.MatchString(integrationID) {
		return nil, fmt.Errorf("%w: a managed job needs its integration id", ErrRefused)
	}
	u, err := parseBaseURL(ep.URL)
	if err != nil {
		return nil, fmt.Errorf("%w: endpoint %v", ErrRefused, err)
	}
	in := &Instance{Name: "integration-" + integrationID[:8], URL: u, IntegrationID: integrationID, Managed: c.Managed}
	if ca := strings.TrimSpace(ep.CAPEM); ca != "" {
		if len(ca) > maxManagedCABytes || !bytes.Contains([]byte(ca), []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, fmt.Errorf("%w: endpoint ca_pem holds no PEM certificate", ErrRefused)
		}
		in.CAPEM = []byte(ca)
	}
	for _, o := range ep.Operations {
		if o != OperationSync && o != OperationScan {
			return nil, fmt.Errorf("%w: a managed endpoint allows sync and scan only", ErrRefused)
		}
	}
	allow, err := buildAllow(fileAllow{Operations: ep.Operations, Repositories: ep.Repositories, ScanPolicies: ep.ScanPolicies,
		ScanRepositories: ep.ScanRepositories, ScanZones: ep.ScanZones, MaxTargetsPerScan: ep.MaxTargetsPerScan,
		MaxScanSeconds: ep.MaxScanSeconds})
	if err != nil {
		return nil, fmt.Errorf("%w: endpoint %v", ErrRefused, err)
	}
	if !allow.Operations[op] {
		return nil, fmt.Errorf("%w: the organization does not allow %s on this integration", ErrRefused, op)
	}
	in.Allow = allow
	in.Limits = buildLimits(fileLimits{})
	return in, nil
}

// keySource fetches a managed job's API keys for one task.
type keySource func(ctx context.Context, task, integrationID string) (access, secret string, err error)

func platformKeys(ctx context.Context, task, integrationID string) (string, string, error) {
	k, err := core.ConnectorKeyFor(ctx, task, integrationID)
	if err != nil {
		return "", "", err
	}
	return k.AccessKey, k.SecretKey, nil
}

// withKeys returns a copy of a managed instance with the job's keys, read
// for task. A local instance is returned as is.
func withKeys(ctx context.Context, in *Instance, task string, src keySource) (*Instance, error) {
	if in == nil || in.Managed == nil {
		return in, nil
	}
	if src == nil {
		src = platformKeys
	}
	access, secret, err := src(ctx, task, in.IntegrationID)
	if err != nil {
		var miss *core.ConnectorKeyMissingError
		if errors.As(err, &miss) {
			return nil, fmt.Errorf("%w (%s): enter them again on the integration", ErrManagedKey, miss.Reason)
		}
		if errors.Is(err, core.ErrNoConnectorKey) {
			return nil, fmt.Errorf("%w: the job lists none", ErrManagedKey)
		}
		// Never wrap the fetch error's text: it is the platform's answer,
		// not ours to repeat, and it holds no key either way.
		return nil, ErrManagedKey
	}
	a, aerr := keyValue("", access, "access key")
	s, serr := keyValue("", secret, "secret key")
	if aerr != nil || serr != nil {
		return nil, fmt.Errorf("%w: the stored keys have characters an API key cannot have", ErrManagedKey)
	}
	cp := *in
	cp.AccessKey, cp.SecretKey = Secret{a}, Secret{s}
	return &cp, nil
}

// jobInstance is the instance a job runs against: the organization's
// endpoint for a managed job, else the configured instance it names.
func (c *Config) jobInstance(ep *EndpointPayload, instance, integrationID, op string) (*Instance, error) {
	if ep != nil {
		return c.managedInstance(ep, instance, integrationID, op)
	}
	inst := c.Instance(instance)
	if inst == nil {
		return nil, fmt.Errorf("%w: no Tenable.sc instance %q is configured on this sensor", ErrRefused, sanitizeText(instance, 64))
	}
	return inst, nil
}
