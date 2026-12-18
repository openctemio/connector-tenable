package tenablesc

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/secretref"
	"github.com/openctemio/sdk-go/pkg/core"
)

const managedIntegration = "8c0e5d2a-0000-4000-8000-000000000044"

// managedRig is the bundled connector (no instance of its own) pointed by
// each job at the use-case estate.
type managedRig struct {
	es     *ucEstate
	cfg    *Config
	asked  []string // tasks whose keys were fetched
	keyErr error
	access string
}

func newManagedRig(t *testing.T, m *Managed) *managedRig {
	t.Helper()
	if m == nil {
		m = &Managed{}
	}
	return &managedRig{es: newUseCaseEstate(t, nil, nil), cfg: &Config{Managed: m}, access: testAccessKey}
}

func (r *managedRig) keys(_ context.Context, task, integration string) (string, string, error) {
	r.asked = append(r.asked, task+"/"+integration)
	if r.keyErr != nil {
		return "", "", r.keyErr
	}
	return r.access, testSecretKey, nil
}

func (r *managedRig) endpoint(ops ...string) map[string]any {
	if len(ops) == 0 {
		ops = []string{OperationSync}
	}
	return map[string]any{"url": r.es.inst.URL.String(), "ca_pem": string(r.es.inst.CAPEM), "operations": ops,
		"repositories": []int{5}, "scan_policies": []int{1000003}, "scan_repositories": []int{5}, "scan_zones": []int{2}}
}

func (r *managedRig) syncPayload(mod func(map[string]any)) map[string]any {
	p := ucPayload(ModeFull, func(p map[string]any) {
		p["instance"] = ""
		p["integration_id"] = managedIntegration
		p["endpoint"] = r.endpoint()
		p["secrets"] = map[string]any{"v": 1, "local": "never", "refs": []any{}}
	})
	if mod != nil {
		mod(p)
	}
	return p
}

func (r *managedRig) sync() *SyncExecutor {
	e := NewSyncExecutor(r.cfg, r.es.pusher)
	e.now = func() time.Time { return testNow }
	e.newClient = func(in *Instance) (*Client, error) { return newClient(in, testClientOptions(&r.es.sleeps)) }
	e.keys = r.keys
	e.Logf = r.es.logf
	return e
}

// The bundled connector syncs an organization's Tenable.sc from the job's
// endpoint and the job's keys alone: the same results as a configured
// instance, keys fetched once for the task, nothing kept on the config.
func TestManaged_SyncFromTheJob(t *testing.T) {
	r := newManagedRig(t, nil)
	res, err := r.sync().Execute(context.Background(), syncCmd(t, r.syncPayload(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["open"] != 9 || res.Metadata["mitigated"] != 1 || len(r.es.byRule()) != 10 {
		t.Fatalf("metadata %v", res.Metadata)
	}
	if len(r.asked) != 1 || r.asked[0] != "sync/"+managedIntegration {
		t.Fatalf("keys fetched %v", r.asked)
	}
	if len(r.cfg.Instances) != 0 {
		t.Fatal("a managed job left an instance on the config")
	}
	for _, q := range r.es.mock.AnalysisQueries() {
		if q.Filters["repository"] != `{"id":"5"}` {
			t.Fatalf("read outside the organization's repositories: %+v", q)
		}
	}
	r.es.noSecrets(t, nil)
}

// SECURITY: a managed job is refused, before any Tenable.sc request and
// before any key fetch, when the connector is not managed, when it also
// names an instance, without an integration id, or with an endpoint that
// is not https, asks for rotation, or does not allow the operation.
func TestManaged_Refusals(t *testing.T) {
	cases := map[string]struct {
		cfg func(*Config)
		mod func(r *managedRig, p map[string]any)
	}{
		"not managed":           {cfg: func(c *Config) { c.Managed = nil }},
		"instance and endpoint": {mod: func(_ *managedRig, p map[string]any) { p["instance"] = "sc-test" }},
		"no integration":        {mod: func(_ *managedRig, p map[string]any) { delete(p, "integration_id") }},
		"bad integration":       {mod: func(_ *managedRig, p map[string]any) { p["integration_id"] = "../x" }},
		"http endpoint": {mod: func(r *managedRig, p map[string]any) {
			ep := r.endpoint()
			ep["url"] = strings.Replace(ep["url"].(string), "https://", "http://", 1)
			p["endpoint"] = ep
		}},
		"user in url": {mod: func(r *managedRig, p map[string]any) {
			ep := r.endpoint()
			ep["url"] = strings.Replace(ep["url"].(string), "https://", "https://u:p@", 1)
			p["endpoint"] = ep
		}},
		"rotation":  {mod: func(r *managedRig, p map[string]any) { p["endpoint"] = r.endpoint(OperationSync, OperationRecycle) }},
		"scan only": {mod: func(r *managedRig, p map[string]any) { p["endpoint"] = r.endpoint(OperationScan) }},
		"no repositories": {mod: func(r *managedRig, p map[string]any) {
			ep := r.endpoint()
			ep["repositories"] = []int{}
			p["endpoint"] = ep
		}},
		"not a CA": {mod: func(r *managedRig, p map[string]any) {
			ep := r.endpoint()
			ep["ca_pem"] = "hello"
			p["endpoint"] = ep
		}},
		"unknown endpoint member": {mod: func(r *managedRig, p map[string]any) {
			ep := r.endpoint()
			ep["insecure_skip_verify"] = true
			p["endpoint"] = ep
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newManagedRig(t, nil)
			if c.cfg != nil {
				c.cfg(r.cfg)
			}
			p := r.syncPayload(nil)
			if c.mod != nil {
				c.mod(r, p)
			}
			_, err := r.sync().Execute(context.Background(), syncCmd(t, p))
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("err %v, want a refusal", err)
			}
			if r.es.mock.Calls() != 0 || len(r.asked) != 0 {
				t.Fatalf("calls %d, key fetches %d: nothing may happen before admission", r.es.mock.Calls(), len(r.asked))
			}
		})
	}
	// A configured (remote) connector still refuses an endpoint job.
	local := newUseCaseEstate(t, nil, nil)
	r := newManagedRig(t, nil)
	_, err := local.sync().Execute(context.Background(), syncCmd(t, r.syncPayload(nil)))
	if !errors.Is(err, ErrRefused) || local.mock.Calls() != 0 {
		t.Fatalf("a connector with its own instance took a managed job: %v", err)
	}
}

// SECURITY: without the platform's keys nothing is sent; the reason the
// platform gave is said, no key or fetch error text is repeated.
func TestManaged_KeysMissingOrInvalid(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		access string
	}{
		"missing":        {err: &core.ConnectorKeyMissingError{Reason: secretref.MissingUndecryptable}},
		"not listed":     {err: core.ErrNoConnectorKey},
		"fetch refused":  {err: errors.New("command not found: sensitive detail")},
		"bad characters": {access: "abc; secretkey=x"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newManagedRig(t, nil)
			r.keyErr = c.err
			if c.access != "" {
				r.access = c.access
			}
			_, err := r.sync().Execute(context.Background(), syncCmd(t, r.syncPayload(nil)))
			if !errors.Is(err, ErrManagedKey) || r.es.mock.Calls() != 0 {
				t.Fatalf("err %v calls %d", err, r.es.mock.Calls())
			}
			if strings.Contains(err.Error(), "sensitive detail") || strings.Contains(err.Error(), "secretkey=x") {
				t.Fatalf("the error repeats the fetch answer or the key: %v", err)
			}
		})
	}
}

// SECURITY: an endpoint in the installation's own ranges (the platform's
// database, cache and API networks) is refused at dial time, before TLS,
// so no key is sent; an address outside them is reached.
func TestManaged_DenyRanges(t *testing.T) {
	r := newManagedRig(t, &Managed{Deny: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	_, err := r.sync().Execute(context.Background(), syncCmd(t, r.syncPayload(nil)))
	if !errors.Is(err, ErrBlockedAddress) || r.es.mock.Calls() != 0 {
		t.Fatalf("err %v calls %d: an installation address was reached", err, r.es.mock.Calls())
	}
	other := newManagedRig(t, &Managed{Deny: []netip.Prefix{netip.MustParsePrefix("10.44.9.0/24")}})
	if _, err := other.sync().Execute(context.Background(), syncCmd(t, other.syncPayload(nil))); err != nil {
		t.Fatal(err)
	}
}

// A managed scan-now: the organization's scan objects, the keys fetched
// for the scan task.
func TestManaged_Scan(t *testing.T) {
	r := newManagedRig(t, nil)
	clock := testNow
	e := NewScanExecutor(r.cfg, r.es.pusher, nil)
	e.now = func() time.Time { return clock }
	e.newClient = func(in *Instance) (*Client, error) { return newClient(in, testClientOptions(nil)) }
	e.pollInterval = time.Second
	e.sleep = func(ctx context.Context, d time.Duration) error { clock = clock.Add(d); return ctx.Err() }
	e.keys = r.keys
	p := map[string]any{"scanner": "tenable_sc", "instance": "", "integration_id": managedIntegration,
		"endpoint": r.endpoint(OperationSync, OperationScan), "targets": []string{"10.44.0.10"}, "policy_id": 1000003,
		"repository_id": 5, "zone_id": 2, "max_scan_seconds": 1800, "min_severity": 1, "run_id": "r-44", "step_key": "scan"}
	res, err := e.Execute(context.Background(), scanCmd(t, p))
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["definition_deleted"] != true || len(r.asked) != 1 || r.asked[0] != "scan/"+managedIntegration {
		t.Fatalf("metadata %v keys %v", res.Metadata, r.asked)
	}
	p["endpoint"] = r.endpoint(OperationSync)
	if _, err := e.Execute(context.Background(), scanCmd(t, p)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a scan the organization did not allow: %v", err)
	}
}

func TestLoadManaged(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if m, err := LoadManaged(env(nil)); m != nil || err != nil {
		t.Fatalf("off by default: %v %v", m, err)
	}
	m, err := LoadManaged(env(map[string]string{EnvManaged: "1", EnvDenyRanges: "172.30.0.0/16, 10.44.0.5"}))
	if err != nil || len(m.Deny) != 2 || m.Deny[1].String() != "10.44.0.5/32" {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []map[string]string{{EnvManaged: "maybe"}, {EnvManaged: "1", EnvDenyRanges: "not-a-range"}} {
		if _, err := LoadManaged(env(bad)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
