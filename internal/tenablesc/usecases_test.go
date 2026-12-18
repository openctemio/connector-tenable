package tenablesc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/ctis"

	"github.com/openctemio/connector-tenable/internal/tenablesc/scmock"
)

// The Tenable.sc use cases, each run by the real connector (SyncExecutor,
// ScanExecutor, Client) against one fake Tenable.sc (scmock) over TLS:
// connect, full and incremental sync with paging, mitigated results,
// timestamps in seconds, repository scoping, scan-now with a scan zone, and
// the error paths (rejected keys, keys revoked mid-sync, TLS, rate limiting,
// a result larger than the record budget). The reports of the full and the
// incremental sync are kept in testdata/tenablesc/usecase_reports.json, which
// the platform's integration test ingests.

// ucDay is one day in seconds.
const ucDay = int64(24 * 60 * 60)

// ucNow is testNow in Unix seconds.
var ucNow = testNow.Unix()

// ucEstate is one fake Tenable.sc and the connector pointed at it.
type ucEstate struct {
	mock   *scmock.Server
	inst   *Instance
	pusher *fakePusher
	sleeps []time.Duration

	mu   sync.Mutex
	logs []string
}

// ucHosts is the estate: repository 5 (allowed) holds 10.44.0.10-17,
// repository 7 (not allowed) holds 10.44.0.20.
func ucHosts() []scmock.Host {
	v := func(id string, sev int) scmock.Vuln {
		return scmock.Vuln{PluginID: id, Name: "Plugin " + id, Severity: sev, Port: 443, Protocol: "TCP",
			FirstSeen: ucNow - 30*ucDay, LastSeen: ucNow - ucDay}
	}
	old := v("150102", 4)
	old.LastSeen = ucNow - 10*ucDay
	old.CVE = "CVE-2024-0002"
	fixed := v("150101", 2)
	fixed.Mitigated, fixed.LastMitigated = true, ucNow-ucDay
	hosts := []scmock.Host{
		{IP: "10.44.0.10", DNSName: "web01.example.com", Alive: true, Vulns: []scmock.Vuln{v("150100", 3), fixed}},
		{IP: "10.44.0.11", DNSName: "db01.example.com", Alive: true, Vulns: []scmock.Vuln{old, v("150103", 1)},
			LastSeen: ucNow - 10*ucDay},
	}
	for i := 12; i <= 17; i++ {
		hosts = append(hosts, scmock.Host{IP: fmt.Sprintf("10.44.0.%d", i), Alive: true,
			Vulns: []scmock.Vuln{v(fmt.Sprintf("1502%02d", i), 2)}})
	}
	return append(hosts, scmock.Host{IP: "10.44.0.20", DNSName: "other.example.org", Alive: true,
		Vulns: []scmock.Vuln{v("150300", 4)}})
}

func newUseCaseEstate(t *testing.T, opts func(*scmock.Options), instMod func(*Instance)) *ucEstate {
	t.Helper()
	o := scmock.Options{
		AccessKey: testAccessKey, SecretKey: testSecretKey, LicensedIPs: 100, Version: "6.4.0",
		Repositories: []scmock.Named{{ID: 5, Name: "Servers"}, {ID: 7, Name: "Other team"}},
		Policies:     []scmock.Named{{ID: 1000003, Name: "Basic network scan"}},
		Zones:        []scmock.Named{{ID: 2, Name: "DC"}, {ID: 3, Name: "Branch"}},
		Hosts:        ucHosts(),
		Seed: map[int][]string{
			5: {"10.44.0.10", "10.44.0.11", "10.44.0.12", "10.44.0.13", "10.44.0.14", "10.44.0.15", "10.44.0.16", "10.44.0.17"},
			7: {"10.44.0.20"},
		},
		Now: func() time.Time { return testNow },
	}
	if opts != nil {
		opts(&o)
	}
	es := &ucEstate{mock: scmock.New(o), pusher: &fakePusher{}}
	srv := httptest.NewTLSServer(es.mock.Handler())
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	es.inst = &Instance{
		Name: "sc-test", URL: u, CAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		AccessKey: Secret{testAccessKey}, SecretKey: Secret{testSecretKey},
		Allow: Allow{
			Operations: map[string]bool{OperationSync: true, OperationScan: true}, Repositories: []int{5},
			ScanPolicies: []int{1000003}, ScanRepositories: []int{5}, ScanZones: []int{2},
			MaxTargetsPerScan: 256, MaxScanSeconds: 3600,
		},
		Limits: Limits{PageSize: 3, MaxRecords: 1000, MaxResponseBytes: 1 << 20, RequestsPerSecond: 1000},
	}
	if instMod != nil {
		instMod(es.inst)
	}
	return es
}

func (es *ucEstate) logf(format string, args ...any) {
	es.mu.Lock()
	defer es.mu.Unlock()
	es.logs = append(es.logs, fmt.Sprintf(format, args...))
}

func (es *ucEstate) sync() *SyncExecutor {
	e := NewSyncExecutor(&Config{Instances: []*Instance{es.inst}}, es.pusher)
	e.now = func() time.Time { return testNow }
	e.newClient = func(in *Instance) (*Client, error) { return newClient(in, testClientOptions(&es.sleeps)) }
	e.Logf = es.logf
	return e
}

func ucPayload(mode string, mod func(map[string]any)) map[string]any {
	p := map[string]any{
		"scanner": "tenable_sc", "instance": "sc-test", "integration_id": "8c0e5d2a-0000-4000-8000-000000000044",
		"mode": mode, "include": []string{"hosts", "vulns", "mitigated"}, "min_severity": 1,
	}
	if mode == ModeIncremental {
		p["window_days"] = 3
	}
	if mod != nil {
		mod(p)
	}
	return p
}

// byRule indexes the pushed findings by plugin and address.
func (es *ucEstate) byRule() map[string]ctis.Finding {
	out := map[string]ctis.Finding{}
	for _, f := range es.pusher.findings() {
		host := ""
		if f.Network != nil {
			host = f.Network.Host
		}
		out[f.RuleID+"@"+host] = f
	}
	return out
}

// noSecrets fails when a key shows up in err, the logs or the reports.
func (es *ucEstate) noSecrets(t *testing.T, err error) {
	t.Helper()
	var text strings.Builder
	if err != nil {
		text.WriteString(err.Error())
	}
	es.mu.Lock()
	for _, l := range es.logs {
		text.WriteString(l)
	}
	es.mu.Unlock()
	b, _ := json.Marshal(es.pusher.reports)
	text.Write(b)
	for _, k := range []string{testAccessKey, testSecretKey} {
		if strings.Contains(text.String(), k) {
			t.Fatal("an API key reached an error, a log line or a report")
		}
	}
}

func (es *ucEstate) analysis(source string) []scmock.AnalysisQuery {
	var out []scmock.AnalysisQuery
	for _, q := range es.mock.AnalysisQueries() {
		if q.SourceType == source && q.Tool == "vulndetails" {
			out = append(out, q)
		}
	}
	return out
}

// Connect and a full sync: version and licence read, every open and
// mitigated result of the allowed repository pushed once, bound to the
// command, nothing of the repository the owner did not allow.
func TestUseCase_ConnectAndFullSync(t *testing.T) {
	es := newUseCaseEstate(t, nil, nil)
	res, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil)))
	if err != nil {
		t.Fatal(err)
	}
	md := res.Metadata
	if md["tenable_version"] != "6.4.0" || fmt.Sprint(md["licensed_ips"]) != "100" || md["open"] != 9 ||
		md["mitigated"] != 1 || md["hosts"] != 8 {
		t.Fatalf("metadata %v", md)
	}
	cat, _ := md["catalog"].(map[string]any)
	if repos, _ := cat["repositories"].([]CatalogItem); len(repos) != 1 || repos[0].ID != 5 {
		t.Fatalf("catalog %v: want repository 5 only", cat)
	}
	got := es.byRule()
	if len(got) != 10 {
		t.Fatalf("%d findings, want 9 open + 1 mitigated: %v", len(got), slices.Collect(mapKeys(got)))
	}
	for key := range got {
		if strings.Contains(key, "10.44.0.20") || strings.HasPrefix(key, "150300") {
			t.Fatalf("a result of repository 7 was pushed: %s", key)
		}
	}
	for _, id := range es.pusher.cmdIDs {
		if id != "cmd-1" {
			t.Fatalf("report bound to %q", id)
		}
	}
	for _, q := range es.mock.AnalysisQueries() {
		if q.Filters["repository"] != `{"id":"5"}` {
			t.Fatalf("query without the repository 5 filter: %+v", q)
		}
	}
	es.noSecrets(t, nil)
}

// Paging: a page of 3 reads 9 open results in 3 pages; a server that caps
// a page below what was asked still yields every result exactly once.
func TestUseCase_PagingAcrossPages(t *testing.T) {
	for name, capRows := range map[string]int{"pages of 3": 0, "server caps pages at 2": 2} {
		t.Run(name, func(t *testing.T) {
			es := newUseCaseEstate(t, func(o *scmock.Options) { o.MaxPageSize = capRows }, nil)
			if _, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil))); err != nil {
				t.Fatal(err)
			}
			var offsets []int
			for _, q := range es.analysis("cumulative") {
				offsets = append(offsets, q.StartOffset)
			}
			want := []int{0, 3, 6}
			if capRows == 2 {
				want = []int{0, 2, 4, 6, 8}
			}
			if !slices.Equal(offsets, want) {
				t.Fatalf("offsets %v, want %v", offsets, want)
			}
			seen := map[string]int{}
			for _, f := range es.pusher.findings() {
				if f.Status != ctis.FindingStatusResolved {
					seen[f.RuleID+"@"+f.Network.Host]++
				}
			}
			if len(seen) != 9 {
				t.Fatalf("%d open findings, want 9: %v", len(seen), seen)
			}
			for k, n := range seen {
				if n != 1 {
					t.Fatalf("%s pushed %d times", k, n)
				}
			}
		})
	}
}

// Incremental sync: the window the platform computed from its cursor is
// sent as lastSeen and lastMitigated; a result last seen before it is not
// read again.
func TestUseCase_IncrementalWindow(t *testing.T) {
	es := newUseCaseEstate(t, nil, nil)
	res, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeIncremental, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range es.analysis("cumulative") {
		if q.Filters["lastSeen"] != `"0:3"` {
			t.Fatalf("cumulative query without the window: %+v", q)
		}
	}
	for _, q := range es.analysis("patched") {
		if q.Filters["lastMitigated"] != `"0:3"` {
			t.Fatalf("mitigated query without the window: %+v", q)
		}
	}
	got := es.byRule()
	if _, ok := got["150102@db01.example.com"]; ok {
		t.Fatal("a result last seen 10 days ago was read by a 3-day window")
	}
	if _, ok := got["150101@web01.example.com"]; !ok {
		t.Fatal("the result mitigated yesterday is missing")
	}
	if res.Metadata["window_days"] != 3 || res.Metadata["open"] != 8 {
		t.Fatalf("metadata %v", res.Metadata)
	}
	// Full mode reads it.
	full := newUseCaseEstate(t, nil, nil)
	if _, err := full.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil))); err != nil {
		t.Fatal(err)
	}
	if _, ok := full.byRule()["150102@db01.example.com"]; !ok {
		t.Fatal("a full sync missed the old result")
	}
}

// Mitigated results are pushed resolved with the time Tenable.sc marked
// them mitigated, and timestamps in seconds become the same instants.
func TestUseCase_MitigatedAndSecondsTimestamps(t *testing.T) {
	es := newUseCaseEstate(t, nil, nil)
	if _, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil))); err != nil {
		t.Fatal(err)
	}
	got := es.byRule()
	fixed := got["150101@web01.example.com"]
	if fixed.Status != ctis.FindingStatusResolved || fixed.SourceLifecycle == nil || fixed.SourceLifecycle.LastFixedAt == nil ||
		!fixed.SourceLifecycle.LastFixedAt.Equal(time.Unix(ucNow-ucDay, 0)) {
		t.Fatalf("mitigated finding: status %q lifecycle %+v", fixed.Status, fixed.SourceLifecycle)
	}
	open := got["150100@web01.example.com"]
	if open.Status == ctis.FindingStatusResolved || open.FirstSeenAt == nil || open.LastSeenAt == nil ||
		!open.FirstSeenAt.Equal(time.Unix(ucNow-30*ucDay, 0)) || !open.LastSeenAt.Equal(time.Unix(ucNow-ucDay, 0)) {
		t.Fatalf("open finding: status %q first %v last %v", open.Status, open.FirstSeenAt, open.LastSeenAt)
	}

	// A value in milliseconds is not read as a date tens of thousands of
	// years ahead: it is dropped.
	ms := newUseCaseEstate(t, func(o *scmock.Options) {
		o.Hosts[0].Vulns[0].FirstSeen = (ucNow - 30*ucDay) * 1000
	}, nil)
	if _, err := ms.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil))); err != nil {
		t.Fatal(err)
	}
	if f := ms.byRule()["150100@web01.example.com"]; f.FirstSeenAt != nil {
		t.Fatalf("a millisecond timestamp was read as %v", f.FirstSeenAt)
	}
}

// Repository scoping: the platform can only narrow the owner's allow-list;
// a request for a repository outside it is refused before Tenable.sc is
// called.
func TestUseCase_RepositoryScoping(t *testing.T) {
	es := newUseCaseEstate(t, nil, nil)
	_, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, func(p map[string]any) {
		p["repositories"] = []int{7}
	})))
	if !errors.Is(err, ErrRefused) || es.mock.Calls() != 0 {
		t.Fatalf("err %v, calls %d: want a refusal before any request", err, es.mock.Calls())
	}
	both := newUseCaseEstate(t, nil, func(in *Instance) { in.Allow.Repositories = []int{5, 7} })
	if _, err := both.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, func(p map[string]any) {
		p["repositories"] = []int{5}
	}))); err != nil {
		t.Fatal(err)
	}
	for _, q := range both.mock.AnalysisQueries() {
		if q.Filters["repository"] != `{"id":"5"}` {
			t.Fatalf("the platform narrowed to 5, the connector read %s", q.Filters["repository"])
		}
	}
	if _, ok := both.byRule()["150300@other.example.org"]; ok {
		t.Fatal("repository 7 was read")
	}
}

// Rejected keys: the first request fails, nothing is retried or pushed, and
// the keys appear nowhere.
func TestUseCase_BadCredentials(t *testing.T) {
	es := newUseCaseEstate(t, nil, func(in *Instance) { in.SecretKey = Secret{"00000000000000000000000000000000"} })
	_, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil)))
	if !errors.Is(err, ErrCredentialsRejected) {
		t.Fatalf("err %v, want ErrCredentialsRejected", err)
	}
	if es.mock.Calls() != 1 || len(es.pusher.reports) != 0 || len(es.sleeps) != 0 {
		t.Fatalf("calls %d, reports %d, retries %d", es.mock.Calls(), len(es.pusher.reports), len(es.sleeps))
	}
	es.noSecrets(t, err)
}

// Keys revoked mid-sync (an HTTP 401, or the documented HTTP 400 of API
// key authorization) on the second page: the sync fails at once without
// retrying, pushes nothing, so the platform keeps its cursor.
func TestUseCase_KeysRevokedMidSync(t *testing.T) {
	for name, f := range map[string]*scmock.Fault{
		"401": {Status: http.StatusUnauthorized, Code: 74, Msg: "Unauthorized"},
		"400": {Status: http.StatusBadRequest, Code: 74, Msg: "Invalid API keys: the access key and secret key are not recognized"},
	} {
		t.Run(name, func(t *testing.T) {
			analysis := 0
			es := newUseCaseEstate(t, func(o *scmock.Options) {
				o.Fault = func(_ int, r *http.Request) *scmock.Fault {
					if r.URL.Path != "/rest/analysis" {
						return nil
					}
					analysis++
					if analysis >= 2 {
						return f
					}
					return nil
				}
			}, nil)
			_, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil)))
			if !errors.Is(err, ErrCredentialsRejected) {
				t.Fatalf("err %v, want ErrCredentialsRejected", err)
			}
			if analysis != 2 || len(es.pusher.reports) != 0 || len(es.sleeps) != 0 {
				t.Fatalf("analysis calls %d, reports %d, retries %d", analysis, len(es.pusher.reports), len(es.sleeps))
			}
			es.noSecrets(t, err)
		})
	}
}

// TLS: verification is on; a server whose certificate the configured CA
// did not issue, or any self-signed server when no CA is configured, is
// refused before a request (and so the keys) is sent.
func TestUseCase_TLSVerification(t *testing.T) {
	for name, mod := range map[string]func(*Instance){
		"another CA":        func(in *Instance) { in.CAPEM = otherCAPEM(t) },
		"system roots only": func(in *Instance) { in.CAPEM = nil },
	} {
		t.Run(name, func(t *testing.T) {
			es := newUseCaseEstate(t, nil, mod)
			_, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil)))
			if err == nil || !strings.Contains(err.Error(), "TLS verification failed") {
				t.Fatalf("err %v, want a TLS verification failure", err)
			}
			if es.mock.Calls() != 0 || len(es.sleeps) != 0 {
				t.Fatalf("calls %d retries %d: nothing may reach an unverified server", es.mock.Calls(), len(es.sleeps))
			}
		})
	}
	// The negotiated version is at least TLS 1.2.
	if c, err := newClient(newUseCaseEstate(t, nil, nil).inst, testClientOptions(nil)); err != nil ||
		c.hc.Transport.(*http.Transport).TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("client %v", err)
	}
}

// Rate limiting: HTTP 429 with Retry-After is waited out and the sync
// completes with every result.
func TestUseCase_RateLimited(t *testing.T) {
	analysis := 0
	es := newUseCaseEstate(t, func(o *scmock.Options) {
		o.Fault = func(_ int, r *http.Request) *scmock.Fault {
			if r.URL.Path != "/rest/analysis" {
				return nil
			}
			analysis++
			if analysis == 2 || analysis == 3 {
				return &scmock.Fault{Status: http.StatusTooManyRequests, Code: 429, Msg: "Too many requests", RetryAfter: "2"}
			}
			return nil
		}
	}, nil)
	res, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["open"] != 9 || len(es.byRule()) != 10 {
		t.Fatalf("metadata %v findings %d", res.Metadata, len(es.byRule()))
	}
	if !slices.Equal(es.sleeps, []time.Duration{2 * time.Second, 2 * time.Second}) {
		t.Fatalf("waits %v, want the server's Retry-After twice", es.sleeps)
	}
}

// A result larger than the record budget is refused on its first page:
// nothing of it is pushed.
func TestUseCase_LargeResultRefused(t *testing.T) {
	es := newUseCaseEstate(t, nil, func(in *Instance) { in.Limits.MaxRecords = 5 })
	_, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, nil)))
	if !errors.Is(err, ErrTooManyRecords) || len(es.pusher.reports) != 0 {
		t.Fatalf("err %v reports %d", err, len(es.pusher.reports))
	}
	if q := es.analysis("cumulative"); len(q) != 1 {
		t.Fatalf("%d pages read past the refusal", len(q))
	}
}

// Scan now with a scan zone: the definition carries the zone the platform
// chose, the results are pushed as one full-coverage pull, and the
// definition is deleted. A zone outside the owner's list is refused before
// Tenable.sc is called.
func TestUseCase_ScanNowWithZone(t *testing.T) {
	es := newUseCaseEstate(t, nil, nil)
	clock := testNow
	e := NewScanExecutor(&Config{Instances: []*Instance{es.inst}}, es.pusher, nil)
	e.now = func() time.Time { return clock }
	e.newClient = func(in *Instance) (*Client, error) { return newClient(in, testClientOptions(nil)) }
	e.pollInterval = time.Second
	e.sleep = func(ctx context.Context, d time.Duration) error { clock = clock.Add(d); return ctx.Err() }
	payload := func(zone int) map[string]any {
		return map[string]any{"scanner": "tenable_sc", "instance": "sc-test", "targets": []string{"10.44.0.10", "db01.example.com"},
			"policy_id": 1000003, "repository_id": 5, "zone_id": zone, "max_scan_seconds": 1800, "min_severity": 1,
			"run_id": "r-44", "step_key": "scan"}
	}
	if _, err := e.Execute(context.Background(), scanCmd(t, payload(3))); !errors.Is(err, ErrRefused) || es.mock.Calls() != 0 {
		t.Fatalf("zone 3: err %v calls %d", err, es.mock.Calls())
	}
	res, err := e.Execute(context.Background(), scanCmd(t, payload(2)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["definition_deleted"] != true || len(es.mock.ScanDefinitions()) != 0 {
		t.Fatalf("metadata %v definitions %v", res.Metadata, es.mock.ScanDefinitions())
	}
	zones := es.mock.ScanZones()
	if len(zones) != 1 || slices.Collect(mapValues(zones))[0] != "2" {
		t.Fatalf("scan definitions created with zones %v, want one with zone 2", zones)
	}
	var created []scmock.AnalysisQuery
	for _, q := range es.mock.AnalysisQueries() {
		if q.SourceType == "individual" {
			created = append(created, q)
		}
	}
	if len(created) == 0 {
		t.Fatal("the scan result was not read")
	}
	if got := es.byRule(); len(got) == 0 {
		t.Fatal("no finding pushed from the scan")
	}
	for _, r := range es.pusher.reports {
		if r.Metadata.CoverageType != ctis.CoverageFull {
			t.Fatalf("a scan pull reported coverage %q", r.Metadata.CoverageType)
		}
	}
}

// The reports of two syncs of this estate, for the platform's integration
// test (openctem server/tests/integration/testdata/tenablesc): a first full
// sync while 150101 on web01 is still open, then an incremental sync after
// Tenable.sc marked it mitigated.
func TestUseCase_PlatformGolden(t *testing.T) {
	syncs := map[string][]*ctis.Report{}
	for _, mode := range []string{ModeFull, ModeIncremental} {
		es := newUseCaseEstate(t, func(o *scmock.Options) {
			if mode == ModeFull {
				o.Hosts[0].Vulns[1].Mitigated, o.Hosts[0].Vulns[1].LastMitigated = false, 0
			}
		}, nil)
		if _, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(mode, nil))); err != nil {
			t.Fatal(err)
		}
		for _, r := range es.pusher.reports {
			r.Metadata.GeneratedAt = testNow
		}
		syncs[mode] = es.pusher.reports
	}
	got, err := json.MarshalIndent(syncs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "tenablesc", "usecase_reports.json")
	if *update {
		if err := os.WriteFile(golden, append(got, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Fatalf("use-case reports changed; run go test -update and copy the file to the platform's testdata:\n%s", got)
	}
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func mapValues[V any](m map[string]V) func(func(V) bool) {
	return func(yield func(V) bool) {
		for _, v := range m {
			if !yield(v) {
				return
			}
		}
	}
}
