package tenablesc

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"

	"github.com/openctemio/connector-tenable/internal/tenablesc/scmock"
)

// infoText is the scan information plugin's output.
func infoText(credentialed, policy string) string {
	return fmt.Sprintf("<plugin_output>Information about this scan :\n\nNessus version : 10.8.3\nPlugin feed version : 202611200000\n"+
		"Scanner edition used : Nessus\nScan type : Normal\nScan policy used : %s\nCredentialed checks : %s\n</plugin_output>", policy, credentialed)
}

// checksOf returns every host check pushed, by the machine's reference.
func checksOf(reports []*ctis.Report) map[string][]map[string]any {
	out := map[string][]map[string]any{}
	for _, r := range reports {
		for _, a := range r.Assets {
			if c, ok := a.Properties[hostCheckProperty].(map[string]any); ok {
				out[a.Value] = append(out[a.Value], c)
			}
		}
	}
	return out
}

var windowsPolicy = scmock.PolicyDetail{Families: []scmock.PolicyFamily{
	{Name: "Windows", State: "enabled"}, {Name: "Databases", State: "disabled"},
	{Name: "Web Servers", State: "mixed", Plugins: []string{"150000"}},
}}

// scanWithChecks runs one mock scan of 10.30.0.0/30 asking for host checks.
func scanWithChecks(t *testing.T, opts func(*scmock.Options), pay func(map[string]any)) (map[string][]map[string]any, *core.CommandExecutionResult, *fakePusher) {
	t.Helper()
	_, e, p := newMockEstateWith(t, 10, func(o *scmock.Options) {
		o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: windowsPolicy}
		o.Now = nil
		if opts != nil {
			opts(o)
		}
	}, nil)
	pl := mockPayload("1", "10.30.0.0/30")
	pl["host_checks"] = true
	if pay != nil {
		pay(pl)
	}
	res, err := e.Execute(context.Background(), scanCmd(t, pl))
	if err != nil {
		t.Fatal(err)
	}
	return checksOf(p.reports), res, p
}

func atTestNow(o *scmock.Options) {
	for i := range o.Hosts {
		o.Hosts[i].LastSeen = testNow.Unix()
		for j := range o.Hosts[i].Vulns {
			o.Hosts[i].Vulns[j].LastSeen = testNow.Unix()
		}
	}
}

func TestHostChecks_OfAScan(t *testing.T) {
	checks, res, _ := scanWithChecks(t, func(o *scmock.Options) {
		h := &o.Hosts[0]
		h.UUID, h.ScanInfo = "aaaa-1", infoText("yes, as 'svc' via smb", "Basic network scan")
		h.Vulns = append(h.Vulns, scmock.Vuln{PluginID: "11219", Name: "Nessus SYN scanner", Port: 443, Protocol: "TCP"})
		o.Hosts[1].ScanInfo = infoText("yes", "Basic network scan")
		o.Hosts[1].Vulns = append(o.Hosts[1].Vulns, scmock.Vuln{PluginID: "21745", Name: "Authentication Failure - Local Checks Not Run"})
		o.Hosts[2].ScanInfo = infoText("no", "Basic network scan") // answers, no finding at all
		atTestNow(o)
	}, nil)
	db := checks["db01.corp.example"]
	if len(db) != 1 {
		t.Fatalf("checks %v", checks)
	}
	c := db[0]
	if c["credentialed"] != "yes" || c["completed"] != true || c["alive"] != true || c["feed_version"] != "202611200000" ||
		c["checked_at"] != testNow.UTC().Format("2006-01-02T15:04:05Z07:00") || c["scan_result_id"] != res.Metadata["scan_result_id"] {
		t.Fatalf("check %v", c)
	}
	if !slices.Equal(c["open_ports"].([]string), []string{"443/tcp"}) || c["found_complete"] != true {
		t.Fatalf("ports %v", c)
	}
	// The complete listing: the weakness, and the information rows below
	// min_severity.
	if !slices.Equal(c["found"].([]string), []string{"11219:443/tcp", "150000:443/tcp", "19506:0/tcp"}) {
		t.Fatalf("found %v", c["found"])
	}
	if !slices.Equal(c["policy_families"].([]string), []string{"Windows"}) || !slices.Equal(c["policy_plugins"].([]string), []string{"150000"}) ||
		c["policy_complete"] != true {
		t.Fatalf("policy %v", c)
	}
	if got := checks["10.30.0.2"][0]["credentialed"]; got != "failed" {
		t.Fatalf("a failed login reads %v", got)
	}
	if got := checks["10.30.0.3"]; len(got) != 1 || got[0]["credentialed"] != "no" {
		t.Fatalf("a host without findings has no check: %v", got)
	}
	if res.Metadata["host_checks"] != 3 {
		t.Fatalf("metadata %v", res.Metadata)
	}
}

// Without the platform's request nothing changes for it.
func TestHostChecks_OnlyWhenAsked(t *testing.T) {
	checks, res, _ := scanWithChecks(t, func(o *scmock.Options) {
		o.Hosts[0].ScanInfo = infoText("yes", "x")
		atTestNow(o)
	}, func(p map[string]any) { delete(p, "host_checks") })
	if len(checks) != 0 || res.Metadata["host_checks"] != nil {
		t.Fatalf("checks %v metadata %v", checks, res.Metadata)
	}
}

// What is not known is never claimed.
func TestHostChecks_UnknownStaysUnknown(t *testing.T) {
	base := func(o *scmock.Options) {
		o.Hosts[0].ScanInfo = infoText("yes", "Basic network scan")
		atTestNow(o)
	}
	for name, tc := range map[string]struct {
		opts func(*scmock.Options)
		want func(c map[string]any) bool
	}{
		"the policy cannot be read": {func(o *scmock.Options) {
			o.Fault = func(_ int, r *http.Request) *scmock.Fault {
				if strings.HasPrefix(r.URL.Path, "/rest/policy/") {
					return &scmock.Fault{Status: 403, Code: 143, Msg: "no"}
				}
				return nil
			}
		}, func(c map[string]any) bool { return c["policy_complete"] == false && c["policy_families"] == nil }},
		"the policy was edited after the scan": {func(o *scmock.Options) {
			p := windowsPolicy
			p.ModifiedTime = testNow.Unix() + 60
			o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: p}
		}, func(c map[string]any) bool { return c["policy_families"] == nil }},
		"a family without a state": {func(o *scmock.Options) {
			o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: {Families: []scmock.PolicyFamily{{Name: "Windows"}}}}
		}, func(c map[string]any) bool {
			return c["policy_complete"] == false && len(c["policy_families"].([]string)) == 0
		}},
		"no word on credentials": {func(o *scmock.Options) {
			o.Hosts[0].ScanInfo = "<plugin_output>Plugin feed version : 202611200000\n</plugin_output>"
		}, func(c map[string]any) bool { return c["credentialed"] == "unknown" }},
		"a feed version that is no date": {func(o *scmock.Options) {
			o.Hosts[0].ScanInfo = "Plugin feed version : latest\nCredentialed checks : yes"
		}, func(c map[string]any) bool { return c["feed_version"] == nil }},
	} {
		t.Run(name, func(t *testing.T) {
			checks, _, _ := scanWithChecks(t, func(o *scmock.Options) { base(o); tc.opts(o) }, nil)
			if db := checks["db01.corp.example"]; len(db) != 1 || !tc.want(db[0]) {
				t.Fatalf("check %v", db)
			}
		})
	}
}

// The record budget cannot fail a scan whose results are already reported.
func TestHostChecks_FailureKeepsTheScan(t *testing.T) {
	calls := 0
	checks, res, p := scanWithChecks(t, func(o *scmock.Options) {
		o.Hosts[0].ScanInfo = infoText("yes", "Basic network scan")
		atTestNow(o)
		o.Fault = func(_ int, r *http.Request) *scmock.Fault {
			if r.URL.Path == "/rest/analysis" {
				if calls++; calls == 3 { // findings, hosts, then the information rows
					return &scmock.Fault{Status: 500, Code: 1, Msg: "busy"}
				}
			}
			return nil
		}
	}, nil)
	findings := 0
	for _, r := range p.reports {
		findings += len(r.Findings)
	}
	if findings != 2 || len(checks) != 0 || res.Metadata["host_check_warnings"] == nil {
		t.Fatalf("findings %d checks %v metadata %v", findings, checks, res.Metadata)
	}
}

// A sync reads evidence only for the machines its mitigated rows name.
func TestHostChecks_OfASync(t *testing.T) {
	es := newUseCaseEstate(t, func(o *scmock.Options) {
		o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: {ModifiedTime: ucNow - 90*ucDay, Families: windowsPolicy.Families}}
		h := &o.Hosts[0]
		h.UUID, h.LastSeen, h.ScanInfo = "aaaa-10", ucNow-ucDay, infoText("yes", "Basic network scan")
		h.Vulns = append(h.Vulns,
			scmock.Vuln{PluginID: "11219", Port: 443, Protocol: "TCP", LastSeen: ucNow - ucDay},
			scmock.Vuln{PluginID: "11219", Port: 8080, Protocol: "TCP", LastSeen: ucNow - 20*ucDay}, // an older scan saw it
			scmock.Vuln{PluginID: "21745", LastSeen: ucNow - 20*ucDay})                              // an older scan's login problem
		o.Hosts[2].ScanInfo = infoText("yes", "Basic network scan")
	}, func(in *Instance) { in.Limits.PageSize = 50 })
	pay := ucPayload(ModeIncremental, func(p map[string]any) {
		p["include"] = []string{"hosts", "vulns", "mitigated", "host_checks"}
	})
	res, err := es.sync().Execute(context.Background(), syncCmd(t, pay))
	if err != nil {
		t.Fatal(err)
	}
	checks := checksOf(es.pusher.reports)
	if len(checks) != 1 || len(checks["web01.example.com"]) != 1 {
		t.Fatalf("checks %v, want only the machine with a mitigated row", checks)
	}
	c := checks["web01.example.com"][0]
	if c["credentialed"] != "yes" || !slices.Equal(c["open_ports"].([]string), []string{"443/tcp"}) || c["found_complete"] != false ||
		c["policy_complete"] != true || c["scan_result_id"] != nil {
		t.Fatalf("check %v", c)
	}
	// The evidence rows are no findings and no sightings.
	for _, r := range es.pusher.reports {
		for _, f := range r.Findings {
			if f.RuleID == "19506" || f.RuleID == "11219" || f.RuleID == "21745" {
				t.Fatalf("evidence row reported as a finding: %+v", f)
			}
		}
	}
	if res.Metadata["host_checks"] != 1 || !slices.Contains(res.Metadata["features"].([]string), IncludeHostChecks) {
		t.Fatalf("metadata %v", res.Metadata)
	}
	if fp, _ := res.Metadata["instance_fingerprint"].(string); !strings.HasPrefix(fp, "spki-sha256:") {
		t.Fatalf("fingerprint %q", fp)
	}
}

// Two policies of one name: which one ran is not known.
func TestHostChecks_SyncPolicyNameMustBeUnique(t *testing.T) {
	es := newUseCaseEstate(t, func(o *scmock.Options) {
		o.Policies = append(o.Policies, scmock.Named{ID: 1000004, Name: "Basic network scan"})
		o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: {ModifiedTime: 1, Families: windowsPolicy.Families}}
		o.Hosts[0].LastSeen, o.Hosts[0].ScanInfo = ucNow-ucDay, infoText("yes", "Basic network scan")
	}, func(in *Instance) { in.Limits.PageSize = 50 })
	pay := ucPayload(ModeIncremental, func(p map[string]any) { p["include"] = []string{"mitigated", "host_checks"} })
	if _, err := es.sync().Execute(context.Background(), syncCmd(t, pay)); err != nil {
		t.Fatal(err)
	}
	c := checksOf(es.pusher.reports)["web01.example.com"]
	if len(c) != 1 || c[0]["policy_families"] != nil {
		t.Fatalf("check %v", c)
	}
}

// A login problem close to the scan information row counts, even when its
// time is not exactly the same.
func TestMachineEvidence_DoubtIsNotAWorkingLogin(t *testing.T) {
	mp := &mapper{now: testNow}
	seen := testNow.Unix() - 3600
	m := &machineEvidence{info: &scanInfo{credentialed: credentialedYes}, seen: seen, found: map[string]bool{},
		rows: []evidenceRow{{plugin: "104410", port: "0/tcp", seen: seen - 1800}, {plugin: "11219", port: "22/tcp", seen: seen - 1800}}}
	c := m.check(mp, "", nil, false)
	if c["credentialed"] != credentialedFailed || len(c["open_ports"].([]string)) != 0 {
		t.Fatalf("check %v", c)
	}
	if (&machineEvidence{}).check(mp, "", nil, true) != nil {
		t.Fatal("a machine without a finished scan has a check")
	}
}

func TestPolicyThatRan(t *testing.T) {
	pol := &policyFacts{id: "7", name: "Servers", modified: 100}
	at := func(seen int64, policy string) *machineEvidence {
		return &machineEvidence{seen: seen, info: &scanInfo{policy: policy}}
	}
	for name, tc := range map[string]struct {
		m          *machineEvidence
		reimported bool
		want       bool
	}{
		"this command's scan":                      {at(200, ""), false, true},
		"edited after the scan":                    {at(50, "Servers"), false, false},
		"an imported result that names the policy": {at(200, "Servers"), true, true},
		"an imported result that names another":    {at(200, "Discovery"), true, false},
		"an imported result that names none":       {at(200, ""), true, false},
		"no scan information":                      {&machineEvidence{seen: 200}, false, false},
	} {
		if got := policyThatRan(pol, tc.m, tc.reimported) != nil; got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A sync reads the policy as it is now: without an edit time it cannot tell
// whether that is what ran.
func TestHostChecks_SyncNeedsThePolicysEditTime(t *testing.T) {
	es := newUseCaseEstate(t, func(o *scmock.Options) {
		o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: {Families: windowsPolicy.Families}}
		o.Hosts[0].LastSeen, o.Hosts[0].ScanInfo = ucNow-ucDay, infoText("yes", "Basic network scan")
	}, func(in *Instance) { in.Limits.PageSize = 50 })
	pay := ucPayload(ModeIncremental, func(p map[string]any) { p["include"] = []string{"mitigated", "host_checks"} })
	if _, err := es.sync().Execute(context.Background(), syncCmd(t, pay)); err != nil {
		t.Fatal(err)
	}
	if c := checksOf(es.pusher.reports)["web01.example.com"]; len(c) != 1 || c[0]["policy_families"] != nil {
		t.Fatalf("check %v", c)
	}
}
