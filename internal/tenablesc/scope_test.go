package tenablesc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/ctis"

	"github.com/openctemio/connector-tenable/internal/tenablesc/scmock"
)

func scopeEstate(t *testing.T, opts func(*scmock.Options), instMod func(*Instance)) *ucEstate {
	t.Helper()
	return newUseCaseEstate(t, func(o *scmock.Options) {
		o.RepositoryRanges = map[int]string{5: "10.44.0.0/16,192.0.2.0/24", 7: "10.99.0.0/16"}
		o.ZoneRanges = map[int]string{2: "10.0.0.0/8", 3: "172.16.0.0/12"}
		o.ScanDefinitions = []scmock.ScanDefinition{
			{Named: scmock.Named{ID: 41, Name: "Weekly servers"}, IPList: "10.44.0.0/24, 10.44.1.5-10.44.1.9,app.example.com,web01.example.com[10.44.0.10]",
				AssetLists: []int{61, 62}, Policy: 1000003, Repository: 5, Zone: 2, RepeatRule: "FREQ=WEEKLY;INTERVAL=1"},
			{Named: scmock.Named{ID: 42, Name: "Other team weekly"}, IPList: "10.99.0.0/24", AssetLists: []int{63}, Policy: 1000003, Repository: 7, Zone: 3},
			{Named: scmock.Named{ID: 43, Name: "openctem-0b1c"}, IPList: "10.44.0.12", Repository: 5},
		}
		o.AssetLists = []scmock.AssetList{
			{Named: scmock.Named{ID: 61, Name: "Databases"}, Type: "static", DefinedIPs: "10.44.2.1\n10.44.2.2,2001:db8::/126"},
			{Named: scmock.Named{ID: 62, Name: "Linux hosts"}, Type: "dynamic", Rules: "Linux",
				Viewable: map[int]string{5: "10.44.0.10-10.44.0.12", 7: "10.99.0.7"}},
			{Named: scmock.Named{ID: 63, Name: "Secret project"}, Type: "static", DefinedIPs: "10.99.0.1"},
			{Named: scmock.Named{ID: 64, Name: "Not used by a scan"}, Type: "static", DefinedIPs: "10.44.9.9"},
		}
		if opts != nil {
			opts(o)
		}
	}, func(in *Instance) {
		in.Limits.PageSize = 50
		if instMod != nil {
			instMod(in)
		}
	})
}

// pullScope runs a sync that asks for the scope only.
func pullScope(t *testing.T, es *ucEstate) ([]scopePart, map[string]any) {
	t.Helper()
	res, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeFull, func(p map[string]any) { p["include"] = []string{"scope"} })))
	if err != nil {
		t.Fatal(err)
	}
	var parts []scopePart
	for _, r := range es.pusher.reports {
		v, ok := r.Extensions.Get(ctis.OpenCTEMNamespace, sourceScopeKey)
		if !ok {
			continue
		}
		if len(r.Assets)+len(r.Findings) != 0 {
			t.Fatal("a scope report carries results")
		}
		raw, _ := json.Marshal(v)
		var p scopePart
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, p)
	}
	md, _ := res.Metadata["scope"].(map[string]any)
	return parts, md
}

func objectsByKey(parts []scopePart) map[string]scopeObject {
	out := map[string]scopeObject{}
	for _, p := range parts {
		for _, o := range p.Objects {
			k := o.Kind + ":" + o.ID
			if prev, ok := out[k]; ok {
				prev.Ranges = append(prev.Ranges, o.Ranges...)
				prev.Names = append(prev.Names, o.Names...)
				o = prev
			}
			out[k] = o
		}
	}
	return out
}

func TestScope_ScansOfAllowedRepositoriesAndWhatTheyUse(t *testing.T) {
	es := scopeEstate(t, nil, nil)
	parts, md := pullScope(t, es)
	if len(parts) != 1 || parts[0].Part != 1 || parts[0].Parts != 1 || len(parts[0].Gaps) != 0 {
		t.Fatalf("parts %+v", parts)
	}
	got := objectsByKey(parts)
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"asset_list:61", "asset_list:62", "repository:5", "scan:41", "scan_zone:2"}) {
		t.Fatalf("objects %v", keys)
	}
	s := got["scan:41"]
	if !slices.Equal(s.Ranges, []string{"10.44.0.0/24", "10.44.1.5-10.44.1.9", "10.44.0.10"}) ||
		!slices.Equal(s.Names, []string{"app.example.com", "web01.example.com"}) ||
		!slices.Equal(s.AssetListIDs, []string{"61", "62"}) || s.PolicyID != "1000003" || s.RepositoryID != "5" || s.ZoneID != "2" ||
		!strings.Contains(s.Schedule, "FREQ=WEEKLY") || s.Incomplete {
		t.Fatalf("scan %+v", s)
	}
	if l := got["asset_list:61"]; !slices.Equal(l.Ranges, []string{"10.44.2.1", "10.44.2.2", "2001:db8::/126"}) || l.Type != "static" {
		t.Fatalf("static list %+v", l)
	}
	// A computed list is what it resolves to in the allowed repositories.
	if l := got["asset_list:62"]; !slices.Equal(l.Ranges, []string{"10.44.0.10-10.44.0.12"}) || !strings.Contains(l.Definition, "Linux") || l.Incomplete {
		t.Fatalf("dynamic list %+v", l)
	}
	raw, _ := json.Marshal(es.pusher.reports)
	for _, other := range []string{"10.99.", "Other team", "Secret project", "Not used", "openctem-0b1c", "172.16."} {
		if strings.Contains(string(raw), other) {
			t.Fatalf("a report names %q, which is not this organization's", other)
		}
	}
	if md["other_scans"] != 1 || md["extra_repositories"] != 1 || md["objects"] != 5 {
		t.Fatalf("metadata %v", md)
	}
}

// What the key cannot read is a gap, never an empty list, and never fails
// the sync.
func TestScope_WhatTheKeyCannotRead(t *testing.T) {
	deny := func(path string, status int) func(*scmock.Options) {
		return func(o *scmock.Options) {
			o.Fault = func(_ int, r *http.Request) *scmock.Fault {
				if strings.HasPrefix(r.URL.Path, path) {
					return &scmock.Fault{Status: status, Code: 143, Msg: "not for this user"}
				}
				return nil
			}
		}
	}
	for name, tc := range map[string]struct {
		opts   func(*scmock.Options)
		kind   string
		reason string
	}{
		"zones refused":         {deny("/rest/zone", 403), kindZone, gapForbidden},
		"scans refused":         {deny("/rest/scan", 403), kindScan, gapForbidden},
		"an asset list refused": {deny("/rest/asset/62", 403), kindAssetList, gapForbidden},
		"repositories failing":  {deny("/rest/repository", 500), kindRepository, gapFailed},
		"a used zone not shown": {func(o *scmock.Options) { o.Zones = o.Zones[1:] }, kindZone, gapForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			parts, _ := pullScope(t, scopeEstate(t, tc.opts, nil))
			if len(parts) == 0 {
				t.Fatal("no part: the gap is not reported")
			}
			if !slices.ContainsFunc(parts[0].Gaps, func(g scopeGap) bool { return g.Kind == tc.kind && g.Reason == tc.reason }) {
				t.Fatalf("gaps %+v", parts[0].Gaps)
			}
		})
	}
}

func TestScope_TheOwnerCanTurnItOff(t *testing.T) {
	es := scopeEstate(t, nil, func(in *Instance) { in.Allow.NoScope = true })
	parts, md := pullScope(t, es)
	if len(parts) != 0 || md["off"] != true {
		t.Fatalf("parts %v metadata %v", parts, md)
	}
	off := false
	a, err := buildAllow(fileAllow{Operations: []string{"sync"}, Repositories: []int{5}, ReadScope: &off})
	if err != nil || !a.NoScope {
		t.Fatalf("read_scope: false: %+v %v", a, err)
	}
	if a, _ := buildAllow(fileAllow{Operations: []string{"sync"}, Repositories: []int{5}}); a.NoScope {
		t.Fatal("the scope is off by default")
	}
}

func TestParseTargets(t *testing.T) {
	ranges, names, bad := parseTargets("10.0.0.7/24,10.0.0.0/24 ; 192.0.2.9-192.0.2.1\n*.example.com\tHOST.example.com. everything_else 1.2.3 ::ffff:10.0.0.1")
	if !slices.Equal(ranges, []string{"10.0.0.0/24", "10.0.0.1"}) || !slices.Equal(names, []string{"host.example.com"}) || bad != 4 {
		t.Fatalf("ranges %v names %v bad %d", ranges, names, bad)
	}
	// A long list of addresses is written as its merged ranges.
	var b strings.Builder
	for i := range 600 {
		fmt.Fprintf(&b, "10.1.%d.%d\n", i/256, i%256)
	}
	b.WriteString("10.9.0.1 2001:db8::1 255.255.255.255")
	ranges, _, bad = parseTargets(b.String())
	if bad != 0 || !slices.Equal(ranges, []string{"10.1.0.0-10.1.2.87", "10.9.0.1", "255.255.255.255", "2001:db8::1"}) {
		t.Fatalf("merged %v bad %d", ranges, bad)
	}
}

// Every part fits a report extension and nothing is lost between parts.
func TestSplitScope(t *testing.T) {
	var ranges, names []string
	for i := range 4000 {
		ranges = append(ranges, fmt.Sprintf("10.%d.%d.0/30", i/250, i%250))
		names = append(names, fmt.Sprintf("host-%d.a-rather-long-zone-name.internal.example.com", i))
	}
	objs := []scopeObject{{Kind: kindScan, ID: "1", Name: "first"},
		{Kind: kindAssetList, ID: "2", Name: "big", Type: "static", Ranges: ranges, Names: names, Definition: strings.Repeat("x", 4096), Incomplete: true},
		{Kind: kindScan, ID: "3", Names: []string{"a.example.com"}}}
	parts, err := splitScope(objs, []scopeGap{{Kind: kindZone, Reason: gapForbidden}})
	if err != nil || len(parts) < 3 {
		t.Fatalf("%d parts, %v", len(parts), err)
	}
	for i, p := range parts {
		r := &ctis.Report{}
		attachScope(r, &p)
		raw, _ := json.Marshal(r.Extensions)
		if len(raw) > 60<<10 || p.Part != i+1 || p.Parts != len(parts) {
			t.Fatalf("part %d of %d is %d bytes", p.Part, p.Parts, len(raw))
		}
		for _, o := range p.Objects {
			if o.ID == "2" && !o.Incomplete {
				t.Fatal("a continued piece forgot that the object is incomplete")
			}
		}
	}
	got := objectsByKey(parts)
	if !slices.Equal(got["asset_list:2"].Ranges, ranges) || !slices.Equal(got["asset_list:2"].Names, names) || len(got) != 3 {
		t.Fatal("entries were lost between parts")
	}
	if parts, _ := splitScope(nil, nil); len(parts) != 1 {
		t.Fatal("an empty scope is still a scope: one part")
	}
}

func TestScopeBuilder_CapsAreSaid(t *testing.T) {
	b := &scopeBuilder{ranges: maxScopeRanges - 1}
	b.add(scopeObject{Kind: kindScan, ID: "1", Ranges: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}})
	if o := b.objects[0]; len(o.Ranges) != 1 || !o.Incomplete || len(b.gaps) != 1 || b.gaps[0].Count != 2 || b.gaps[0].Reason != gapTruncated {
		t.Fatalf("%+v %+v", b.objects, b.gaps)
	}
}

// A computed list whose addresses Tenable.sc does not tell is unknown, not
// empty.
func TestScope_UnresolvedListIsIncomplete(t *testing.T) {
	parts, _ := pullScope(t, scopeEstate(t, func(o *scmock.Options) { o.AssetLists[1].Viewable = nil }, nil))
	if l := objectsByKey(parts)["asset_list:62"]; !l.Incomplete || len(l.Ranges) != 0 {
		t.Fatalf("list %+v", l)
	}
}

// The connector's own output for the platform's integration test (openctem
// server/tests/integration/testdata/tenablesc/connector_evidence_reports.json):
// "sync" is an incremental sync with host checks and the configured scope,
// "rescan" a scan that found nothing left on web01.
func TestEvidence_PlatformGolden(t *testing.T) {
	es := scopeEstate(t, func(o *scmock.Options) {
		o.PolicyDetails = map[int]scmock.PolicyDetail{1000003: {ModifiedTime: ucNow - 90*ucDay,
			Families: []scmock.PolicyFamily{{Name: "Web Servers", State: "enabled"}, {Name: "General", State: "enabled"}}}}
		h := &o.Hosts[0]
		h.UUID, h.LastSeen, h.ScanInfo = "aaaa-10", ucNow-ucDay, infoText("yes", "Basic network scan")
		h.Vulns = []scmock.Vuln{h.Vulns[1], {PluginID: "11219", Port: 443, Protocol: "TCP", LastSeen: ucNow - ucDay}}
		o.Hosts = o.Hosts[:2]
		o.Seed = map[int][]string{5: {"10.44.0.10", "10.44.0.11"}}
	}, nil)
	out := map[string][]*ctis.Report{}
	if _, err := es.sync().Execute(context.Background(), syncCmd(t, ucPayload(ModeIncremental, func(p map[string]any) {
		p["include"] = []string{"hosts", "vulns", "mitigated", "plugins", "host_checks", "scope"}
	}))); err != nil {
		t.Fatal(err)
	}
	out["sync"], es.pusher.reports = es.pusher.reports, nil
	scan := NewScanExecutor(&Config{Instances: []*Instance{es.inst}}, es.pusher, nil)
	scan.now = func() time.Time { return testNow }
	scan.newClient = func(in *Instance) (*Client, error) { return newClient(in, testClientOptions(nil)) }
	scan.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	pay := mockPayload("1", "10.44.0.10")
	pay["host_checks"] = true
	if _, err := scan.Execute(context.Background(), scanCmd(t, pay)); err != nil {
		t.Fatal(err)
	}
	out["rescan"] = es.pusher.reports
	for _, reports := range out {
		for _, r := range reports {
			r.Metadata.GeneratedAt = testNow
		}
	}
	got, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "tenablesc", "evidence_reports.json")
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
		t.Fatalf("evidence reports changed; run go test -update and copy the file to the platform's testdata:\n%s", got)
	}
}
