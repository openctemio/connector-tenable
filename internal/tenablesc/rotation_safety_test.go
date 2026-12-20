package tenablesc

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/connector-tenable/internal/tenablesc/scmock"
)

// Licence rotation by purge: success is the addresses leaving the rotation
// repository (the licence count may refresh later; the licence guard keeps
// the licence from being exceeded), and a "fixed" row from the rotation
// repository is never reported. Documentation addresses only.

// docEstate is a purge estate on documentation addresses: rotation
// repository 5, another team's repository 7.
func docEstate(t *testing.T, licensed int, opts func(*scmock.Options)) (*scmock.Server, *ScanExecutor) {
	t.Helper()
	vuln := func(id string) scmock.Vuln {
		return scmock.Vuln{PluginID: id, Name: "Plugin " + id, Severity: 3, Port: 443, Protocol: "TCP", CVE: "CVE-2024-0001"}
	}
	return purgeEstate(t, licensed, func(o *scmock.Options) {
		o.Hosts = []scmock.Host{
			{IP: "192.0.2.1", Alive: true, Vulns: []scmock.Vuln{vuln("150000")}},
			{IP: "192.0.2.2", Alive: true, Vulns: []scmock.Vuln{vuln("150001")}},
			{IP: "192.0.2.9", Alive: true, Vulns: []scmock.Vuln{vuln("150002")}},
			{IP: "192.0.2.10", Alive: true, Vulns: []scmock.Vuln{vuln("150003")}},
			{IP: "198.51.100.7", Alive: true, Vulns: []scmock.Vuln{{PluginID: "150004", Name: "Fixed elsewhere", Severity: 3,
				Mitigated: true, LastMitigated: time.Now().Add(-time.Hour).Unix()}}},
		}
		o.RepositoryRanges = map[int]string{5: "192.0.2.0/24", 7: "198.51.100.0/24"}
		o.Seed = map[int][]string{7: {"198.51.100.7"}}
		if opts != nil {
			opts(o)
		}
	})
}

func TestPurge_SucceedsWhenTheLicenceCountRefreshesLater(t *testing.T) {
	// Tenable.sc keeps reporting the old count after the purge.
	mock, e := docEstate(t, 10, func(o *scmock.Options) { o.LicenceRefreshReads = -1 })
	if _, err := run(t, e, "cmd-p1", purgePayload("1", "", nil, "192.0.2.0/30")); err != nil {
		t.Fatal(err)
	}
	md, err := run(t, e, "cmd-p2", purgePayload("2", "cmd-p1", []string{"192.0.2.0/30"}, "192.0.2.8/30"))
	if err != nil {
		t.Fatalf("a purge whose addresses are gone must not fail on a lagging count: %v", err)
	}
	if mock.RepositoryHolds(5, "192.0.2.1") || !mock.RepositoryHolds(5, "192.0.2.9") {
		t.Fatal("purge or next batch did not happen")
	}
	if md["purged_addresses"] != 2 || md["purged_repository_name"] != "openctem-rot-p" || md["purged_repository_id"] != "5" ||
		md["licence_count_pending"] != true || md["rotation_repository_id"] != "5" { //nolint:misspell // wire key
		t.Fatalf("metadata %v", md)
	}
}

func TestPurge_LaggingCountStillNeverExceedsTheLicence(t *testing.T) {
	// 3 licensed: after the purge the count still reads 3, so the guard
	// refuses the next batch (retried later); nothing is launched.
	mock, e := docEstate(t, 3, func(o *scmock.Options) { o.LicenceRefreshReads = -1 })
	if _, err := run(t, e, "cmd-p1", purgePayload("1", "", nil, "192.0.2.0/30")); err != nil {
		t.Fatal(err)
	}
	_, err := run(t, e, "cmd-p2", purgePayload("2", "cmd-p1", []string{"192.0.2.0/30"}, "192.0.2.8/30"))
	if !errors.Is(err, ErrLicenceCapacity) || errors.Is(err, ErrPurgeUnverified) {
		t.Fatalf("want a licence capacity refusal, got %v", err)
	}
	if !strings.Contains(err.Error(), `after purging 2 address(es) of the previous batch from "openctem-rot-p"`) {
		t.Fatalf("the removal is not reported for the audit: %v", err)
	}
	if strings.Contains(err.Error(), "192.0.2.") {
		t.Fatalf("the error names addresses: %v", err)
	}
	if mock.RepositoryHolds(5, "192.0.2.9") {
		t.Fatal("launched past the licence guard")
	}
}

func TestPurge_RefreshAfterAFewReads(t *testing.T) {
	// The count refreshes after two reads: the purge succeeds either way.
	_, e := docEstate(t, 10, func(o *scmock.Options) { o.LicenceRefreshReads = 2 })
	if _, err := run(t, e, "cmd-p1", purgePayload("1", "", nil, "192.0.2.0/30")); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, e, "cmd-p2", purgePayload("2", "cmd-p1", []string{"192.0.2.0/30"}, "192.0.2.8/30")); err != nil {
		t.Fatal(err)
	}
}

func TestPurge_UnverifiedWhenTheImportFails(t *testing.T) {
	mock, e := docEstate(t, 10, func(o *scmock.Options) {
		o.Fault = func(_ int, r *http.Request) *scmock.Fault {
			if strings.HasSuffix(r.URL.Path, "/scanResult/import") {
				return &scmock.Fault{Status: 500, Code: 500, Msg: "import failed"}
			}
			return nil
		}
	})
	if _, err := run(t, e, "cmd-p1", purgePayload("1", "", nil, "192.0.2.0/30")); err != nil {
		t.Fatal(err)
	}
	_, err := run(t, e, "cmd-p2", purgePayload("2", "cmd-p1", []string{"192.0.2.0/30"}, "192.0.2.8/30"))
	if !errors.Is(err, ErrPurgeUnverified) {
		t.Fatalf("err %v", err)
	}
	if !mock.RepositoryHolds(5, "192.0.2.1") || mock.RepositoryHolds(5, "192.0.2.9") {
		t.Fatal("scanned after an unverified purge")
	}
}

// rotationSync runs a full sync over repositories 5 and 7 and returns the
// pushed findings by state.
func rotationSync(t *testing.T, e *ScanExecutor) (mitigated []ctis.Finding, md map[string]any) {
	t.Helper()
	inst := e.Config.Instances[0]
	inst.Allow.Repositories = []int{5, 7}
	p := &fakePusher{}
	s := NewSyncExecutor(&Config{Instances: []*Instance{inst}}, p)
	s.now = func() time.Time { return testNow }
	s.newClient = func(in *Instance) (*Client, error) { return newClient(in, testClientOptions(nil)) }
	res, err := s.Execute(context.Background(), syncCmd(t, platformPayload(ModeFull)))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.reports {
		for _, f := range r.Findings {
			if f.Status == ctis.FindingStatusResolved {
				mitigated = append(mitigated, f)
			}
		}
	}
	return mitigated, res.Metadata
}

func TestSync_NeverReportsFixedRowsFromTheRotationRepository(t *testing.T) {
	estate := func(t *testing.T, failRepositoryList *bool) (*scmock.Server, *ScanExecutor) {
		mock, e := docEstate(t, 10, func(o *scmock.Options) {
			o.PurgeAsFixed = true
			o.Fault = func(_ int, r *http.Request) *scmock.Fault {
				if failRepositoryList != nil && *failRepositoryList && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repository") {
					return &scmock.Fault{Status: 503, Code: 503, Msg: "unavailable"}
				}
				return nil
			}
		})
		if _, err := run(t, e, "cmd-p1", purgePayload("1", "", nil, "192.0.2.0/30")); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, e, "cmd-p2", purgePayload("2", "cmd-p1", []string{"192.0.2.0/30"}, "192.0.2.8/30")); err != nil {
			t.Fatal(err)
		}
		return mock, e
	}

	t.Run("rotating instance", func(t *testing.T) {
		_, e := estate(t, nil)
		mitigated, md := rotationSync(t, e)
		if len(mitigated) != 1 || mitigated[0].Properties["tenable_repository_id"] != "7" {
			t.Fatalf("only the other repository's fix is reported, got %d: %+v", len(mitigated), mitigated)
		}
		skipped, _ := md["skipped"].(map[string]int)
		if skipped["rotation_mitigated_repositories"] != 1 {
			t.Fatalf("skipped %v", md["skipped"])
		}
	})

	t.Run("the mock does list them as fixed", func(t *testing.T) {
		// Control: the same estate read by an instance with no rotation
		// configured sees the purged hosts' results as fixed.
		_, e := estate(t, nil)
		e.Config.Instances[0].Purge = nil
		mitigated, _ := rotationSync(t, e)
		if len(mitigated) != 3 {
			t.Fatalf("control: want the two purged hosts' rows plus the other fix, got %d", len(mitigated))
		}
	})

	t.Run("rotation repositories unreadable: nothing mitigated is reported", func(t *testing.T) {
		fail := false
		_, e := estate(t, &fail)
		fail = true
		mitigated, md := rotationSync(t, e)
		if len(mitigated) != 0 {
			t.Fatalf("fail closed: %d mitigated rows reported", len(mitigated))
		}
		if w, _ := md["warnings"].([]string); len(w) != 1 {
			t.Fatalf("warnings %v", md["warnings"])
		}
	})
}

func TestSync_DropsFixedRowsCarryingTheRotationName(t *testing.T) {
	r := &syncRun{rotationRepoNames: map[string]bool{"openctem-rot-p": true}, rotationRepoIDs: map[string]bool{"5": true}}
	for name, c := range map[string]struct {
		row  vulnRow
		want bool
	}{
		"by id":         {vulnRow{Repository: namedRef{ID: "5"}}, true},
		"by name":       {vulnRow{Repository: namedRef{ID: "99", Name: "openctem-rot-p"}}, true},
		"another repo":  {vulnRow{Repository: namedRef{ID: "7", Name: "Other team"}}, false},
		"no repository": {vulnRow{}, false},
	} {
		if got := r.fromRotation(&c.row); got != c.want {
			t.Errorf("%s: fromRotation = %v", name, got)
		}
	}
}
