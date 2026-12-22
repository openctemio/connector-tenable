package tenablesc

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/ctis"
)

// Host checks: what Tenable.sc's own information plugins say about one scan
// of one machine (did it finish, did the login work, which policy and plugin
// feed, which ports were open, what it reported). The platform closes a
// finding only on such a check of the same machine; a row that is missing,
// or that Tenable.sc calls mitigated, proves nothing alone.
//
// A check never claims more than the rows prove: what is not known is sent
// as unknown, and the finding then stays open.

// Host check wire names (platform schema v1).
const (
	hostCheckProperty   = "tenable_host_check"
	hostCheckVersion    = 1
	maxHostCheckEntries = 5000
	// maxHostChecksPerSync bounds the machines a sync re-reads evidence
	// for; the others stay open on the platform and are counted.
	maxHostChecksPerSync = 20000
	hostCheckIPsPerQuery = 100
	// maxHostCheckEntriesPerReport bounds the list entries of one report.
	maxHostCheckEntriesPerReport = 200000

	// credentialProblemWindow (seconds) is how much older than the scan
	// information row a login problem may be and still belong to its scan.
	credentialProblemWindow = 48 * 60 * 60

	credentialedYes     = "yes"
	credentialedNo      = "no"
	credentialedFailed  = "failed"
	credentialedUnknown = "unknown"
)

// Plugins that describe the scan of a host rather than a weakness.
const (
	pluginScanInfo = "19506" // Nessus Scan Information, written when the host's scan ends
	pluginNoCreds  = "110723"
)

// credentialProblemPlugins report that a login failed, was intermittent or
// had too little privilege, so local checks did not all run.
var credentialProblemPlugins = map[string]bool{
	"21745": true, "104410": true, "110385": true, "117885": true, "117886": true,
}

// openPortPlugins report one open port per row: the port scanners and
// service detection.
var openPortPlugins = map[string]bool{
	"10335": true, "11219": true, "14272": true, "14274": true, "34220": true, "34277": true, "22964": true,
}

// evidencePlugins are the plugins a sync reads for a machine's check.
func evidencePlugins() []string {
	out := []string{pluginScanInfo, pluginNoCreds}
	for _, m := range []map[string]bool{credentialProblemPlugins, openPortPlugins} {
		for id := range m {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// scanInfo is what plugin 19506 says.
type scanInfo struct {
	credentialed string
	feed         string
	policy       string
}

var feedVersionRE = regexp.MustCompile(`^[0-9]{12}$`)

// parseScanInfo reads the "Key : value" lines of plugin 19506's output.
func parseScanInfo(text string) scanInfo {
	in := scanInfo{credentialed: credentialedUnknown}
	for line := range strings.Lines(text) {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "credentialed checks":
			switch w := strings.ToLower(v); {
			case w == "yes", strings.HasPrefix(w, "yes,"), strings.HasPrefix(w, "yes "):
				in.credentialed = credentialedYes
			case w == "no", strings.HasPrefix(w, "no,"), strings.HasPrefix(w, "no "):
				in.credentialed = credentialedNo
			}
		case "plugin feed version":
			if feedVersionRE.MatchString(v) {
				in.feed = v
			}
		case "scan policy used":
			in.policy = sanitizeText(v, 255)
		}
	}
	return in
}

// evidenceRow is one information row, kept until the machine's scan
// information row says which scan is the newest.
type evidenceRow struct {
	plugin string
	port   string
	seen   int64
}

// machineEvidence collects the rows of one machine.
type machineEvidence struct {
	key  hostKey
	info *scanInfo
	seen int64 // of the scan information row
	rows []evidenceRow
	// found are all reported checks (a scan result only), overflow: more
	// than the list may hold.
	found    map[string]bool
	overflow bool
}

type hostEvidence struct {
	machines map[string]*machineEvidence
}

func newHostEvidence() *hostEvidence { return &hostEvidence{machines: map[string]*machineEvidence{}} }

func portKeyOf(row *vulnRow) string {
	port := int(row.Port)
	if port < 0 || port > 65535 {
		port = 0
	}
	proto := strings.ToLower(sanitizeIdentifier(row.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	return strconv.Itoa(port) + "/" + proto
}

// add records one open row of a machine. listed: the row belongs to a
// complete listing of the host's results (a scan result).
func (e *hostEvidence) add(h hostKey, row *vulnRow, listed bool) {
	if e == nil {
		return
	}
	plugin := sanitizeIdentifier(string(row.PluginID))
	if plugin == "" {
		return
	}
	id := h.repo + "|" + h.assetID + "|" + h.hostID
	m := e.machines[id]
	if m == nil {
		m = &machineEvidence{key: h, found: map[string]bool{}}
		e.machines[id] = m
	}
	port := portKeyOf(row)
	if listed {
		if len(m.found) < maxHostCheckEntries {
			m.found[plugin+":"+port] = true
		} else {
			m.overflow = true
		}
	}
	seen := int64(row.LastSeen)
	switch {
	case plugin == pluginScanInfo:
		// The newest scan of the machine is the one the check describes.
		if m.info == nil || seen > m.seen {
			in := parseScanInfo(row.PluginText)
			m.info, m.seen = &in, seen
		}
	case plugin == pluginNoCreds, credentialProblemPlugins[plugin], openPortPlugins[plugin]:
		if len(m.rows) < maxHostCheckEntries {
			m.rows = append(m.rows, evidenceRow{plugin: plugin, port: port, seen: seen})
		} else {
			m.overflow = true
		}
	}
}

// policyFacts are the checks one scan policy enables.
type policyFacts struct {
	id, name string
	families []string // enabled as a whole
	plugins  []string // enabled one by one
	complete bool
	modified int64
}

// check builds the machine's host check, or nil when the rows name no
// finished scan of it. scanRef is the scan result ("" for a sync); listed:
// the found list is the scan's complete listing.
func (m *machineEvidence) check(mp *mapper, scanRef string, pol *policyFacts, listed bool) map[string]any {
	if m.info == nil {
		return nil
	}
	at := mp.timestamp(flexInt(m.seen))
	if at == nil || at.After(mp.now.Add(time.Hour)) {
		return nil
	}
	cred := m.info.credentialed
	ports := map[string]bool{}
	for _, r := range m.rows {
		// A cumulative database keeps rows of older scans. A port counts as
		// open only when the scan the information row describes saw it; a
		// login problem counts unless it is clearly older, so a doubt never
		// reads as a working login.
		switch {
		case openPortPlugins[r.plugin]:
			if (listed || r.seen >= m.seen) && !strings.HasPrefix(r.port, "0/") {
				ports[r.port] = true
			}
		case !listed && r.seen < m.seen-credentialProblemWindow:
		case credentialProblemPlugins[r.plugin]:
			cred = credentialedFailed
		case r.plugin == pluginNoCreds && cred != credentialedFailed:
			cred = credentialedNo
		}
	}
	out := map[string]any{
		"v": hostCheckVersion, "checked_at": at.Format(time.RFC3339), "completed": true, "alive": true,
		"credentialed": cred, "open_ports": sortedKeys(ports), "found": []string{},
		"found_complete": listed && !m.overflow, "policy_complete": false,
	}
	if scanRef != "" {
		out["scan_result_id"] = scanRef
	}
	if m.info.feed != "" {
		out["feed_version"] = m.info.feed
	}
	if listed {
		out["found"] = sortedKeys(m.found)
	}
	if pol != nil {
		out["policy_id"] = pol.id
		out["policy_families"], out["policy_plugins"] = nonNil(pol.families), nonNil(pol.plugins)
		out["policy_complete"] = pol.complete
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// pushHostChecks reports every machine's check with its asset, in reports of
// their own: the machine may have no finding left to carry it.
func (r *syncRun) pushHostChecks(ev *hostEvidence, listed bool, policyOf func(*machineEvidence) *policyFacts) error {
	ids := make([]string, 0, len(ev.machines))
	for id := range ev.machines {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	entries := 0
	for _, id := range ids {
		m := ev.machines[id]
		pol := policyOf(m)
		c := m.check(r.mapper, r.job.scanResultID, pol, listed)
		if c == nil {
			r.counts.hostChecksMissing++
			continue
		}
		n := len(m.found) + len(m.rows)
		if pol != nil {
			n += len(pol.families) + len(pol.plugins)
		}
		// Two machines behind one address (two repositories) are two checks
		// of one asset reference: they go in two reports.
		_, queued := r.assets[m.key.assetID]
		if queued || len(r.assets) >= maxFindingsPerReport || (entries > 0 && entries+n > maxHostCheckEntriesPerReport) {
			if err := r.flush(); err != nil {
				return err
			}
			entries = 0
		}
		entries += n
		if r.assets == nil {
			r.assets = map[string]ctis.Asset{}
		}
		for _, a := range m.key.assets() {
			if a.ID == m.key.assetID {
				props := ctis.Properties{hostCheckProperty: c}
				for k, v := range a.Properties {
					props[k] = v
				}
				a.Properties = props
			}
			r.assets[a.ID] = a
		}
		if r.rels == nil {
			r.rels = map[string]ctis.Relationship{}
		}
		for _, rel := range m.key.relationships() {
			r.rels[string(rel.Type)+"|"+rel.FromRef+"|"+rel.ToRef] = rel
		}
		r.counts.hostChecks++
	}
	return r.flush()
}

// evidenceUnavailable notes that host checks could not be read. The results
// are already reported; without checks the platform closes nothing.
func (r *syncRun) evidenceUnavailable(what string, err error) error {
	if r.ctx.Err() != nil {
		return r.ctx.Err()
	}
	r.e.logf("tenable.sc %s: %s unavailable, no host checks from it: %v", r.job.inst.Name, what, err)
	r.evidenceWarnings = append(r.evidenceWarnings, what+": "+sanitizeText(err.Error(), 200))
	return nil
}

// scanHostChecks reads the rest of a scan result (rows below min_severity,
// which hold the information plugins) and reports a check per host.
func (r *syncRun) scanHostChecks(policyID int, reimported bool) error {
	if r.job.minSeverity > 0 {
		sev := make([]string, 0, r.job.minSeverity)
		for s := range r.job.minSeverity {
			sev = append(sev, strconv.Itoa(s))
		}
		q := r.resultQuery("vulndetails", false)
		q.Filters = []Filter{{FilterName: "severity", Operator: "=", Value: strings.Join(sev, ",")}}
		if err := r.evidenceQuery(repoQuery{Query: q, repo: r.resultRepo()}, true, nil); err != nil {
			return r.evidenceUnavailable("scan information", err)
		}
	}
	pol, err := r.client.PolicyFacts(r.ctx, strconv.Itoa(policyID))
	if err != nil {
		if err := r.evidenceUnavailable("scan policy", err); err != nil {
			return err
		}
	}
	return r.pushHostChecks(r.evidence, true, func(m *machineEvidence) *policyFacts {
		return policyThatRan(pol, m, reimported)
	})
}

// policyThatRan is pol when it is what this scan ran: not edited since and,
// for a result imported again (scanned by an earlier batch, maybe with
// another policy), named by the scan itself. Else nil: not known.
func policyThatRan(pol *policyFacts, m *machineEvidence, reimported bool) *policyFacts {
	switch {
	case pol == nil, m.info == nil, pol.modified > m.seen:
		return nil
	case reimported && (m.info.policy == "" || m.info.policy != pol.name):
		return nil
	}
	return pol
}

// syncHostChecks reads the information rows of the machines this sync's
// mitigated rows name, and reports a check per machine.
func (r *syncRun) syncHostChecks() error {
	ev := newHostEvidence()
	wanted := map[string]bool{}
	for _, p := range evidencePlugins() {
		wanted[p] = true
	}
	for _, repo := range r.job.repositories {
		id := strconv.Itoa(repo)
		ips := sortedKeys(r.mitigatedIPs[id])
		for chunk := range slices.Chunk(ips, hostCheckIPsPerQuery) {
			f := append(r.baseFilters(repo, false),
				Filter{FilterName: "ip", Operator: "=", Value: strings.Join(chunk, ",")},
				Filter{FilterName: "pluginID", Operator: "=", Value: strings.Join(evidencePlugins(), ",")})
			q := repoQuery{Query: Query{Tool: "vulndetails", DataSource: "cumulative", Filters: f, SortField: sortField, SortDir: sortDir}, repo: id}
			asked := map[string]bool{}
			for _, ip := range chunk {
				asked[ip] = true
			}
			r.evidenceInto = ev
			err := r.evidenceQuery(q, false, func(row *vulnRow) bool {
				return asked[normalizeIP(row.IP)] && wanted[sanitizeIdentifier(string(row.PluginID))]
			})
			r.evidenceInto = nil
			if err != nil {
				return r.evidenceUnavailable("scan information", err)
			}
		}
	}
	if len(ev.machines) == 0 {
		return nil
	}
	policies := map[string]*policyFacts{}
	ids, err := r.client.policyIDsByName(r.ctx)
	if err != nil {
		if err := r.evidenceUnavailable("scan policies", err); err != nil {
			return err
		}
	}
	return r.pushHostChecks(ev, false, func(m *machineEvidence) *policyFacts {
		if m.info == nil || m.info.policy == "" {
			return nil
		}
		pol, done := policies[m.info.policy]
		if !done {
			if id := ids[m.info.policy]; id != "" { // "" also when two policies share the name
				if pol, err = r.client.PolicyFacts(r.ctx, id); err != nil {
					_ = r.evidenceUnavailable("scan policy", err)
					pol = nil
				}
			}
			policies[m.info.policy] = pol
		}
		// The definition is read now: it says what ran only when it was not
		// edited since, which an unknown edit time does not show.
		if pol == nil || pol.modified == 0 || pol.modified > m.seen {
			return nil
		}
		return pol
	})
}

// evidenceQuery reads rows as evidence only: they become no finding and no
// sighting. keep, when set, drops the rows the query did not ask for
// (Tenable.sc does not validate filters).
func (r *syncRun) evidenceQuery(q repoQuery, listed bool, keep func(*vulnRow) bool) error {
	into := r.evidenceInto
	if into == nil {
		into = r.evidence
	}
	return r.pages(q.Query, func(raw []json.RawMessage) error {
		for _, b := range raw {
			var row vulnRow
			if err := json.Unmarshal(b, &row); err != nil {
				return fmt.Errorf("tenable.sc returned an unreadable row: %w", err)
			}
			if !r.rowAllowed(q, &row) || (keep != nil && !keep(&row)) {
				continue
			}
			if h, ok := r.mapper.host(&row); ok {
				into.add(h, &row, listed)
			}
		}
		return nil
	})
}

// noteMitigatedHost remembers the machine of a mitigated row: its check
// decides whether the platform may close the finding.
func (r *syncRun) noteMitigatedHost(h hostKey) {
	if !r.job.include[IncludeHostChecks] || h.ip == "" || h.repo == "" {
		return
	}
	set := r.mitigatedIPs[h.repo]
	if set[h.ip] {
		return
	}
	if r.mitigatedHosts >= maxHostChecksPerSync {
		r.counts.hostChecksSkipped++
		return
	}
	if set == nil {
		if r.mitigatedIPs == nil {
			r.mitigatedIPs = map[string]map[string]bool{}
		}
		set = map[string]bool{}
		r.mitigatedIPs[h.repo] = set
	}
	set[h.ip] = true
	r.mitigatedHosts++
}
