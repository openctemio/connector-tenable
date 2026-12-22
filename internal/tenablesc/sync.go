package tenablesc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"
)

// CommandTypeSync is the platform command that runs a pull.
const CommandTypeSync = "connector_sync"

// Sync modes and include kinds (the platform's command payload).
const (
	ModeIncremental = "incremental"
	ModeFull        = "full"

	IncludeHosts     = "hosts"
	IncludeVulns     = "vulns"
	IncludeMitigated = "mitigated"
	IncludePlugins   = "plugins"
	// IncludeHostChecks and IncludeScope came with v0.4.0. A platform asks
	// for them only after this connector named them in a sync result
	// ("features"): older ones refuse an include they do not know.
	IncludeHostChecks = "host_checks"
	IncludeScope      = "scope"
)

// features are the optional includes this connector knows.
var features = []string{IncludeHostChecks, IncludeScope}

const (
	maxPayloadBytes          = 64 << 10
	maxFindingsPerReport     = 2000
	defaultFullMitigatedDays = 30
	maxWindowDays            = 365
	defaultMinSeverity       = 1
	maxPluginLookups         = 5000
	sortField                = "pluginID"
	sortDir                  = "ASC"
)

// ErrRefused marks a command the connector will not run (the platform asked
// for something the sensor owner did not allow, or sent a bad payload).
var ErrRefused = errors.New("tenable.sc connector refused the job")

// Pusher sends a report to the platform. The sensor passes its API client.
type Pusher interface {
	PushFindings(ctx context.Context, report *ctis.Report) (*core.PushResult, error)
}

// SyncPayload is the connector_sync command payload.
type SyncPayload struct {
	Scanner           string   `json:"scanner"`
	Instance          string   `json:"instance"`
	IntegrationID     string   `json:"integration_id,omitempty"`
	Mode              string   `json:"mode,omitempty"`
	WindowDays        int      `json:"window_days,omitempty"`
	FullMitigatedDays int      `json:"full_mitigated_days,omitempty"`
	Include           []string `json:"include,omitempty"`
	MinSeverity       *int     `json:"min_severity,omitempty"`
	Repositories      []int    `json:"repositories,omitempty"`
	// Endpoint: a managed job (managed.go). Instance is then empty.
	Endpoint *EndpointPayload `json:"endpoint,omitempty"`
	// Secrets is the platform's secret list (sdk-go reads it).
	Secrets json.RawMessage `json:"secrets,omitempty"`
}

// SyncExecutor runs connector_sync commands.
type SyncExecutor struct {
	Config *Config
	Pusher Pusher
	// Logf, when set, receives progress lines (never keys).
	Logf func(format string, args ...any)

	now       func() time.Time
	newClient func(*Instance) (*Client, error)
	keys      keySource
}

// NewSyncExecutor returns the executor for cfg.
func NewSyncExecutor(cfg *Config, p Pusher) *SyncExecutor {
	return &SyncExecutor{Config: cfg, Pusher: p}
}

type syncJob struct {
	inst         *Instance
	mode         string
	windowDays   int
	mitDays      int
	include      map[string]bool
	minSeverity  int
	repositories []int
	// scanResultID, when set, reads one scan result (connector_scan)
	// instead of the cumulative and mitigated databases.
	scanResultID string
	// coverage is the reports' coverage_type; "" is incremental.
	coverage string
}

// Execute runs one sync.
func (e *SyncExecutor) Execute(ctx context.Context, cmd *core.Command) (*core.CommandExecutionResult, error) {
	start := e.clock()
	if cmd == nil || cmd.Type != CommandTypeSync {
		return nil, fmt.Errorf("%w: not a %s command", ErrRefused, CommandTypeSync)
	}
	job, err := e.admit(cmd.Payload)
	if err != nil {
		return nil, err
	}
	if job.inst, err = withKeys(ctx, job.inst, "sync", e.keys); err != nil {
		return nil, err
	}
	newClient := e.newClient
	if newClient == nil {
		newClient = NewClient
	}
	client, err := newClient(job.inst)
	if err != nil {
		return nil, err
	}
	run := &syncRun{
		e: e, job: job, client: client, cmdID: cmd.ID,
		ctx:     core.WithCommandID(ctx, cmd.ID),
		mapper:  &mapper{now: start, plugins: map[string]*plugin{}},
		emitted: map[string]bool{},
		ipSeen:  map[string]*hostSeen{},
	}
	if err := run.execute(); err != nil {
		return nil, fmt.Errorf("tenable.sc sync of %q: %w", job.inst.Name, err)
	}
	dur := e.clock().Sub(start)
	return &core.CommandExecutionResult{
		DurationMs:    dur.Milliseconds(),
		FindingsCount: run.counts.open + run.counts.mitigated,
		Metadata:      run.metadata(dur),
	}, nil
}

func (e *SyncExecutor) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now().UTC()
}

func (e *SyncExecutor) logf(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
	}
}

// admit checks the payload against the connector config: the sensor owner's
// limits, which the platform cannot change.
func (e *SyncExecutor) admit(raw json.RawMessage) (*syncJob, error) {
	if len(raw) > maxPayloadBytes {
		return nil, fmt.Errorf("%w: payload larger than %d bytes", ErrRefused, maxPayloadBytes)
	}
	var p SyncPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrRefused, err)
	}
	if p.Scanner != ToolName {
		return nil, fmt.Errorf("%w: scanner must be %q", ErrRefused, ToolName)
	}
	inst, err := e.Config.jobInstance(p.Endpoint, p.Instance, p.IntegrationID, OperationSync)
	if err != nil {
		return nil, err
	}
	if !inst.Allow.Operations[OperationSync] {
		return nil, fmt.Errorf("%w: the sensor owner does not allow sync on instance %q", ErrRefused, inst.Name)
	}
	job := &syncJob{inst: inst, include: map[string]bool{}}
	switch p.Mode {
	case "", ModeIncremental:
		job.mode = ModeIncremental
		if p.WindowDays < 1 || p.WindowDays > maxWindowDays {
			return nil, fmt.Errorf("%w: window_days must be 1..%d for an incremental sync", ErrRefused, maxWindowDays)
		}
		job.windowDays = p.WindowDays
	case ModeFull:
		job.mode = ModeFull
	default:
		return nil, fmt.Errorf("%w: unknown mode %q", ErrRefused, sanitizeText(p.Mode, 32))
	}
	job.mitDays = defaultFullMitigatedDays
	if p.FullMitigatedDays != 0 {
		if p.FullMitigatedDays < 1 || p.FullMitigatedDays > maxWindowDays {
			return nil, fmt.Errorf("%w: full_mitigated_days must be 1..%d", ErrRefused, maxWindowDays)
		}
		job.mitDays = p.FullMitigatedDays
	}
	if len(p.Include) == 0 {
		p.Include = []string{IncludeHosts, IncludeVulns, IncludeMitigated, IncludePlugins}
	}
	for _, k := range p.Include {
		switch k {
		case IncludeHosts, IncludeVulns, IncludeMitigated, IncludePlugins, IncludeHostChecks, IncludeScope:
			job.include[k] = true
		default:
			return nil, fmt.Errorf("%w: unknown include %q", ErrRefused, sanitizeText(k, 32))
		}
	}
	job.minSeverity = defaultMinSeverity
	if p.MinSeverity != nil {
		if *p.MinSeverity < 0 || *p.MinSeverity > 4 {
			return nil, fmt.Errorf("%w: min_severity must be 0..4", ErrRefused)
		}
		job.minSeverity = *p.MinSeverity
	}
	if len(p.Repositories) == 0 {
		job.repositories = slices.Clone(inst.Allow.Repositories)
	} else {
		for _, id := range p.Repositories {
			if inst.Allow.AllowsRepository(id) && !slices.Contains(job.repositories, id) {
				job.repositories = append(job.repositories, id)
			}
		}
		if len(job.repositories) == 0 {
			return nil, fmt.Errorf("%w: none of the requested repositories is allowed by the sensor owner", ErrRefused)
		}
	}
	slices.Sort(job.repositories)
	return job, nil
}

type syncCounts struct {
	hosts, open, mitigated, plugins, reports int
	skippedNoAsset, skippedBadRow            int
	skippedOtherRepository                   int
	// skippedRotation counts the rotation repositories whose mitigated
	// results were not queried, skippedRotationRows the mitigated rows
	// from one that were dropped anyway.
	skippedRotation, skippedRotationRows int
	pluginErrors, pluginsSkipped         int
	ipCollisions                         int
	// hostChecks reported; hostChecksMissing: machines without a finished
	// scan on record; hostChecksSkipped: machines over the cap.
	hostChecks, hostChecksMissing, hostChecksSkipped int
}

type syncRun struct {
	e      *SyncExecutor
	job    *syncJob
	client *Client
	cmdID  string
	ctx    context.Context
	mapper *mapper

	version string
	license *License

	records int // rows read so far, all queries
	chunk   int
	pending []ctis.Finding
	assets  map[string]ctis.Asset        // assets of pending findings
	rels    map[string]ctis.Relationship // relationships of pending findings
	emitted map[string]bool              // asset ids pushed in any report
	ipSeen  map[string]*hostSeen         // ip -> first repository and host uuid
	// assessed, when set (a scan pull), collects every host the scan
	// result lists, findings or not.
	assessed *assessedHosts

	// Licence rotation repositories (mitigatedQueries): their mitigated
	// rows are never reported.
	rotationRepoIDs, rotationRepoNames map[string]bool
	rotationUnknown                    bool

	// evidence collects host check rows (nil: none wanted); evidenceInto
	// redirects one query's rows. mitigatedIPs are, per repository, the
	// machines whose mitigated rows need a check.
	evidence, evidenceInto *hostEvidence
	mitigatedIPs           map[string]map[string]bool
	mitigatedHosts         int
	evidenceWarnings       []string
	scope                  *scopeResult
	scopePart              *scopePart // sent with the next report

	newestSeen, newestMitigated time.Time
	counts                      syncCounts
	pluginLookups               int

	catalog         map[string]any
	catalogWarnings []string
}

func (r *syncRun) execute() error {
	sys, err := r.client.System(r.ctx)
	if err != nil {
		return err
	}
	r.version = sys.Version
	if lic, err := r.client.LicenseState(r.ctx, r.version); err == nil {
		r.license = &lic
	} else if errors.Is(err, ErrCredentialsRejected) || r.ctx.Err() != nil {
		return err
	} else {
		r.e.logf("tenable.sc %s: license status unavailable: %v", r.job.inst.Name, err)
	}

	if r.job.include[IncludeVulns] {
		if err := r.queries(r.vulnQueries("cumulative"), stateOpen); err != nil {
			return err
		}
	}
	if r.job.include[IncludeMitigated] {
		qs, err := r.mitigatedQueries()
		if err != nil {
			return err
		}
		if err := r.queries(qs, stateMitigated); err != nil {
			return err
		}
	}
	if err := r.flush(); err != nil {
		return err
	}
	if r.job.include[IncludeHosts] {
		if err := r.hosts(); err != nil {
			return err
		}
	}
	if err := r.flush(); err != nil {
		return err
	}
	if r.job.include[IncludeHostChecks] && r.mitigatedHosts > 0 {
		if err := r.syncHostChecks(); err != nil {
			return err
		}
	}
	if r.job.include[IncludeScope] {
		if err := r.pushScope(); err != nil {
			return err
		}
	}
	r.readCatalog()
	return nil
}

// readCatalog lists the Tenable objects the platform may pick, limited to
// the sensor owner's allow-lists: readable repositories and, when scans are
// allowed, scan repositories, policies and zones. A failure is a warning;
// the sync itself succeeded.
func (r *syncRun) readCatalog() {
	a := r.job.inst.Allow
	cat := map[string]any{}
	var warns []string
	keep := func(items []CatalogItem, allowed []int) []CatalogItem {
		out := []CatalogItem{}
		for _, it := range items {
			if slices.Contains(allowed, it.ID) {
				out = append(out, it)
			}
		}
		return out
	}
	repos, err := r.client.Repositories(r.ctx)
	if err != nil {
		warns = append(warns, "repositories: "+sanitizeText(err.Error(), 200))
	} else {
		cat["repositories"] = keep(repos, a.Repositories)
		if a.Operations[OperationScan] {
			cat["scan_repositories"] = keep(repos, a.ScanRepositories)
		}
	}
	if a.Operations[OperationScan] {
		if pols, err := r.client.Policies(r.ctx); err != nil {
			warns = append(warns, "policies: "+sanitizeText(err.Error(), 200))
		} else {
			cat["policies"] = keep(pols, a.ScanPolicies)
		}
		if len(a.ScanZones) > 0 {
			if zones, err := r.client.Zones(r.ctx); err != nil {
				warns = append(warns, "zones: "+sanitizeText(err.Error(), 200))
			} else {
				cat["scan_zones"] = keep(zones, a.ScanZones)
			}
		}
	}
	if len(cat) > 0 {
		r.catalog = cat
	}
	r.catalogWarnings = warns
}

// repoQuery is one analysis query and the one repository whose rows it may
// return.
type repoQuery struct {
	Query
	repo string
}

// baseFilters selects one repository, in the documented form of the
// repository filter ({"id": N}, one object), so a sync runs one query per
// allowed repository.
func (r *syncRun) baseFilters(repo int, withSeverity bool) []Filter {
	f := []Filter{{FilterName: "repository", Operator: "=", Value: map[string]string{"id": strconv.Itoa(repo)}}}
	if withSeverity {
		f = append(f, r.severityFilter())
	}
	return f
}

// rotationNames are the repositories this instance's licence rotation
// empties between batches (purge and recycle).
func (r *syncRun) rotationNames() []string {
	var names []string
	if p := r.job.inst.Purge; p != nil && p.RepositoryName != "" {
		names = append(names, p.RepositoryName)
	}
	if rc := r.job.inst.Recycle; rc != nil {
		for _, n := range rc.RepositoryNames {
			if n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}

// mitigatedQueries are the patched-database queries, without the licence
// rotation repositories: a purge removes a batch's hosts from the rotation
// repository, and Tenable.sc may then list their vulnerabilities as fixed,
// which says nothing about the hosts. Such rows are never reported (a
// rotated-out host's findings close only when a later batch scans it and
// no longer finds them). When the rotation repositories cannot be read,
// no mitigated row is reported at all (fail closed).
func (r *syncRun) mitigatedQueries() ([]repoQuery, error) {
	qs := r.vulnQueries("patched")
	names := r.rotationNames()
	if len(names) == 0 {
		return qs, nil
	}
	r.rotationRepoNames = map[string]bool{}
	for _, n := range names {
		r.rotationRepoNames[n] = true
	}
	found, err := r.client.RepositoriesNamed(r.ctx, names...)
	if err != nil {
		if errors.Is(err, ErrCredentialsRejected) || r.ctx.Err() != nil {
			return nil, err
		}
		r.e.logf("tenable.sc %s: rotation repositories unavailable, no mitigated results are reported: %v", r.job.inst.Name, err)
		r.rotationUnknown = true
		return nil, nil
	}
	r.rotationRepoIDs = map[string]bool{}
	for i := range found {
		r.rotationRepoIDs[found[i].id()] = true
	}
	kept := qs[:0:0]
	for _, q := range qs {
		if r.rotationRepoIDs[q.repo] {
			r.counts.skippedRotation++
			continue
		}
		kept = append(kept, q)
	}
	return kept, nil
}

// fromRotation reports whether a row comes from a licence rotation
// repository (by id, or by name when the id is not known).
func (r *syncRun) fromRotation(row *vulnRow) bool {
	if r.rotationRepoIDs[numericID(string(row.Repository.ID))] {
		return true
	}
	return r.rotationRepoNames[row.Repository.Name]
}

// rowAllowed is the defence in depth behind the repository filter: the API
// reference says filter operators are not validated, so every row whose
// repository is not the one the query asked for (and so maybe not one the
// sensor owner allowed) is dropped and counted, never pushed.
func (r *syncRun) rowAllowed(q repoQuery, row *vulnRow) bool {
	if numericID(string(row.Repository.ID)) == q.repo && q.repo != "" {
		return true
	}
	r.counts.skippedOtherRepository++
	return false
}

func (r *syncRun) severityFilter() Filter {
	sev := make([]string, 0, 5)
	for s := r.job.minSeverity; s <= 4; s++ {
		sev = append(sev, strconv.Itoa(s))
	}
	return Filter{FilterName: "severity", Operator: "=", Value: strings.Join(sev, ",")}
}

// resultQuery reads one scan result (tool vulndetails or sumip).
func (r *syncRun) resultQuery(tool string, withSeverity bool) Query {
	f := []Filter{}
	if withSeverity {
		f = append(f, r.severityFilter())
	}
	sort := sortField
	if tool == "sumip" {
		sort = "ip"
	}
	return Query{Tool: tool, DataSource: "individual", ScanID: r.job.scanResultID, View: "all",
		Filters: f, SortField: sort, SortDir: sortDir}
}

func (r *syncRun) vulnQueries(sourceType string) []repoQuery {
	if r.job.scanResultID != "" {
		return []repoQuery{{Query: r.resultQuery("vulndetails", true), repo: r.resultRepo()}}
	}
	out := make([]repoQuery, 0, len(r.job.repositories))
	for _, repo := range r.job.repositories {
		f := r.baseFilters(repo, true)
		switch {
		case sourceType == "patched" && r.job.mode == ModeFull:
			f = append(f, Filter{FilterName: "lastMitigated", Operator: "=", Value: fmt.Sprintf("0:%d", r.job.mitDays)})
		case sourceType == "patched":
			f = append(f, Filter{FilterName: "lastMitigated", Operator: "=", Value: fmt.Sprintf("0:%d", r.job.windowDays)})
		case r.job.mode == ModeIncremental:
			f = append(f, Filter{FilterName: "lastSeen", Operator: "=", Value: fmt.Sprintf("0:%d", r.job.windowDays)})
		}
		out = append(out, repoQuery{
			Query: Query{Tool: "vulndetails", DataSource: sourceType, Filters: f, SortField: sortField, SortDir: sortDir},
			repo:  strconv.Itoa(repo),
		})
	}
	return out
}

// resultRepo is the repository a scan result's rows must carry (the one the
// scan imported into).
func (r *syncRun) resultRepo() string {
	if len(r.job.repositories) != 1 {
		return ""
	}
	return strconv.Itoa(r.job.repositories[0])
}

// queries runs every query of qs.
func (r *syncRun) queries(qs []repoQuery, state string) error {
	for _, q := range qs {
		if err := r.query(q, state); err != nil {
			return err
		}
	}
	return nil
}

// pages runs q page by page. The first page's total is checked against the
// record budget before any row of the query is used, so a query that would
// exceed it pushes nothing.
func (r *syncRun) pages(q Query, each func(rows []json.RawMessage) error) error {
	size := r.job.inst.Limits.PageSize
	budget := r.job.inst.Limits.MaxRecords - r.records
	offset, total := 0, -1
	maxPages := r.job.inst.Limits.MaxRecords/size + 2
	for page := 0; ; page++ {
		if page > maxPages {
			return fmt.Errorf("%w: paging did not end", ErrTooManyRecords)
		}
		p, err := r.client.Analysis(r.ctx, q, offset, size)
		if err != nil {
			return err
		}
		if total < 0 {
			total = p.Total
			if total > budget {
				return fmt.Errorf("%w: %d %s records, %d left of %d", ErrTooManyRecords, total, q.DataSource, max(budget, 0), r.job.inst.Limits.MaxRecords)
			}
		}
		if len(p.Results) == 0 {
			return nil
		}
		if r.records+len(p.Results) > r.job.inst.Limits.MaxRecords {
			return ErrTooManyRecords
		}
		r.records += len(p.Results)
		if err := each(p.Results); err != nil {
			return err
		}
		offset += len(p.Results)
		if offset >= total {
			return nil
		}
	}
}

func (r *syncRun) query(q repoQuery, state string) error {
	return r.pages(q.Query, func(raw []json.RawMessage) error {
		rows := make([]*vulnRow, 0, len(raw))
		for _, b := range raw {
			var row vulnRow
			if err := json.Unmarshal(b, &row); err != nil {
				return fmt.Errorf("tenable.sc returned an unreadable row: %w", err)
			}
			rows = append(rows, &row)
		}
		if r.job.include[IncludePlugins] {
			if err := r.enrich(rows); err != nil {
				return err
			}
		}
		for _, row := range rows {
			if !r.rowAllowed(q, row) {
				continue
			}
			if sanitizeIdentifier(string(row.PluginID)) == "" {
				r.counts.skippedBadRow++
				continue
			}
			if state == stateMitigated && r.fromRotation(row) {
				r.counts.skippedRotationRows++
				continue
			}
			if state == stateOpen {
				r.assessed.add(row.IP, row.DNSName)
			}
			h, ok := r.mapper.host(row)
			if !ok {
				r.counts.skippedNoAsset++
				continue
			}
			r.noteHost(h)
			if state == stateOpen {
				r.evidence.add(h, row, true)
			}
			f, ra := r.mapper.finding(row, h, state)
			if state == stateMitigated {
				r.noteMitigatedHost(h)
				r.counts.mitigated++
				r.newestMitigated = later(r.newestMitigated, r.mapper.timestamp(row.LastMitigated))
			} else {
				r.counts.open++
				r.newestSeen = later(r.newestSeen, r.mapper.timestamp(row.LastSeen))
			}
			if err := r.add(f, ra); err != nil {
				return err
			}
		}
		return nil
	})
}

// hosts adds the hosts with no finding at or above min_severity (sumip).
func (r *syncRun) hosts() error {
	var qs []repoQuery
	if r.job.scanResultID != "" {
		qs = []repoQuery{{Query: r.resultQuery("sumip", false), repo: r.resultRepo()}}
	} else {
		for _, repo := range r.job.repositories {
			f := r.baseFilters(repo, false)
			if r.job.mode == ModeIncremental {
				f = append(f, Filter{FilterName: "lastSeen", Operator: "=", Value: fmt.Sprintf("0:%d", r.job.windowDays)})
			}
			qs = append(qs, repoQuery{
				Query: Query{Tool: "sumip", DataSource: "cumulative", Filters: f, SortField: "ip", SortDir: sortDir},
				repo:  strconv.Itoa(repo),
			})
		}
	}
	for _, q := range qs {
		if err := r.hostQuery(q); err != nil {
			return err
		}
	}
	return nil
}

func (r *syncRun) hostQuery(q repoQuery) error {
	return r.pages(q.Query, func(raw []json.RawMessage) error {
		for _, b := range raw {
			var row vulnRow
			if err := json.Unmarshal(b, &row); err != nil {
				return fmt.Errorf("tenable.sc returned an unreadable host row: %w", err)
			}
			if !r.rowAllowed(q, &row) {
				continue
			}
			r.assessed.add(row.IP, row.DNSName)
			h, ok := r.mapper.host(&row)
			if !ok {
				r.counts.skippedNoAsset++
				continue
			}
			if r.emitted[h.assetID] {
				continue
			}
			if _, queued := r.assets[h.assetID]; queued {
				continue
			}
			r.noteHost(h)
			if r.assets == nil {
				r.assets = map[string]ctis.Asset{}
			}
			for _, a := range h.assets() {
				r.assets[a.ID] = a
			}
			if rels := h.relationships(); len(rels) > 0 {
				if r.rels == nil {
					r.rels = map[string]ctis.Relationship{}
				}
				for _, rel := range rels {
					r.rels[string(rel.Type)+"|"+rel.FromRef+"|"+rel.ToRef] = rel
				}
			}
			if len(r.assets) >= maxFindingsPerReport {
				if err := r.flush(); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// noteHost counts hosts, and IPs that two repositories report for two
// different machines (overlapping address spaces, RFC-047 §7.1).
func (r *syncRun) noteHost(h hostKey) {
	if h.ip == "" {
		return
	}
	prev, seen := r.ipSeen[h.ip]
	if !seen {
		r.ipSeen[h.ip] = &hostSeen{repo: h.repo, hostID: h.hostID}
		r.counts.hosts++
		return
	}
	if !prev.collided && prev.repo != h.repo && prev.hostID != "" && h.hostID != "" && prev.hostID != h.hostID {
		prev.collided = true
		r.counts.ipCollisions++
	}
}

type hostSeen struct {
	repo, hostID string
	collided     bool
}

func (r *syncRun) enrich(rows []*vulnRow) error {
	for _, row := range rows {
		id := sanitizeIdentifier(string(row.PluginID))
		if id == "" {
			continue
		}
		if _, done := r.mapper.plugins[id]; done {
			continue
		}
		if r.pluginLookups >= maxPluginLookups {
			r.mapper.plugins[id] = nil
			r.counts.pluginsSkipped++
			continue
		}
		r.pluginLookups++
		p, err := r.client.Plugin(r.ctx, id)
		if err != nil {
			if errors.Is(err, ErrCredentialsRejected) || r.ctx.Err() != nil {
				return err
			}
			r.mapper.plugins[id] = nil
			r.counts.pluginErrors++
			continue
		}
		r.mapper.plugins[id] = p
		r.counts.plugins++
	}
	return nil
}

// add queues a finding with the assets and relationships it needs. Every
// report carries the machine and service assets of its findings, so a
// relationship never names an asset of another document.
func (r *syncRun) add(f ctis.Finding, ra rowAssets) error {
	if r.assets == nil {
		r.assets = map[string]ctis.Asset{}
	}
	for _, a := range ra.assets {
		if _, ok := r.assets[a.ID]; !ok {
			r.assets[a.ID] = a
		}
	}
	if r.rels == nil {
		r.rels = map[string]ctis.Relationship{}
	}
	for _, rel := range ra.rels {
		r.rels[string(rel.Type)+"|"+rel.FromRef+"|"+rel.ToRef] = rel
	}
	r.pending = append(r.pending, f)
	if len(r.pending) >= maxFindingsPerReport {
		return r.flush()
	}
	return nil
}

// flush pushes the pending findings and their assets as one report bound
// to the command.
func (r *syncRun) flush() error {
	if len(r.pending) == 0 && len(r.assets) == 0 && r.scopePart == nil {
		return nil
	}
	// metadata.id stays empty: the client stamps a producer-generated UUIDv7
	// (a retry re-sends the same one). The binding to the platform command
	// lives in the transport, never in the document.
	report := &ctis.Report{
		Version: ctis.SchemaVersion,
		Metadata: ctis.ReportMetadata{
			GeneratedAt:  r.e.clock(),
			Channel:      ctis.ChannelIntegration,
			CoverageType: coverageOf(r.job.coverage),
			Profiles:     []ctis.Profile{ctis.ProfileCore, ctis.ProfileDiscovery, ctis.ProfileVulnerability},
			SourceRefs:   r.sourceRefs(),
		},
		Tool: &ctis.Tool{Name: ToolName, Vendor: toolVendor, Version: r.version, Techniques: []ctis.Technique{ctis.TechniqueVA}},
	}
	ids := make([]string, 0, len(r.assets))
	for id := range r.assets {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		report.Assets = append(report.Assets, r.assets[id])
		r.emitted[id] = true
	}
	report.Findings = r.pending
	keys := make([]string, 0, len(r.rels))
	for k := range r.rels {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		report.Relationships = append(report.Relationships, r.rels[k])
	}
	attachScope(report, r.scopePart)
	res, err := r.e.Pusher.PushFindings(r.ctx, report)
	if err != nil {
		return fmt.Errorf("push report %d: %w", r.chunk, err)
	}
	if res != nil && !res.Success && !res.Queued {
		return fmt.Errorf("push report %d: the platform did not accept it: %s", r.chunk, sanitizeText(res.Message, maxErrorMsgBytes))
	}
	r.counts.reports++
	r.chunk++
	r.pending = nil
	r.assets = nil
	r.rels = nil
	r.scopePart = nil
	return nil
}

// coverageOf maps the job's coverage word to the CTIS coverage type; an
// unknown word reads as incremental, the narrowest claim.
func coverageOf(s string) ctis.CoverageType {
	switch c := ctis.CoverageType(s); c {
	case ctis.CoverageFull, ctis.CoverageIncremental, ctis.CoveragePartial:
		return c
	}
	return ctis.CoverageIncremental
}

// sourceRefs name the Tenable.sc side of the report: the configured
// instance and, for a scan pull, the scan result. Both are Tenable's own
// names, never platform ids.
func (r *syncRun) sourceRefs() []ctis.SourceRef {
	var out []ctis.SourceRef
	if n := sanitizeIdentifier(r.job.inst.Name); n != "" {
		out = append(out, ctis.SourceRef{System: sourceSystem, ID: "instance:" + n})
	}
	if id := sanitizeIdentifier(r.job.scanResultID); id != "" {
		out = append(out, ctis.SourceRef{System: sourceSystem, ID: "scan_result:" + id})
	}
	return out
}

func (r *syncRun) metadata(dur time.Duration) map[string]any {
	md := map[string]any{
		"connector":       ToolName,
		"instance":        r.job.inst.Name,
		"mode":            r.job.mode,
		"tenable_version": r.version,
		"repositories":    r.job.repositories,
		"counts": map[string]int{
			"hosts":     r.counts.hosts,
			"open":      r.counts.open,
			"mitigated": r.counts.mitigated,
			"plugins":   r.counts.plugins,
			"reports":   r.counts.reports,
			"records":   r.records,
		},
		"skipped": map[string]int{
			"no_asset":                        r.counts.skippedNoAsset,
			"bad_row":                         r.counts.skippedBadRow,
			"other_repository":                r.counts.skippedOtherRepository,
			"rotation_mitigated_repositories": r.counts.skippedRotation,
			"rotation_mitigated_rows":         r.counts.skippedRotationRows,
			"plugin_errors":                   r.counts.pluginErrors,
			"plugins_skipped":                 r.counts.pluginsSkipped,
		},
		// Flat counters the platform reads to update the integration.
		"hosts":         r.counts.hosts,
		"open":          r.counts.open,
		"mitigated":     r.counts.mitigated,
		"plugins":       r.counts.plugins,
		"ip_collisions": r.counts.ipCollisions,
		"truncated":     false,
		"features":      features,
		"duration_ms":   dur.Milliseconds(),
	}
	if r.job.mode == ModeIncremental {
		md["window_days"] = r.job.windowDays
	}
	if r.license != nil {
		md["licensed_ips"] = r.license.LicensedIPs
		md["active_ips"] = r.license.ActiveIPs
		if r.license.Status != "" {
			md["license_status"] = r.license.Status
		}
	}
	if r.catalog != nil {
		md["catalog"] = r.catalog
	}
	if r.job.include[IncludeHostChecks] {
		md["host_checks"] = r.counts.hostChecks
		md["host_checks_missing"] = r.counts.hostChecksMissing
		md["host_checks_skipped"] = r.counts.hostChecksSkipped
	}
	if len(r.evidenceWarnings) > 0 {
		md["host_check_warnings"] = r.evidenceWarnings
	}
	r.scope.metadata(md)
	if fp := r.client.Fingerprint(); fp != "" {
		md["instance_fingerprint"] = fp
	}
	if r.rotationUnknown {
		md["warnings"] = []string{"the licence rotation repositories could not be read, so no mitigated results were reported"}
	}
	if len(r.catalogWarnings) > 0 {
		md["catalog_warnings"] = r.catalogWarnings
	}
	if !r.newestSeen.IsZero() {
		md["newest_last_seen"] = r.newestSeen.Format(time.RFC3339)
	}
	if !r.newestMitigated.IsZero() {
		md["newest_last_mitigated"] = r.newestMitigated.Format(time.RFC3339)
	}
	return md
}

func later(cur time.Time, t *time.Time) time.Time {
	if t != nil && t.After(cur) {
		return *t
	}
	return cur
}
