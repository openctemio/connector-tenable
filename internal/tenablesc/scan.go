package tenablesc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/contract/outcome"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/reach"
)

// CommandTypeScan is the platform command that launches one Tenable.sc scan.
const CommandTypeScan = "connector_scan"

// Scan settings.
const (
	defaultPollInterval = 30 * time.Second
	importGrace         = 30 * time.Minute
	cleanupTimeout      = 30 * time.Second
	minIPv4PrefixBits   = 16
	minIPv6PrefixBits   = 120
	maxHostnameLen      = 253
)

// Coverage values of a scan report.
const (
	CoverageFull    = "full"
	CoveragePartial = "partial"
)

// ScanPayload is the connector_scan command payload. The bookkeeping keys
// the platform adds for its own scan runs are accepted and ignored.
type ScanPayload struct {
	Scanner        string   `json:"scanner"`
	Instance       string   `json:"instance"`
	IntegrationID  string   `json:"integration_id,omitempty"`
	Targets        []string `json:"targets"`
	PolicyID       int      `json:"policy_id"`
	RepositoryID   int      `json:"repository_id"`
	ZoneID         int      `json:"zone_id,omitempty"`
	MaxScanSeconds int      `json:"max_scan_seconds,omitempty"`
	MinSeverity    *int     `json:"min_severity,omitempty"`
	// HostChecks asks for a host check per scanned host (hostcheck.go).
	HostChecks bool `json:"host_checks,omitempty"`
	// LicenceGuard, when set, asks the sensor to launch only if Tenable.sc
	// has the IP licence capacity the batch needs (licence-aware coverage).
	LicenceGuard *LicenceGuard `json:"licence_guard,omitempty"`
	// RotationRepository: scan into the instance's rotation repository
	// (found by a name in the recycle or purge block) instead of
	// repository_id. RotationMode says which block: recycle (the default)
	// or purge. RecycleRepository: replace it by the other recycle
	// repository first; Purge: remove the previous batch's addresses from
	// it first (the platform sets either only after the previous batch's
	// results were ingested).
	RotationRepository bool          `json:"rotation_repository,omitempty"`
	RotationMode       string        `json:"rotation_mode,omitempty"`
	RecycleRepository  bool          `json:"recycle_repository,omitempty"`
	Purge              *PurgeRequest `json:"purge,omitempty"`
	// ReimportScanResultID: instead of scanning, import again this
	// OpenCTEM scan result whose import was Blocked by the licence.
	ReimportScanResultID int `json:"reimport_scan_result_id,omitempty"`

	// Platform bookkeeping, ignored here: the run and step keys, and the
	// per-host politeness keys the platform adds to every scan-like
	// command (they decide placement there, nothing on the sensor).
	RunID         string   `json:"run_id,omitempty"`
	ScanID        string   `json:"scan_id,omitempty"`
	PipelineRunID string   `json:"pipeline_run_id,omitempty"`
	StepKey       string   `json:"step_key,omitempty"`
	StepRunID     string   `json:"step_run_id,omitempty"`
	ScanRunID     string   `json:"scan_run_id,omitempty"`
	ScanRunStepID string   `json:"scan_run_step_id,omitempty"`
	HostKeys      []string `json:"host_keys,omitempty"`

	// Endpoint: a managed job (managed.go). Instance is then empty.
	Endpoint *EndpointPayload `json:"endpoint,omitempty"`
	// Secrets is the platform's secret list (sdk-go reads it).
	Secrets json.RawMessage `json:"secrets,omitempty"`
}

// LicenceGuard is the capacity a coverage batch needs before it launches:
// NewAddresses the batch may add to the licence count (addresses Tenable.sc
// has not counted yet) plus Headroom kept free.
type LicenceGuard struct {
	NewAddresses int `json:"new_addresses"`
	Headroom     int `json:"headroom"`
}

// ErrLicenceCapacity: the guard found less free licence capacity than the
// batch needs. Nothing was created in Tenable.sc; the platform waits for
// capacity (aging, recycle) and sends the batch again. The text starts with
// LicenceCapacityCode so the platform can tell this from a failure.
var ErrLicenceCapacity = errors.New(LicenceCapacityCode + ": the Tenable.sc licence capacity the batch needs is not free yet")

// LicenceCapacityCode prefixes a licence-capacity refusal.
const LicenceCapacityCode = "LICENCE_CAPACITY"

// ImportBlockedCode starts the error of a scan whose import Tenable.sc
// Blocked: nothing was imported. The error carries scan_result_id=<id>; the
// platform imports that result again once capacity is free.
const ImportBlockedCode = "IMPORT_BLOCKED"

// ErrImportBlocked: Tenable.sc scanned but Blocked the import because it
// would exceed the IP licence (Security Center user guide, "Import
// Status"); nothing was imported.
var ErrImportBlocked = errors.New(ImportBlockedCode + ": tenable.sc did not import the scan result, the import would exceed the IP licence; nothing was imported")

// TargetChecker is the sensor-local policy's target check
// (core.LocalPolicy.CheckTarget).
type TargetChecker interface {
	CheckTarget(ctx context.Context, target string) error
}

// ScanExecutor runs connector_scan commands.
type ScanExecutor struct {
	Config *Config
	Pusher Pusher
	// Policy is the sensor-local policy; nil when none is installed.
	Policy TargetChecker
	// Logf, when set, receives progress lines (never keys).
	Logf func(format string, args ...any)

	now          func() time.Time
	newClient    func(*Instance) (*Client, error)
	keys         keySource
	pollInterval time.Duration
	sleep        func(ctx context.Context, d time.Duration) error
}

// NewScanExecutor returns the executor for cfg.
func NewScanExecutor(cfg *Config, p Pusher, policy TargetChecker) *ScanExecutor {
	return &ScanExecutor{Config: cfg, Pusher: p, Policy: policy}
}

// AllowsScans reports whether any configured instance allows connector_scan.
func (c *Config) AllowsScans() bool {
	if c == nil {
		return false
	}
	if c.Managed != nil {
		return true
	}
	for _, in := range c.Instances {
		if in != nil && in.Allow.Operations[OperationScan] {
			return true
		}
	}
	return false
}

type scanJob struct {
	guard    *LicenceGuard
	rotation bool   // scan into the rotation repository
	mode     string // rotation mode: recycle or purge
	recycle  bool   // recycle it first
	purge    *purgeJob
	// reimportID is a Blocked scan result to import again ("" to scan).
	reimportID string
	inst       *Instance
	targets    []string
	// raw is each normalized target's spelling in the payload: outcomes
	// name targets as the platform sent them.
	raw         map[string]string
	addresses   int64
	policyID    int
	repoID      int
	zoneID      int
	maxSeconds  int
	minSeverity int
	hostChecks  bool
}

// Execute runs one scan: admission, create, launch, poll, pull, delete.
func (e *ScanExecutor) Execute(ctx context.Context, cmd *core.Command) (*core.CommandExecutionResult, error) {
	start := e.clock()
	if cmd == nil || cmd.Type != CommandTypeScan {
		return nil, fmt.Errorf("%w: not a %s command", ErrRefused, CommandTypeScan)
	}
	job, err := e.admit(ctx, cmd.Payload)
	if err != nil {
		return nil, err
	}
	if job.inst, err = withKeys(ctx, job.inst, "scan", e.keys); err != nil {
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
	run := &scanRun{e: e, job: job, client: client, cmdID: cmd.ID, ctx: core.WithCommandID(ctx, cmd.ID)}
	// Progress counts the job's targets as the platform sent them; each
	// settles when the scan's outcome for it is known.
	core.ProgressFrom(ctx).SetTargets(job.payloadTargets())
	md, err := run.execute()
	if err != nil {
		if run.purged > 0 {
			// The removal happened before the batch failed: say so, so the
			// platform audits it (count and repository, never addresses).
			return nil, fmt.Errorf("tenable.sc scan on %q: %w (after purging %d address(es) of the previous batch from %q)",
				job.inst.Name, err, run.purged, run.purgedRepo)
		}
		return nil, fmt.Errorf("tenable.sc scan on %q: %w", job.inst.Name, err)
	}
	dur := e.clock().Sub(start)
	md["duration_ms"] = dur.Milliseconds()
	return &core.CommandExecutionResult{
		DurationMs: dur.Milliseconds(), FindingsCount: run.open, Metadata: md, TargetOutcomes: run.outcomes,
	}, nil
}

func (e *ScanExecutor) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now().UTC()
}

func (e *ScanExecutor) logf(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
	}
}

func (e *ScanExecutor) interval() time.Duration {
	if e.pollInterval > 0 {
		return e.pollInterval
	}
	return defaultPollInterval
}

func (e *ScanExecutor) wait(ctx context.Context, d time.Duration) error {
	if e.sleep != nil {
		return e.sleep(ctx, d)
	}
	return sleepCtx(ctx, d)
}

// admit checks the payload against the connector config and the local
// policy before any Tenable.sc call. One violation refuses the whole job.
func (e *ScanExecutor) admit(ctx context.Context, raw json.RawMessage) (*scanJob, error) {
	if len(raw) > maxPayloadBytes {
		return nil, fmt.Errorf("%w: payload larger than %d bytes", ErrRefused, maxPayloadBytes)
	}
	var p ScanPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrRefused, err)
	}
	if p.Scanner != ToolName {
		return nil, fmt.Errorf("%w: scanner must be %q", ErrRefused, ToolName)
	}
	inst, err := e.Config.jobInstance(p.Endpoint, p.Instance, p.IntegrationID, OperationScan)
	if err != nil {
		return nil, err
	}
	a := inst.Allow
	if !a.Operations[OperationScan] {
		return nil, fmt.Errorf("%w: the sensor owner does not allow scans on instance %q", ErrRefused, inst.Name)
	}
	if !slices.Contains(a.ScanPolicies, p.PolicyID) {
		return nil, fmt.Errorf("%w: scan policy %d is not allowed by the sensor owner", ErrRefused, p.PolicyID)
	}
	mode := p.RotationMode
	if mode == "" && p.RotationRepository {
		mode = OperationRecycle
	}
	switch {
	case !p.RotationRepository && (p.RecycleRepository || p.Purge != nil || p.RotationMode != ""):
		return nil, fmt.Errorf("%w: recycle_repository, purge and rotation_mode need rotation_repository", ErrRefused)
	case p.RotationRepository && mode != OperationRecycle && mode != OperationPurge:
		return nil, fmt.Errorf("%w: rotation_mode must be recycle or purge", ErrRefused)
	case p.RecycleRepository && mode != OperationRecycle, p.Purge != nil && mode != OperationPurge:
		return nil, fmt.Errorf("%w: recycle_repository needs rotation_mode recycle and purge needs rotation_mode purge", ErrRefused)
	case p.ReimportScanResultID != 0 && (p.RecycleRepository || p.Purge != nil):
		return nil, fmt.Errorf("%w: a re-import never recycles or purges", ErrRefused)
	case mode == OperationRecycle && (inst.Recycle == nil || !a.Operations[OperationRecycle]):
		return nil, fmt.Errorf("%w: the sensor owner configured no rotation repositories to recycle on instance %q", ErrRefused, inst.Name)
	case mode == OperationPurge && (inst.Purge == nil || !a.Operations[OperationPurge]):
		return nil, fmt.Errorf("%w: the sensor owner configured no rotation repository to purge on instance %q", ErrRefused, inst.Name)
	case p.RotationRepository:
		// Resolved by name at run time.
	case !slices.Contains(a.ScanRepositories, p.RepositoryID):
		return nil, fmt.Errorf("%w: repository %d is not allowed for scans by the sensor owner", ErrRefused, p.RepositoryID)
	}
	if p.ZoneID < 0 || (p.ZoneID > 0 && !slices.Contains(a.ScanZones, p.ZoneID)) {
		return nil, fmt.Errorf("%w: scan zone %d is not allowed by the sensor owner", ErrRefused, p.ZoneID)
	}
	if p.ReimportScanResultID < 0 {
		return nil, fmt.Errorf("%w: reimport_scan_result_id must be positive", ErrRefused)
	}
	job := &scanJob{inst: inst, policyID: p.PolicyID, repoID: p.RepositoryID, zoneID: p.ZoneID,
		rotation: p.RotationRepository, recycle: p.RecycleRepository, hostChecks: p.HostChecks}
	if p.RotationRepository {
		job.mode = mode
	}
	if p.ReimportScanResultID > 0 {
		job.reimportID = strconv.Itoa(p.ReimportScanResultID)
	}
	if p.Purge != nil {
		pj, err := admitPurge(p.Purge, a)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRefused, err)
		}
		job.purge = pj
	}
	if g := p.LicenceGuard; g != nil {
		if g.NewAddresses < 0 || g.Headroom < 0 {
			return nil, fmt.Errorf("%w: licence_guard values must not be negative", ErrRefused)
		}
		job.guard = &LicenceGuard{NewAddresses: g.NewAddresses, Headroom: g.Headroom}
	}
	job.maxSeconds = a.MaxScanSeconds
	if p.MaxScanSeconds < 0 {
		return nil, fmt.Errorf("%w: max_scan_seconds must not be negative", ErrRefused)
	}
	if p.MaxScanSeconds > 0 {
		job.maxSeconds = min(p.MaxScanSeconds, a.MaxScanSeconds)
	}
	job.minSeverity = defaultMinSeverity
	if p.MinSeverity != nil {
		if *p.MinSeverity < 0 || *p.MinSeverity > 4 {
			return nil, fmt.Errorf("%w: min_severity must be 0..4", ErrRefused)
		}
		job.minSeverity = *p.MinSeverity
	}
	if len(p.Targets) == 0 {
		return nil, fmt.Errorf("%w: the job names no target", ErrRefused)
	}
	if len(p.Targets) > a.MaxTargetsPerScan {
		return nil, fmt.Errorf("%w: %d targets, more than the %d the sensor owner allows per scan", ErrRefused, len(p.Targets), a.MaxTargetsPerScan)
	}
	seen := map[string]bool{}
	var total int64
	for _, raw := range p.Targets {
		t, n, err := checkScanTarget(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: target %q: %v", ErrRefused, sanitizeText(raw, 80), err)
		}
		if e.Policy != nil {
			if err := e.Policy.CheckTarget(ctx, t); err != nil {
				return nil, fmt.Errorf("%w: target %q is outside this sensor's local policy: %v", ErrRefused, t, err)
			}
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		if job.raw == nil {
			job.raw = map[string]string{}
		}
		job.raw[t] = raw
		total += n
		if total > int64(a.MaxTargetsPerScan) {
			return nil, fmt.Errorf("%w: the targets cover more than the %d addresses the sensor owner allows per scan", ErrRefused, a.MaxTargetsPerScan)
		}
		job.targets = append(job.targets, t)
	}
	job.addresses = total
	return job, nil
}

// payloadTarget is target's spelling in the payload (itself when unknown).
func (j *scanJob) payloadTarget(target string) string {
	if raw, ok := j.raw[target]; ok {
		return raw
	}
	return target
}

// payloadTargets are the job's targets as the payload spelled them.
func (j *scanJob) payloadTargets() []string {
	out := make([]string, 0, len(j.targets))
	for _, t := range j.targets {
		out = append(out, j.payloadTarget(t))
	}
	return out
}

var scanHostnameRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// blockedTargetPrefixes are never scanned, whatever the policy: loopback,
// link-local (cloud metadata), CGNAT, "this" network, multicast, reserved,
// broadcast, unspecified and the IPv6 metadata endpoints.
var blockedTargetPrefixes = mustPrefixes(
	"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
	"255.255.255.255/32", "::1/128", "::/128", "fe80::/10", "ff00::/8", "fd00:ec2::254/128", "fd20:ce::254/128",
)

var blockedHostnames = []string{"localhost", "metadata", "metadata.google.internal", "metadata.goog", "instance-data"}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// checkScanTarget validates one target and returns it normalized with the
// number of addresses it covers. Accepted: an IP address, a CIDR (IPv4 /16
// or narrower, IPv6 /120 or narrower) or a host name. Refused: URLs, ports,
// lists, whitespace and anything in blockedTargetPrefixes.
func checkScanTarget(raw string) (string, int64, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", 0, errors.New("empty target")
	}
	if strings.Contains(t, "://") || strings.ContainsAny(t, " \t\r\n,;@?#[]") {
		return "", 0, errors.New("only one IP address, CIDR range or host name is accepted (no URLs, lists or spaces)")
	}
	if pfx, err := netip.ParsePrefix(t); err == nil {
		pfx = pfx.Masked()
		bits := pfx.Bits()
		hostBits := pfx.Addr().BitLen() - bits
		if pfx.Addr().Is4() && bits < minIPv4PrefixBits {
			return "", 0, fmt.Errorf("IPv4 ranges wider than /%d are refused", minIPv4PrefixBits)
		}
		if pfx.Addr().Is6() && bits < minIPv6PrefixBits {
			return "", 0, fmt.Errorf("IPv6 ranges wider than /%d are refused", minIPv6PrefixBits)
		}
		for _, b := range blockedTargetPrefixes {
			if b.Overlaps(pfx) {
				return "", 0, errors.New("the range includes loopback, link-local, metadata, multicast or reserved addresses")
			}
		}
		n := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
		return pfx.String(), n.Int64(), nil
	}
	if strings.Contains(t, "/") {
		return "", 0, errors.New("not a valid CIDR range")
	}
	if addr, err := netip.ParseAddr(t); err == nil {
		if addr.Zone() != "" {
			return "", 0, errors.New("zoned IPv6 addresses are refused")
		}
		addr = addr.Unmap()
		for _, b := range blockedTargetPrefixes {
			if b.Contains(addr) {
				return "", 0, errors.New("loopback, link-local, metadata, multicast or reserved address")
			}
		}
		if net.IP(addr.AsSlice()).IsUnspecified() {
			return "", 0, errors.New("unspecified address")
		}
		return addr.String(), 1, nil
	}
	if strings.Contains(t, ":") {
		return "", 0, errors.New("ports and URLs are refused")
	}
	h := strings.ToLower(strings.TrimSuffix(t, "."))
	if len(h) > maxHostnameLen || !scanHostnameRE.MatchString(h) {
		return "", 0, errors.New("not a valid host name")
	}
	for _, b := range blockedHostnames {
		if h == b || strings.HasSuffix(h, "."+b) || strings.HasSuffix(h, ".localhost") {
			return "", 0, errors.New("loopback or metadata host name")
		}
	}
	return h, 1, nil
}

type scanRun struct {
	e      *ScanExecutor
	job    *scanJob
	client *Client
	cmdID  string
	ctx    context.Context

	version   string
	license   *License
	defID     string
	resultID  string
	state     ScanResultState
	coverage  string
	stopped   bool
	timedOut  bool
	deleted   bool
	deleteErr string
	open      int
	hosts     int
	plugins   int
	reports   int
	// resumed: the run found the scan this command launched before (a
	// sensor restart) and followed it instead of launching another.
	resumed bool
	// licenseAfter is /rest/status read after the import (nil: not read).
	licenseAfter *License
	// recycledFrom is the rotation repository id deleted before this
	// batch ("" when none was recycled).
	recycledFrom string
	// purged is how many addresses of the previous batch were purged, from
	// which repository; licenceLag: the licence count had not dropped yet
	// when it was read after the purge.
	purged                   int
	purgedRepo, purgedRepoID string
	licenceLag               bool
	// rotationRepo is the rotation repository the batch scans into.
	rotationRepo *repositoryDef
	// reimported: this run imported a Blocked result again.
	reimported bool
	// rollovers is how many rollover scans Tenable.sc created for this
	// run's scan were deleted.
	rollovers int
	// lastChecks is the completed-check count last reported as liveness.
	lastChecks int64
	assessed   *assessedHosts
	outcomes   []outcome.Target
	counts     outcomeCounts

	hostChecks       int
	evidenceWarnings []string
}

// Final Tenable.sc states. Anything else is still in progress.
var (
	finalScanStatuses   = map[string]bool{"completed": true, "error": true, "partial": true, "stopped": true, "canceled": true, "cancelled": true, "failed": true}
	finalImportStatuses = map[string]bool{"finished": true, "completed": true, "error": true, "no results": true, "blocked": true, "failed": true}
	goodImportStatuses  = map[string]bool{"finished": true, "completed": true}
)

func (r *scanRun) execute() (map[string]any, error) {
	err := r.run()
	// The definition this run created is deleted whatever happened.
	r.cleanup()
	if err != nil {
		return nil, err
	}
	return r.metadata(), nil
}

func (r *scanRun) run() error {
	sys, err := r.client.System(r.ctx)
	if err != nil {
		return err
	}
	r.version = sys.Version
	if lic, err := r.client.LicenseState(r.ctx, r.version); err == nil {
		r.license = &lic
	} else if errors.Is(err, ErrCredentialsRejected) || r.ctx.Err() != nil {
		return err
	}

	repos, prepare, err := r.repositories()
	if err != nil {
		return err
	}
	name := "openctem-" + sanitizeIdentifier(r.cmdID)
	var resumed bool
	if r.job.reimportID != "" {
		if err := r.reimport(repos); err != nil {
			return err
		}
		resumed = true
	} else if resumed, err = r.resume(name, repos); err != nil {
		return err
	}
	if !resumed {
		if prepare != nil {
			id, err := prepare()
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(id)
			if err != nil {
				return fmt.Errorf("rotation repository id %q: %w", id, err)
			}
			r.job.repoID = n
		}
		if err := r.checkCapacity(); err != nil {
			return err
		}
		r.defID, err = r.client.CreateScan(r.ctx, ScanSpec{
			Name:         name,
			PolicyID:     r.job.policyID,
			RepositoryID: r.job.repoID,
			ZoneID:       r.job.zoneID,
			Targets:      r.job.targets,
			MaxScanTime:  r.job.maxSeconds,
		})
		if err != nil {
			return fmt.Errorf("create scan: %w", err)
		}
		if err := r.launch(); err != nil {
			return err
		}
	}

	if err := r.poll(); err != nil {
		return err
	}

	status := strings.ToLower(r.state.Status)
	imported := strings.ToLower(r.state.ImportStatus)
	if !goodImportStatuses[imported] {
		// Nothing was imported: say why instead of completing with no
		// findings, which would read as "assessed, nothing found".
		switch {
		case imported == "blocked":
			return fmt.Errorf("%w (scan_result_id=%s)%s", ErrImportBlocked, r.resultID, r.licenceText())
		case imported == "error" || imported == "failed":
			return fmt.Errorf("%w %s (import status %q)", ErrImportRefused, r.resultID, r.state.ImportStatus)
		case status == "error" || status == "failed":
			return fmt.Errorf("tenable.sc scan result %s ended with status %q", r.resultID, r.state.Status)
		}
	}

	r.coverage = CoveragePartial
	if status == "completed" && goodImportStatuses[imported] && !r.stopped {
		r.coverage = CoverageFull
	}
	r.assessed = newAssessedHosts()
	if goodImportStatuses[imported] {
		if err := r.pull(); err != nil {
			return err
		}
		// The licence count after this batch was imported: what the
		// platform sizes the next batch against.
		if lic, err := r.client.LicenseState(r.ctx, r.version); err == nil {
			r.licenseAfter = &lic
		}
	}
	// A scan that ran to the end lists every host that replied: a target it
	// does not list did not reply. "No Results" after a completed scan means
	// no target replied.
	complete := r.coverage == CoverageFull || (status == "completed" && imported == "no results" && !r.stopped)
	r.outcomes, r.counts = targetOutcomes(r.job, r.assessed, complete, reach.FromContext(r.ctx))
	p := core.ProgressFrom(r.ctx)
	for _, o := range r.outcomes {
		if o.Settled() {
			p.TargetDone(o.Target)
		}
	}
	return nil
}

// checkCapacity applies the job's licence guard before anything is created:
// free = licensed - active (as /rest/status says now) must cover the batch's
// new addresses (at most the addresses it covers) plus the headroom. Without
// licence numbers the guard cannot verify, so it refuses (fail closed).
func (r *scanRun) checkCapacity() error {
	g := r.job.guard
	if g == nil {
		return nil
	}
	if r.license == nil {
		lic, err := r.client.LicenseState(r.ctx, r.version)
		if err != nil {
			return fmt.Errorf("%w (licence status unavailable: %v)", ErrLicenceCapacity, err)
		}
		r.license = &lic
	}
	if !licenseValid(r.license.Status) {
		return fmt.Errorf("%w (licence status %q from %s: only a Valid licence is used; Exceeded, Locked and Expired are refused)",
			ErrLicenceCapacity, r.license.Status, r.license.Source)
	}
	need := int64(g.NewAddresses)
	if need > r.job.addresses {
		need = r.job.addresses
	}
	free := int64(r.license.LicensedIPs) - int64(r.license.ActiveIPs)
	if free < need+int64(g.Headroom) {
		return fmt.Errorf("%w (licensed %d, active %d, free %d, the batch needs %d plus %d headroom)",
			ErrLicenceCapacity, r.license.LicensedIPs, r.license.ActiveIPs, free, need, g.Headroom)
	}
	return nil
}

// ErrImportRefused: Tenable.sc scanned but did not import the result (the
// licence would be exceeded, or the import failed).
var ErrImportRefused = errors.New("tenable.sc did not import scan result")

// licenceText is ", licensed N, active M" when the licence numbers are
// known (read again: the import changed nothing, but other scans may have).
func (r *scanRun) licenceText() string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), cleanupTimeout)
	defer cancel()
	if lic, err := r.client.LicenseState(ctx, r.version); err == nil {
		r.license = &lic
	}
	if r.license == nil {
		return ""
	}
	return fmt.Sprintf(" (licensed %d, active %d)", r.license.LicensedIPs, r.license.ActiveIPs)
}

// launch launches the scan definition this run owns.
func (r *scanRun) launch() error {
	id, err := r.client.LaunchScan(r.ctx, r.defID)
	if err != nil {
		return fmt.Errorf("launch scan: %w", err)
	}
	r.resultID = id
	r.e.logf("tenable.sc %s: scan result %s launched on %d target(s)", r.job.inst.Name, r.resultID, len(r.job.targets))
	return nil
}

// resume finds the scan this command launched before the sensor restarted
// (the platform hands a command back to its sensor with the same id, and
// the connector names its scan after it): it follows that scan result
// instead of launching a second scan on the same targets. A definition
// created but never launched is launched. Only objects named exactly after
// this command, and a result in the job's repository, are taken. A failed
// lookup launches as before (the lookup is a safeguard, not a gate), except
// rejected keys or a cancelled command.
func (r *scanRun) resume(name string, repos []string) (bool, error) {
	results, err := r.client.FindScanResults(r.ctx, name)
	if err != nil {
		if errors.Is(err, ErrCredentialsRejected) || r.ctx.Err() != nil {
			return false, err
		}
		r.e.logf("tenable.sc %s: could not look for a scan this command launched before: %v", r.job.inst.Name, err)
		return false, nil
	}
	if defs, err := r.client.FindScans(r.ctx, name); err == nil && len(defs) > 0 {
		r.defID = defs[0].ID
	} else if err != nil && (errors.Is(err, ErrCredentialsRejected) || r.ctx.Err() != nil) {
		return false, err
	}
	for _, res := range results {
		if res.RepositoryID != "" && !slices.Contains(repos, res.RepositoryID) {
			continue
		}
		if res.RepositoryID != "" {
			r.job.repoID, _ = strconv.Atoi(res.RepositoryID)
		}
		r.resultID = res.ID
		r.resumed = true
		r.e.logf("tenable.sc %s: following scan result %s this command launched before", r.job.inst.Name, r.resultID)
		return true, nil
	}
	if r.defID != "" {
		r.resumed = true
		return true, r.launch()
	}
	return false, nil
}

// repositories returns the repositories a result of this job may be in
// and, for a rotation batch, the step that prepares (recycles or purges)
// the rotation repository and returns its id.
func (r *scanRun) repositories() ([]string, func() (string, error), error) {
	if !r.job.rotation {
		return []string{strconv.Itoa(r.job.repoID)}, nil, nil
	}
	if r.job.mode == OperationPurge {
		repo, err := r.resolvePurge()
		if err != nil {
			return nil, nil, err
		}
		r.rotationRepo = repo
		return []string{repo.id()}, func() (string, error) {
			if r.job.purge != nil {
				if err := r.purgePrevious(repo); err != nil {
					return "", err
				}
			}
			if err := r.verifyCovers(repo); err != nil {
				return "", rotationRefusal(repo.Name, err)
			}
			return repo.id(), nil
		}, nil
	}
	rs, err := r.resolveRecycle()
	if err != nil {
		return nil, nil, err
	}
	return rs.ids(), func() (string, error) { return r.prepareRecycle(rs) }, nil
}

// verifyCovers checks, when the user's session shows the repository's IP
// range, that it covers the batch (a scan would fail otherwise).
func (r *scanRun) verifyCovers(d *repositoryDef) error {
	if strings.TrimSpace(d.TypeFields.IPRange) == "" {
		return nil // not shown to this user; Tenable.sc checks at scan creation
	}
	ranges, err := parseIPRange(d.TypeFields.IPRange)
	if err != nil {
		return err
	}
	for _, t := range r.job.targets {
		if !rangesCover(ranges, t) {
			return fmt.Errorf("its IP range does not cover target %s", t)
		}
	}
	return nil
}

// reimport imports a Blocked OpenCTEM scan result again once the licence
// guard sees capacity (POST /rest/scanResult/{id}/import), then follows it
// like a launched scan. Only a result named by OpenCTEM, in a repository
// this job may use, is taken; one already importing or imported (a
// restarted command) is followed without importing again.
func (r *scanRun) reimport(repos []string) error {
	st, err := r.client.ScanResult(r.ctx, r.job.reimportID)
	if err != nil {
		return fmt.Errorf("scan result %s: %w", r.job.reimportID, err)
	}
	if !strings.HasPrefix(st.Name, "openctem-") || st.RepositoryID == "" || !slices.Contains(repos, st.RepositoryID) {
		return fmt.Errorf("%w: scan result %s is not an OpenCTEM scan result in a repository this job may use", ErrRefused, r.job.reimportID)
	}
	r.resultID = r.job.reimportID
	r.job.repoID, _ = strconv.Atoi(st.RepositoryID)
	r.reimported = true
	if !strings.EqualFold(st.ImportStatus, "blocked") {
		return nil
	}
	if err := r.checkCapacity(); err != nil {
		return err
	}
	if err := r.client.ReimportScanResult(r.ctx, r.resultID); err != nil {
		return fmt.Errorf("re-import scan result %s: %w", r.resultID, err)
	}
	r.e.logf("tenable.sc %s: blocked scan result %s imported again", r.job.inst.Name, r.resultID)
	return nil
}

// poll waits for the scan result to finish and its import to end. Past the
// deadline the scan is stopped and the run is partial; a cancelled command
// stops the scan and fails.
func (r *scanRun) poll() error {
	interval := r.e.interval()
	deadline := r.e.clock().Add(time.Duration(r.job.maxSeconds)*time.Second + importGrace)
	for {
		st, err := r.client.ScanResult(r.ctx, r.resultID)
		if err != nil {
			if r.ctx.Err() != nil {
				r.stop()
				return r.ctx.Err()
			}
			return fmt.Errorf("scan result %s: %w", r.resultID, err)
		}
		r.state = st
		// Liveness: the checks Tenable.sc completed since the last poll
		// (the platform tells a slow scan from a stuck one by them).
		if st.CompletedChecks > r.lastChecks {
			core.ProgressFrom(r.ctx).RecordOutput(int(min(st.CompletedChecks-r.lastChecks, int64(1)<<30)), 0)
			r.lastChecks = st.CompletedChecks
		}
		if finalScanStatuses[strings.ToLower(st.Status)] && finalImportStatuses[strings.ToLower(st.ImportStatus)] {
			return nil
		}
		if !r.e.clock().Before(deadline) {
			r.timedOut = true
			r.stop()
			// Read the state once more: a stop imports what was scanned.
			if st, err := r.client.ScanResult(r.ctx, r.resultID); err == nil {
				r.state = st
			}
			return nil
		}
		if err := r.e.wait(r.ctx, interval); err != nil {
			r.stop()
			return err
		}
	}
}

// stop stops the scan result this run launched, with a context of its own
// so a cancelled command still stops it.
func (r *scanRun) stop() {
	if r.resultID == "" || r.stopped {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), cleanupTimeout)
	defer cancel()
	if err := r.client.StopScanResult(ctx, r.resultID); err != nil {
		r.e.logf("tenable.sc %s: stopping scan result %s failed: %v", r.job.inst.Name, r.resultID, err)
	}
	r.stopped = true
}

// cleanup deletes the scan definition this run created (its results stay)
// and any rollover scan Tenable.sc created for it: when a scan reaches its
// maximum duration, Tenable.sc creates a rollover scan whatever the timeout
// action (user guide, "Active Scan Settings").
func (r *scanRun) cleanup() {
	if r.defID == "" && r.resultID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), cleanupTimeout)
	defer cancel()
	if r.defID != "" {
		if err := r.client.DeleteScan(ctx, r.defID); err != nil {
			r.deleteErr = sanitizeText(err.Error(), maxErrorMsgBytes)
			r.e.logf("tenable.sc %s: deleting scan definition %s failed: %v", r.job.inst.Name, r.defID, err)
		} else {
			r.deleted = true
		}
	}
	name := "openctem-" + sanitizeIdentifier(r.cmdID)
	ids, err := r.client.FindRollovers(ctx, name)
	if err != nil {
		r.e.logf("tenable.sc %s: could not look for rollover scans of %s: %v", r.job.inst.Name, name, err)
		return
	}
	for _, id := range ids {
		if id == r.defID {
			continue
		}
		if err := r.client.DeleteScan(ctx, id); err != nil {
			r.e.logf("tenable.sc %s: deleting rollover scan %s failed: %v", r.job.inst.Name, id, err)
			continue
		}
		r.rollovers++
	}
}

// pull reads the scan result's findings and hosts and pushes them.
func (r *scanRun) pull() error {
	sr := &syncRun{
		e:      &SyncExecutor{Config: r.e.Config, Pusher: r.e.Pusher, Logf: r.e.Logf, now: r.e.now},
		client: r.client, cmdID: r.cmdID, ctx: r.ctx,
		job: &syncJob{
			inst: r.job.inst, mode: ModeFull, minSeverity: r.job.minSeverity,
			include:      map[string]bool{IncludeVulns: true, IncludeHosts: true, IncludePlugins: true},
			repositories: []int{r.job.repoID},
			scanResultID: r.resultID, coverage: r.coverage,
		},
		mapper:   &mapper{now: r.e.clock(), plugins: map[string]*plugin{}},
		emitted:  map[string]bool{},
		ipSeen:   map[string]*hostSeen{},
		version:  r.version,
		assessed: r.assessed,
	}
	if r.job.hostChecks {
		sr.evidence = newHostEvidence()
	}
	if err := sr.queries(sr.vulnQueries("individual"), stateOpen); err != nil {
		return fmt.Errorf("read scan result %s: %w", r.resultID, err)
	}
	if err := sr.flush(); err != nil {
		return err
	}
	if err := sr.hosts(); err != nil {
		return fmt.Errorf("read scan result %s hosts: %w", r.resultID, err)
	}
	if err := sr.flush(); err != nil {
		return err
	}
	if r.job.hostChecks {
		if err := sr.scanHostChecks(r.job.policyID, r.reimported); err != nil {
			return fmt.Errorf("host checks of scan result %s: %w", r.resultID, err)
		}
		r.hostChecks, r.evidenceWarnings = sr.counts.hostChecks, sr.evidenceWarnings
	}
	r.open, r.hosts, r.plugins, r.reports = sr.counts.open, sr.counts.hosts, sr.counts.plugins, sr.counts.reports
	return nil
}

func (r *scanRun) metadata() map[string]any {
	md := map[string]any{
		"connector":           ToolName,
		"instance":            r.job.inst.Name,
		"tenable_version":     r.version,
		"scan_result_id":      r.resultID,
		"scan_status":         r.state.Status,
		"import_status":       r.state.ImportStatus,
		"coverage":            r.coverage,
		"targets":             len(r.job.targets),
		"addresses":           r.job.addresses,
		"policy_id":           r.job.policyID,
		"repository_id":       r.job.repoID,
		"hosts":               r.hosts,
		"open":                r.open,
		"plugins":             r.plugins,
		"reports":             r.reports,
		"stopped":             r.stopped,
		"timed_out":           r.timedOut,
		"definition_deleted":  r.deleted,
		"resumed":             r.resumed,
		"rotation_repository": r.job.rotation,
		"assessed_targets":    r.counts.assessed,
		"unreachable_targets": r.counts.unreachable,
		"unfinished_targets":  r.counts.unfinished,
	}
	if r.job.hostChecks {
		md["host_checks"] = r.hostChecks
		if len(r.evidenceWarnings) > 0 {
			md["host_check_warnings"] = r.evidenceWarnings
		}
	}
	if r.state.TotalIPs > 0 {
		md["completed_ips"] = r.state.CompletedIPs
		md["total_ips"] = r.state.TotalIPs
	}
	if r.job.zoneID > 0 {
		md["zone_id"] = r.job.zoneID
	}
	if r.recycledFrom != "" {
		md["recycled_repository_id"] = r.recycledFrom
	}
	if r.job.rotation {
		md["rotation_mode"] = r.job.mode
	}
	if r.purged > 0 {
		md["purged_addresses"] = r.purged
		md["purged_repository_name"] = r.purgedRepo
		md["purged_repository_id"] = r.purgedRepoID
		if r.licenceLag {
			md["licence_count_pending"] = true //nolint:misspell // the connector's published wire spelling
		}
	}
	if r.rotationRepo != nil {
		md["rotation_repository_id"] = r.rotationRepo.id()
		md["rotation_repository_name"] = r.rotationRepo.Name
	}
	if r.reimported {
		md["reimported"] = true
	}
	if r.rollovers > 0 {
		md["rollover_scans_deleted"] = r.rollovers
	}
	if r.state.TotalChecks > 0 {
		md["completed_checks"] = r.state.CompletedChecks
		md["total_checks"] = r.state.TotalChecks
	}
	if r.license != nil {
		md["licensed_ips"] = r.license.LicensedIPs
		md["active_ips"] = r.license.ActiveIPs
		md["license_status"] = r.license.Status
		md["license_source"] = r.license.Source
	}
	if r.licenseAfter != nil {
		md["licensed_ips"] = r.licenseAfter.LicensedIPs
		md["active_ips_before"] = md["active_ips"]
		md["active_ips"] = r.licenseAfter.ActiveIPs
	}
	if r.deleteErr != "" {
		md["warnings"] = []string{"the scan definition could not be deleted: " + r.deleteErr}
	}
	return md
}
