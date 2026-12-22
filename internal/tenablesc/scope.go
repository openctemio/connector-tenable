package tenablesc

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/openctemio/sdk-go/pkg/ctis"
)

// The scope pull: what Tenable.sc is set to scan, read only. It reports the
// scan definitions that import into an allowed repository, and only what
// those refer to (their asset lists, repositories and zones). Everything
// else this key can see, such as another team's scans, stays here and is
// only counted.
//
// The scope goes to the platform in numbered parts, as report extension
// io.openctem/source_scope. A kind the key cannot read is a gap: the
// platform then treats what is absent as unknown, never as removed. A
// failure here never fails the sync; the platform keeps the last scope.

const (
	sourceScopeKey     = "source_scope"
	sourceScopeVersion = 1

	kindScan       = "scan"
	kindAssetList  = "asset_list"
	kindRepository = "repository"
	kindZone       = "scan_zone"

	gapForbidden = "forbidden"
	gapFailed    = "failed"
	gapTruncated = "truncated"

	maxScopeScans      = 5000
	maxScopeAssetLists = 10000
	maxScopeRanges     = 50000
	maxScopeNames      = 100000
	maxScopeDefinition = 4096
	maxScopeRefs       = 1000

	// Limits of one part. A report extension may hold 64 KiB.
	maxScopePartBytes   = 44 << 10
	maxScopePartEntries = 1500
	maxScopeParts       = 1000

	// mergeRangesAbove: a longer list is written as its merged ranges.
	mergeRangesAbove = 500

	// ownScanPrefix starts the name of every scan this connector creates.
	ownScanPrefix = "openctem-"
)

type scopeObject struct {
	Kind         string   `json:"kind"`
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Type         string   `json:"type,omitempty"`
	Ranges       []string `json:"ranges,omitempty"`
	Names        []string `json:"names,omitempty"`
	Definition   string   `json:"definition,omitempty"`
	AssetListIDs []string `json:"asset_list_ids,omitempty"`
	PolicyID     string   `json:"policy_id,omitempty"`
	RepositoryID string   `json:"repository_id,omitempty"`
	ZoneID       string   `json:"zone_id,omitempty"`
	Schedule     string   `json:"schedule,omitempty"`
	Incomplete   bool     `json:"incomplete,omitempty"`
}

type scopeGap struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Count  int    `json:"count,omitempty"`
}

type scopePart struct {
	V       int           `json:"v"`
	Part    int           `json:"part"`
	Parts   int           `json:"parts"`
	Objects []scopeObject `json:"objects,omitempty"`
	Gaps    []scopeGap    `json:"gaps,omitempty"`
}

// scopeResult is what the pull did, for the command result.
type scopeResult struct {
	off            bool
	parts, objects int
	gaps           []scopeGap
	// otherScans: scan definitions into repositories that are not allowed.
	// extraRepositories: repositories this key reads beyond the allowed.
	otherScans, extraRepositories int
	err                           string
}

func (s *scopeResult) metadata(md map[string]any) {
	if s == nil {
		return
	}
	m := map[string]any{"parts": s.parts, "objects": s.objects, "other_scans": s.otherScans,
		"extra_repositories": s.extraRepositories}
	if s.off {
		m["off"] = true
	}
	if len(s.gaps) > 0 {
		m["gaps"] = s.gaps
	}
	if s.err != "" {
		m["error"] = s.err
	}
	md["scope"] = m
}

// scopeBuilder collects the objects within the caps.
type scopeBuilder struct {
	objects       []scopeObject
	gaps          []scopeGap
	ranges, names int
}

// gap records why a kind is not complete, once per kind and reason.
func (b *scopeBuilder) gap(kind, reason string, count int) {
	for i := range b.gaps {
		if b.gaps[i].Kind == kind && b.gaps[i].Reason == reason {
			b.gaps[i].Count += count
			return
		}
	}
	b.gaps = append(b.gaps, scopeGap{Kind: kind, Reason: reason, Count: count})
}

func (b *scopeBuilder) failed(kind string, err error) {
	if errors.Is(err, ErrForbidden) {
		b.gap(kind, gapForbidden, 0)
		return
	}
	b.gap(kind, gapFailed, 0)
}

// add keeps an object, cutting its entries at the caps (then incomplete).
func (b *scopeBuilder) add(o scopeObject) {
	cut := func(in []string, used *int, limit int) []string {
		if left := max(limit-*used, 0); len(in) > left {
			b.gap(o.Kind, gapTruncated, len(in)-left)
			o.Incomplete = true
			in = in[:left]
		}
		*used += len(in)
		return in
	}
	o.Ranges = cut(o.Ranges, &b.ranges, maxScopeRanges)
	o.Names = cut(o.Names, &b.names, maxScopeNames)
	b.objects = append(b.objects, o)
}

// pushScope reads and reports the scope. Only a cancelled job or a refused
// push is an error.
func (r *syncRun) pushScope() error {
	r.scope = &scopeResult{}
	if r.job.inst.Allow.NoScope {
		r.scope.off = true
		return nil
	}
	b := &scopeBuilder{}
	r.readScope(b)
	if err := r.ctx.Err(); err != nil {
		return err
	}
	r.scope.gaps = b.gaps
	parts, err := splitScope(b.objects, b.gaps)
	if err != nil {
		// Never a part of a scope as if it were all of it.
		r.scope.err = sanitizeText(err.Error(), 200)
		r.e.logf("tenable.sc %s: scope not reported: %v", r.job.inst.Name, err)
		return nil
	}
	r.scope.objects = len(b.objects)
	for _, p := range parts {
		r.scopePart = &p
		if err := r.flush(); err != nil {
			return fmt.Errorf("scope part %d of %d: %w", p.Part, p.Parts, err)
		}
		r.scope.parts++
	}
	return nil
}

// readScope fills b from Tenable.sc.
func (r *syncRun) readScope(b *scopeBuilder) {
	allow := r.job.inst.Allow
	usedZones, usedLists, usedRepos := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, id := range r.job.repositories {
		usedRepos[fmt.Sprint(id)] = true
	}
	scans, err := r.client.ScopeScans(r.ctx)
	if err != nil {
		b.failed(kindScan, err)
	}
	slices.SortFunc(scans, func(a, c scopeScan) int { return compareIDs(string(a.ID), string(c.ID)) })
	kept := 0
	for i := range scans {
		s := &scans[i]
		repo := repoIDOf(s.Repository)
		if strings.HasPrefix(s.Name, ownScanPrefix) {
			continue // a scan this connector launched, deleted when it ends
		}
		if !allow.AllowsRepository(repo) || !slices.Contains(r.job.repositories, repo) {
			r.scope.otherScans++
			continue
		}
		if kept >= maxScopeScans {
			b.gap(kindScan, gapTruncated, 1)
			continue
		}
		kept++
		o := scopeObject{Kind: kindScan, ID: numericID(string(s.ID)), Name: sanitizeText(s.Name, 255),
			PolicyID: numericID(string(s.Policy.ID)), RepositoryID: fmt.Sprint(repo), ZoneID: numericID(string(s.Zone.ID)),
			Schedule: sanitizeText(joinNonEmpty(" ", s.Schedule.Type, s.Schedule.RepeatRule), 255)}
		var bad int
		o.Ranges, o.Names, bad = parseTargets(s.IPList)
		o.Incomplete = bad > 0
		for _, a := range s.Assets {
			id := numericID(string(a.ID))
			switch {
			case id == "":
				o.Incomplete = true
			case len(o.AssetListIDs) >= maxScopeRefs:
				o.Incomplete = true
			default:
				o.AssetListIDs = append(o.AssetListIDs, id)
				usedLists[id] = true
			}
		}
		if o.ZoneID != "" {
			usedZones[o.ZoneID] = true
		}
		b.add(o)
	}
	r.readScopeLists(b, usedLists)
	r.readScopeContext(b, usedRepos, usedZones)
}

// readScopeLists reads the asset lists the reported scans use.
func (r *syncRun) readScopeLists(b *scopeBuilder, used map[string]bool) {
	ids := sortedKeys(used)
	slices.SortFunc(ids, compareIDs)
	for i, id := range ids {
		if i >= maxScopeAssetLists {
			b.gap(kindAssetList, gapTruncated, len(ids)-i)
			return
		}
		l, err := r.client.AssetList(r.ctx, id)
		if err != nil {
			if r.ctx.Err() != nil {
				return
			}
			b.failed(kindAssetList, err)
			continue
		}
		o := scopeObject{Kind: kindAssetList, ID: id, Name: sanitizeText(l.Name, 255), Type: sanitizeIdentifier(strings.ToLower(l.Type))}
		var bad int
		switch o.Type {
		case "static":
			o.Ranges, o.Names, bad = parseTargets(l.TypeFields.DefinedIPs)
		case "dnsname":
			o.Ranges, o.Names, bad = parseTargets(l.TypeFields.DefinedDNSNames)
		default:
			// A computed list is what it resolves to in the repositories
			// this connector may read.
			if rules := strings.TrimSpace(string(l.TypeFields.Rules)); rules != "" && rules != "null" {
				o.Definition = sanitizeText(rules, maxScopeDefinition)
			}
			var text []string
			for _, v := range l.ViewableIPs {
				if slices.Contains(r.job.repositories, repoIDOf(v.Repository)) {
					text = append(text, v.IPList)
				}
			}
			o.Ranges, o.Names, bad = parseTargets(strings.Join(text, "\n"))
			if l.ViewableIPs == nil {
				bad++ // not told: unknown, not empty
			}
		}
		o.Incomplete = bad > 0
		b.add(o)
	}
}

// readScopeContext reads the repositories and zones the reported scans use:
// where results may land and what a scanner may reach.
func (r *syncRun) readScopeContext(b *scopeBuilder, usedRepos, usedZones map[string]bool) {
	repos, err := r.client.ScopeRepositories(r.ctx)
	if err != nil {
		b.failed(kindRepository, err)
	}
	for i := range repos {
		id := numericID(string(repos[i].ID))
		if !usedRepos[id] {
			if n := repoIDOf(namedRef{ID: repos[i].ID}); n > 0 && !r.job.inst.Allow.AllowsRepository(n) {
				r.scope.extraRepositories++
			}
			continue
		}
		ranges, names, bad := parseTargets(repos[i].TypeFields.IPRange)
		b.add(scopeObject{Kind: kindRepository, ID: id, Name: sanitizeText(repos[i].Name, 255),
			Type: sanitizeIdentifier(repos[i].DataFormat), Ranges: ranges, Incomplete: bad > 0 || len(names) > 0})
	}
	if len(usedZones) == 0 {
		return
	}
	zones, err := r.client.ScopeZones(r.ctx)
	if err != nil {
		b.failed(kindZone, err)
		return
	}
	for i := range zones {
		id := numericID(string(zones[i].ID))
		if !usedZones[id] {
			continue
		}
		delete(usedZones, id)
		ranges, names, bad := parseTargets(zones[i].IPList)
		b.add(scopeObject{Kind: kindZone, ID: id, Name: sanitizeText(zones[i].Name, 255), Ranges: ranges, Incomplete: bad > 0 || len(names) > 0})
	}
	if len(usedZones) > 0 {
		b.gap(kindZone, gapForbidden, len(usedZones)) // used by a scan, not shown to this key
	}
}

func compareIDs(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) }

type addrRange struct{ first, last netip.Addr }

func (a addrRange) String() string {
	if a.first == a.last {
		return a.first.String()
	}
	return a.first.String() + "-" + a.last.String()
}

// parseTargets reads a Tenable.sc address list: addresses, CIDR blocks,
// first-last ranges and DNS names, separated by commas, semicolons or white
// space ("name[address]" names both). bad counts what it could not read.
func parseTargets(text string) (ranges, names []string, bad int) {
	seen := map[string]bool{}
	var parsed []addrRange
	addRange := func(s string) bool {
		out, rg, ok := parseRange(s)
		if ok && !seen[out] {
			seen[out] = true
			ranges, parsed = append(ranges, out), append(parsed, rg)
		}
		return ok
	}
	addName := func(s string) bool {
		n := normalizeHostName(s)
		if n == "" || !strings.ContainsFunc(n, unicode.IsLetter) {
			return false
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
		return true
	}
	for _, f := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || c == ';' || unicode.IsSpace(c) }) {
		if name, addr, ok := strings.Cut(strings.TrimSuffix(f, "]"), "["); ok {
			okName, okAddr := addName(name), addRange(addr)
			if !okName || !okAddr {
				bad++
			}
			continue
		}
		if !addRange(f) && !addName(f) {
			bad++
		}
	}
	if len(ranges) > mergeRangesAbove {
		ranges = mergeRanges(parsed)
	}
	return ranges, names, bad
}

// parseRange reads one address, CIDR block or first-last range and returns
// its canonical spelling.
func parseRange(s string) (string, addrRange, bool) {
	if a, b, ok := strings.Cut(s, "-"); ok {
		first, err1 := netip.ParseAddr(a)
		last, err2 := netip.ParseAddr(b)
		if err1 != nil || err2 != nil || first.Zone() != "" || last.Zone() != "" {
			return "", addrRange{}, false
		}
		first, last = first.Unmap(), last.Unmap()
		if first.Is4() != last.Is4() || last.Less(first) {
			return "", addrRange{}, false
		}
		rg := addrRange{first, last}
		return rg.String(), rg, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", addrRange{}, false
		}
		a = a.Unmap()
		return a.String(), addrRange{a, a}, true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return "", addrRange{}, false
	}
	p = p.Masked()
	raw := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	last, _ := netip.AddrFromSlice(raw)
	return p.String(), addrRange{p.Addr(), last}, true
}

// mergeRanges writes the same addresses in the fewest ranges.
func mergeRanges(in []addrRange) []string {
	slices.SortFunc(in, func(a, b addrRange) int { return cmp.Or(a.first.Compare(b.first), a.last.Compare(b.last)) })
	var out []string
	cur := in[0]
	for _, r := range in[1:] {
		next := cur.last.Next()
		if r.first.BitLen() == cur.last.BitLen() && (!cur.last.Less(r.first) || (next.IsValid() && next == r.first)) {
			if cur.last.Less(r.last) {
				cur.last = r.last
			}
			continue
		}
		out = append(out, cur.String())
		cur = r
	}
	return append(out, cur.String())
}

// splitScope cuts the scope into parts that fit a report extension. An
// object with more entries than one part holds continues, under the same
// kind and id, in the next.
func splitScope(objects []scopeObject, gaps []scopeGap) ([]scopePart, error) {
	parts := []scopePart{{V: sourceScopeVersion, Gaps: gaps}}
	size, entries := 1024, 0
	for _, o := range objects {
		rest := o
		for first := true; first || len(rest.Ranges)+len(rest.Names) > 0; first = false {
			piece := scopeObject{Kind: o.Kind, ID: o.ID, Incomplete: o.Incomplete}
			if first {
				piece = o
				piece.Ranges, piece.Names = nil, nil
			}
			head, err := json.Marshal(piece)
			if err != nil {
				return nil, err
			}
			if size+len(head)+64 > maxScopePartBytes || entries >= maxScopePartEntries {
				parts = append(parts, scopePart{V: sourceScopeVersion})
				size, entries = 1024, 0
			}
			size += len(head) + 64
			take := func(in []string) (taken, left []string) {
				n := 0
				for n < len(in) && entries < maxScopePartEntries && size+len(in[n])+3 <= maxScopePartBytes {
					size += len(in[n]) + 3
					entries++
					n++
				}
				return in[:n], in[n:]
			}
			piece.Ranges, rest.Ranges = take(rest.Ranges)
			piece.Names, rest.Names = take(rest.Names)
			last := &parts[len(parts)-1]
			last.Objects = append(last.Objects, piece)
		}
	}
	if len(parts) > maxScopeParts {
		return nil, fmt.Errorf("the scope needs %d parts, more than %d", len(parts), maxScopeParts)
	}
	for i := range parts {
		parts[i].Part, parts[i].Parts = i+1, len(parts)
	}
	return parts, nil
}

// attachScope puts a part on a report.
func attachScope(report *ctis.Report, p *scopePart) {
	if p != nil {
		report.Extensions.Set(ctis.OpenCTEMNamespace, sourceScopeKey, *p)
	}
}
