package tenablesc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
)

// Read-only access to what Tenable.sc is set to scan, and to one policy's
// checks. Every request here is a GET of a constant path; ids are numeric.

// scopeScan is a scan definition.
type scopeScan struct {
	ID         flexString `json:"id"`
	Name       string     `json:"name"`
	IPList     string     `json:"ipList"`
	Assets     []namedRef `json:"assets"`
	Policy     namedRef   `json:"policy"`
	Repository namedRef   `json:"repository"`
	Zone       namedRef   `json:"zone"`
	Schedule   struct {
		Type       string `json:"type"`
		RepeatRule string `json:"repeatRule"`
	} `json:"schedule"`
}

const scopeScanFields = "id,name,ipList,assets,policy,repository,zone,schedule"

// ScopeScans lists the scan definitions this user may use or manage.
func (c *Client) ScopeScans(ctx context.Context) ([]scopeScan, error) {
	var r struct {
		Usable     []scopeScan `json:"usable"`
		Manageable []scopeScan `json:"manageable"`
	}
	if err := c.do(ctx, http.MethodGet, "/scan", url.Values{"fields": {scopeScanFields}}, nil, analysisTimeout, &r); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []scopeScan
	for _, s := range append(r.Usable, r.Manageable...) {
		id := numericID(string(s.ID))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, s)
	}
	return out, nil
}

// assetList is one asset list with the addresses it resolves to.
type assetList struct {
	ID         flexString `json:"id"`
	Name       string     `json:"name"`
	Type       string     `json:"type"`
	TypeFields struct {
		DefinedIPs      string          `json:"definedIPs"`
		DefinedDNSNames string          `json:"definedDNSNames"`
		Rules           json.RawMessage `json:"rules"`
	} `json:"typeFields"`
	// ViewableIPs are the resolved addresses, per repository.
	ViewableIPs []struct {
		Repository namedRef `json:"repository"`
		IPList     string   `json:"ipList"`
	} `json:"viewableIPs"`
}

const assetListFields = "id,name,type,typeFields,viewableIPs"

// AssetList reads one asset list.
func (c *Client) AssetList(ctx context.Context, id string) (*assetList, error) {
	if numericID(id) == "" {
		return nil, fmt.Errorf("tenable.sc: %q is not an asset list id", truncate(id, 16))
	}
	var a assetList
	if err := c.do(ctx, http.MethodGet, "/asset/"+id, url.Values{"fields": {assetListFields}}, nil, 0, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// scopeRepository is a repository and the addresses it accepts.
type scopeRepository struct {
	ID         flexString `json:"id"`
	Name       string     `json:"name"`
	DataFormat string     `json:"dataFormat"`
	TypeFields struct {
		IPRange string `json:"ipRange"`
	} `json:"typeFields"`
}

// ScopeRepositories lists the repositories this user sees.
func (c *Client) ScopeRepositories(ctx context.Context) ([]scopeRepository, error) {
	var r []scopeRepository
	if err := c.do(ctx, http.MethodGet, "/repository", url.Values{"fields": {"id,name,dataFormat,typeFields"}}, nil, 0, &r); err != nil {
		return nil, err
	}
	return r, nil
}

// scopeZone is a scan zone and the addresses its scanners may reach.
type scopeZone struct {
	ID     flexString `json:"id"`
	Name   string     `json:"name"`
	IPList string     `json:"ipList"`
}

// ScopeZones lists the scan zones this user sees.
func (c *Client) ScopeZones(ctx context.Context) ([]scopeZone, error) {
	var r []scopeZone
	if err := c.do(ctx, http.MethodGet, "/zone", url.Values{"fields": {"id,name,ipList"}}, nil, 0, &r); err != nil {
		return nil, err
	}
	return r, nil
}

// maxPolicyEntries bounds the families and plugins kept of one policy.
const maxPolicyEntries = 5000

// PolicyFacts reads which checks a scan policy enables. A family counts as
// enabled as a whole only when Tenable.sc says so ("enabled"); a mixed one
// counts by the plugins it lists; anything else is left out and makes the
// facts incomplete, so a check is never assumed to have run.
func (c *Client) PolicyFacts(ctx context.Context, id string) (*policyFacts, error) {
	if numericID(id) == "" {
		return nil, fmt.Errorf("tenable.sc: %q is not a policy id", truncate(id, 16))
	}
	var p struct {
		Name         string  `json:"name"`
		ModifiedTime flexInt `json:"modifiedTime"`
		Families     []struct {
			Name    string `json:"name"`
			State   string `json:"state"`
			Plugins []struct {
				ID flexString `json:"id"`
			} `json:"plugins"`
		} `json:"families"`
	}
	if err := c.do(ctx, http.MethodGet, "/policy/"+id, url.Values{"fields": {"id,name,modifiedTime,families"}}, nil, 0, &p); err != nil {
		return nil, err
	}
	out := &policyFacts{id: id, name: sanitizeText(p.Name, 255), modified: int64(p.ModifiedTime), complete: len(p.Families) > 0}
	for _, f := range p.Families {
		name := sanitizeText(f.Name, capIdentifier)
		switch f.State {
		case "enabled":
			if name == "" || len(out.families) >= maxPolicyEntries {
				out.complete = false
				continue
			}
			out.families = append(out.families, name)
		case "disabled":
		case "mixed":
			if len(f.Plugins) == 0 {
				out.complete = false
			}
			for _, pl := range f.Plugins {
				pid := numericID(string(pl.ID))
				if pid == "" || len(out.plugins) >= maxPolicyEntries {
					out.complete = false
					continue
				}
				out.plugins = append(out.plugins, pid)
			}
		default:
			out.complete = false
		}
	}
	slices.Sort(out.families)
	slices.Sort(out.plugins)
	return out, nil
}

// policyIDsByName maps a policy name to its id; a name two policies share
// maps to "" (which one ran is not known).
func (c *Client) policyIDsByName(ctx context.Context) (map[string]string, error) {
	var r struct {
		Usable     []idName `json:"usable"`
		Manageable []idName `json:"manageable"`
	}
	if err := c.do(ctx, http.MethodGet, "/policy", url.Values{"fields": {"id,name"}}, nil, 0, &r); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, it := range append(r.Usable, r.Manageable...) {
		id, name := numericID(string(it.ID)), sanitizeText(it.Name, 255)
		if id == "" || name == "" {
			continue
		}
		if prev, ok := out[name]; ok && prev != id {
			out[name] = ""
			continue
		}
		out[name] = id
	}
	return out, nil
}

func repoIDOf(n namedRef) int {
	id, _ := strconv.Atoi(numericID(string(n.ID)))
	return id
}
