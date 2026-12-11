package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"chameth.com/x/file"
	"github.com/goccy/go-yaml/ast"
)

// TailnetSettings are the tailnet sensible keeps the grants, IP sets and
// nodes of, its provider's settings, and the grants and IP sets no role owns.
type TailnetSettings struct {
	// Provider names the tailnet's provider. Its settings are under its name.
	Provider  string            `yaml:"provider"`
	Tailscale TailscaleSettings `yaml:"tailscale"`
	// Grants are by what's reached, as for a role's tailnet_grants.
	Grants map[string][]TailnetGrantConfig `yaml:"grants"`
	// IPSets are the members of each IP set, by its name without "ipset:".
	IPSets map[string]Set `yaml:"ipsets"`
}

type TailscaleSettings struct {
	OAuthClientID     string `yaml:"oauth_client_id"`
	OAuthClientSecret Secret `yaml:"oauth_client_secret"`
	// Tailnet defaults to the OAuth client's own.
	Tailnet string `yaml:"tailnet"`
}

// TailnetGrantConfig is one way into what it's declared under, as a
// Tailscale grant has it.
type TailnetGrantConfig struct {
	IP   Set              `yaml:"ip"`
	App  map[string][]any `yaml:"app"`
	From Set              `yaml:"from"`
}

// TailnetNodeConfig is a node a role brings onto the tailnet.
type TailnetNodeConfig struct {
	// IPSet, if set, is an IP set the node is a member of.
	IPSet string `yaml:"ipset"`
}

// nodeName matches a node's machine name, where a grant or IP set refers to
// a node.
var nodeName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// IsTailnetNode reports whether s is a node's machine name, rather than the
// policy file's own syntax.
func IsTailnetNode(s string) bool {
	return nodeName.MatchString(s)
}

var ipsetName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func (s TailnetSettings) check() error {
	switch s.Provider {
	case "":
		if s.Tailscale != (TailscaleSettings{}) || len(s.Grants) > 0 || len(s.IPSets) > 0 {
			return errors.New("tailnet.provider isn't set")
		}
		return nil
	case "tailscale":
		if s.Tailscale.OAuthClientID == "" || s.Tailscale.OAuthClientSecret.IsZero() {
			return errors.New("tailnet.tailscale: needs an oauth_client_id and oauth_client_secret")
		}
	default:
		return fmt.Errorf("tailnet.provider: unknown provider %q", s.Provider)
	}
	if err := checkTailnetGrants(s.Grants); err != nil {
		return fmt.Errorf("tailnet.grants.%w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(s.IPSets)) {
		if !ipsetName.MatchString(name) {
			return fmt.Errorf("tailnet.ipsets: %q isn't a valid name: use letters, digits, - and _", name)
		}
		if slices.Contains(s.IPSets[name], "") {
			return fmt.Errorf("tailnet.ipsets.%s: a member is empty", name)
		}
	}
	return nil
}

func checkTailnetGrants(grants map[string][]TailnetGrantConfig) error {
	for _, target := range slices.Sorted(maps.Keys(grants)) {
		for i, g := range grants[target] {
			switch {
			case target == "":
				return errors.New(`"": a target can't be empty`)
			case len(g.From) == 0:
				return fmt.Errorf("%s[%d]: needs from", target, i)
			case len(g.IP) == 0 && len(g.App) == 0:
				return fmt.Errorf("%s[%d]: needs ip, app or both", target, i)
			case slices.Contains(g.From, ""):
				return fmt.Errorf("%s[%d].from: a source is empty", target, i)
			}
		}
	}
	return nil
}

func checkTailnetNodes(nodes map[string]TailnetNodeConfig) error {
	for _, name := range slices.Sorted(maps.Keys(nodes)) {
		if !IsTailnetNode(name) {
			return fmt.Errorf("%q isn't a machine name: use letters, digits and -", name)
		}
		if n := nodes[name]; n.IPSet != "" && !ipsetName.MatchString(n.IPSet) {
			return fmt.Errorf("%s.ipset: %q isn't a valid name: use letters, digits, - and _", name, n.IPSet)
		}
	}
	return nil
}

// Tailnet is the tailnet's settings from sensible.yml.
func (r *Repo) Tailnet() TailnetSettings {
	return r.tailnet
}

// TailnetGrant is one entry of a tailnet_grants, with what declared it.
type TailnetGrant struct {
	Target string
	TailnetGrantConfig
	// Source is e.g. "web1: role app", or "sensible.yml".
	Source string
}

// TailnetDeclared is what the whole configuration declares for the tailnet.
type TailnetDeclared struct {
	// Grants are in the order they were declared: sensible.yml's, then each
	// host's roles', by host and role.
	Grants []TailnetGrant
	// Nodes are the nodes roles bring onto the tailnet, by lower-case
	// machine name, each with the IP sets it puts itself in.
	Nodes map[string][]string
	// IPSets are sensible.yml's IP sets with the nodes that put themselves in
	// them added.
	IPSets map[string][]string
}

// TailnetDeclared gathers the tailnet grants and nodes of every host's
// roles. They're worked out without hosts' facts, so OS variants can't
// declare any, and the policy doesn't depend on which hosts are in a run.
func (r *Repo) TailnetDeclared() (TailnetDeclared, error) {
	d := TailnetDeclared{
		Nodes:  map[string][]string{},
		IPSets: map[string][]string{},
	}
	for _, name := range slices.Sorted(maps.Keys(r.tailnet.IPSets)) {
		d.IPSets[name] = slices.Clone(r.tailnet.IPSets[name])
	}
	d.addGrants(r.tailnet.Grants, "sensible.yml")
	for _, host := range slices.Sorted(maps.Keys(r.inventory.Hosts)) {
		roles, names, err := r.configRoles(host, "", nil)
		if err != nil {
			return TailnetDeclared{}, err
		}
		for _, role := range slices.Sorted(maps.Keys(roles)) {
			grants, nodes, err := r.roleTailnet(names, role, roles[role])
			if err != nil {
				return TailnetDeclared{}, fmt.Errorf("%s: role %s: %w", host, role, err)
			}
			d.addGrants(grants, host+": role "+role)
			d.addNodes(nodes)
		}
	}
	return d, nil
}

// roleTailnet is the tailnet grants and nodes a role declares on a host.
func (r *Repo) roleTailnet(
	names hostNames,
	role string,
	params RoleParams,
) (map[string][]TailnetGrantConfig, map[string]TailnetNodeConfig, error) {
	e, err := r.expandRole(names, role, "", params)
	if err != nil {
		return nil, nil, err
	}
	var grants map[string][]TailnetGrantConfig
	var nodes map[string]TailnetNodeConfig
	if err := r.decodeSetting(e.node, tailnetGrantsKey, &grants); err != nil {
		return nil, nil, err
	}
	if err := r.decodeSetting(e.node, tailnetNodesKey, &nodes); err != nil {
		return nil, nil, err
	}
	if err := checkTailnetGrants(grants); err != nil {
		return nil, nil, fmt.Errorf("%s.%w", tailnetGrantsKey, err)
	}
	if err := checkTailnetNodes(nodes); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", tailnetNodesKey, err)
	}
	return grants, nodes, nil
}

// decodeSetting decodes the named setting of node, if it has one, into v.
func (r *Repo) decodeSetting(node ast.Node, key string, v any) error {
	s := setting(node, key)
	if s == nil || isNull(s.Value) {
		return nil
	}
	if err := decode(r.keys.context(), merge(nil, s.Value), v); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

func (d *TailnetDeclared) addGrants(grants map[string][]TailnetGrantConfig, source string) {
	for _, target := range slices.Sorted(maps.Keys(grants)) {
		for _, g := range grants[target] {
			d.Grants = append(d.Grants, TailnetGrant{Target: target, TailnetGrantConfig: g, Source: source})
		}
	}
}

// addNodes adds the nodes, and adds each to the IP set it puts itself in.
func (d *TailnetDeclared) addNodes(nodes map[string]TailnetNodeConfig) {
	for _, node := range slices.Sorted(maps.Keys(nodes)) {
		lower := strings.ToLower(node)
		sets := d.Nodes[lower]
		if set := nodes[node].IPSet; set != "" && !slices.Contains(sets, set) {
			sets = append(sets, set)
			if !slices.Contains(d.IPSets[set], lower) {
				d.IPSets[set] = append(d.IPSets[set], lower)
			}
		}
		d.Nodes[lower] = sets
	}
}

const (
	tailnetGrantsKey = "tailnet_grants"
	tailnetNodesKey  = "tailnet_nodes"
)

// checkOSVariantTailnet rejects tailnet settings in an OS variant, as the
// tailnet's policy is worked out without hosts' facts.
func (r *Repo) checkOSVariantTailnet(file string) error {
	node, err := r.readLayer(file, false)
	if err != nil || node == nil {
		// Reported with the host that reads it.
		return nil
	}
	for _, key := range []string{tailnetGrantsKey, tailnetNodesKey} {
		if setting(node, key) != nil {
			return fmt.Errorf(
				"%s: %s can't go in an OS variant, as the tailnet is planned without hosts' facts",
				r.path(file),
				key,
			)
		}
	}
	return nil
}

// TailnetState is what sensible records about the tailnet: the nodes roles
// have declared that were on it, until prune removes or forgets them, and
// the nodes on it that are meant to be there without the configuration
// naming them. Both are lower-case machine names.
type TailnetState struct {
	Nodes   []string `yaml:"nodes"`
	Ignored []string `yaml:"ignored"`
}

const tailnetStateFile = "tailnet.state.yml"

func (r *Repo) readTailnetState() error {
	node, err := r.readLayer(tailnetStateFile, true)
	if err != nil || node == nil {
		return err
	}
	if err := decode(r.keys.context(), node, &r.tailnetState); err != nil {
		return fmt.Errorf("%s: %w", r.path(tailnetStateFile), err)
	}
	return nil
}

// TailnetState is the tailnet state saved by any run.
func (r *Repo) TailnetState() TailnetState {
	return r.tailnetState
}

// SaveTailnetState replaces the tailnet state.
func (r *Repo) SaveTailnetState(s TailnetState) error {
	path := r.path(tailnetStateFile)
	if len(s.Nodes) == 0 && len(s.Ignored) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		r.tailnetState = TailnetState{}
		return nil
	}
	var out strings.Builder
	out.WriteString("# Managed by sensible. Local changes will be overwritten.\n")
	for _, list := range []struct {
		key   string
		items []string
	}{
		{"nodes", s.Nodes},
		{"ignored", s.Ignored},
	} {
		if len(list.items) == 0 {
			continue
		}
		out.WriteString(list.key + ":\n")
		for _, item := range slices.Sorted(slices.Values(list.items)) {
			out.WriteString("  - " + strconv.Quote(item) + "\n")
		}
	}
	if err := file.Write(path, []byte(out.String()), 0o600); err != nil {
		return err
	}
	r.tailnetState = TailnetState{
		Nodes:   slices.Sorted(slices.Values(s.Nodes)),
		Ignored: slices.Sorted(slices.Values(s.Ignored)),
	}
	return nil
}
