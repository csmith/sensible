package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"chameth.com/x/text"
	"github.com/tailscale/hujson"

	"chameth.com/sensible/internal/config"
)

// tailnetProvider is a tailnet whose policy file and nodes sensible manages.
type tailnetProvider interface {
	// Policy is the policy file as written, with a version to check
	// SetPolicy against.
	Policy(ctx context.Context) (policy []byte, etag string, err error)
	ValidatePolicy(ctx context.Context, policy []byte) error
	// SetPolicy replaces the policy file, failing with errPolicyChanged if
	// it's no longer at the version etag.
	SetPolicy(ctx context.Context, policy []byte, etag string) error
	Nodes(ctx context.Context) ([]tailnetNode, error)
	DisableKeyExpiry(ctx context.Context, id string) error
	DeleteNode(ctx context.Context, id string) error
}

// tailnetNode is a node on the tailnet, named by its lower-case machine name.
type tailnetNode struct {
	id, name          string
	addresses         []string
	keyExpiryDisabled bool
	nodeKey           string
	// lockError is set when tailnet lock doesn't accept the node's
	// signature, such as when it hasn't been signed.
	lockError string
}

func newTailnetProvider(s config.TailnetSettings) (tailnetProvider, error) {
	switch s.Provider {
	case "tailscale":
		return newTailscale(s.Tailscale)
	case "":
		return nil, errors.New("sensible.yml: tailnet.provider isn't set")
	default:
		return nil, fmt.Errorf("sensible.yml: tailnet.provider: unknown provider %q", s.Provider)
	}
}

// policySections are the sections of the policy file sensible owns, in the
// order they're written.
var policySections = []string{"grants", "ipsets"}

// tailnetPlan is what an apply changes on the tailnet.
type tailnetPlan struct {
	provider tailnetProvider
	declared config.TailnetDeclared
	// policy is the live policy file and etag its version, which the new one
	// is made from.
	policy []byte
	etag   string
	// sections are the sections that change, and updated the policy with
	// them changed.
	sections []policySection
	updated  []byte
	// expiry are the nodes whose key expiry is to be turned off.
	expiry []tailnetNode
	// waiting are the declared nodes something names that aren't on the
	// tailnet yet, which are added once they are.
	waiting   []string
	warnings  []string
	errs      []error
	unchanged int
}

// policySection is a change to one section of the policy file, as written:
// before is empty when the file doesn't have it.
type policySection struct {
	name          string
	before, after string
}

// planTailnet works out the changes the tailnet needs, from the whole
// configuration, whichever hosts are in the run.
func (r *Runner) planTailnet(ctx context.Context) tailnetPlan {
	var p tailnetPlan
	declared, err := r.TailnetDeclared()
	if err != nil {
		p.errs = append(p.errs, err)
		return p
	}
	p.declared = declared
	if p.provider, err = r.Tailnet(r.TailnetSettings); err != nil {
		p.errs = append(p.errs, err)
		return p
	}
	if p.policy, p.etag, err = p.provider.Policy(ctx); err != nil {
		p.errs = append(p.errs, fmt.Errorf("reading the policy file: %w", err))
		return p
	}
	nodes, err := p.provider.Nodes(ctx)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("listing nodes: %w", err))
		return p
	}
	byName := nodesByName(nodes)

	u, errs := updatePolicy(p.policy, declared, byName)
	if len(errs) > 0 {
		p.errs = append(p.errs, errs...)
		return p
	}
	p.updated, p.sections, p.waiting = u.policy, u.sections, u.waiting
	p.unchanged = len(declaredSections(declared)) - len(p.sections)
	for _, name := range namedNodes(declared) {
		n, ok := byName[name]
		if !ok {
			continue
		}
		if !n.keyExpiryDisabled {
			p.expiry = append(p.expiry, n)
		} else {
			p.unchanged++
		}
		if w := lockWarning(n); w != "" {
			p.warnings = append(p.warnings, w)
		}
	}
	p.warnings = append(p.warnings, r.unnamedNodeWarnings(declared, byName)...)
	if err := r.rememberNodes(declared, byName); err != nil {
		p.errs = append(p.errs, fmt.Errorf("saving tailnet state: %w", err))
	}
	return p
}

func (r *Runner) saveTailnetState(s config.TailnetState) error {
	if r.SaveTailnetState == nil {
		return nil
	}
	if slices.Equal(s.Nodes, r.TailnetState.Nodes) && slices.Equal(s.Ignored, r.TailnetState.Ignored) {
		return nil
	}
	if err := r.SaveTailnetState(s); err != nil {
		return err
	}
	r.TailnetState = s
	return nil
}

// rememberNodes records the declared nodes on the tailnet, so prune can
// offer them once they're no longer declared.
func (r *Runner) rememberNodes(declared config.TailnetDeclared, byName map[string]tailnetNode) error {
	s := config.TailnetState{Nodes: slices.Clone(r.TailnetState.Nodes), Ignored: r.TailnetState.Ignored}
	for name := range declared.Nodes {
		if _, ok := byName[name]; ok && !slices.Contains(s.Nodes, name) {
			s.Nodes = append(s.Nodes, name)
		}
	}
	slices.Sort(s.Nodes)
	return r.saveTailnetState(s)
}

// unnamedNodeWarnings mention the nodes on the tailnet that the
// configuration doesn't name, other than those prune was told to ignore,
// and those a role declared that none does now.
func (r *Runner) unnamedNodeWarnings(declared config.TailnetDeclared, byName map[string]tailnetNode) []string {
	named := map[string]bool{}
	for _, name := range allNamedNodes(declared) {
		named[name] = true
	}
	var warnings []string
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		switch {
		case named[name] || slices.Contains(r.TailnetState.Ignored, name):
		case slices.Contains(r.TailnetState.Nodes, name):
			warnings = append(
				warnings,
				"node "+name+" is no longer declared; run `sensible prune` to remove it once it's not needed",
			)
		default:
			warnings = append(
				warnings,
				"node "+name+" isn't in the configuration; run `sensible prune` to remove or ignore it",
			)
		}
	}
	return warnings
}

func lockWarning(n tailnetNode) string {
	if n.lockError == "" {
		return ""
	}
	return fmt.Sprintf(
		"node %s isn't signed for tailnet lock (%s); sign it with `tailscale lock sign %s`",
		n.name,
		n.lockError,
		n.nodeKey,
	)
}

func nodesByName(nodes []tailnetNode) map[string]tailnetNode {
	byName := make(map[string]tailnetNode, len(nodes))
	for _, n := range nodes {
		byName[n.name] = n
	}
	return byName
}

// namedNodes are the nodes whose key expiry sensible turns off: those roles
// declare, and those named in IP sets, in order.
func namedNodes(declared config.TailnetDeclared) []string {
	names := slices.Collect(maps.Keys(declared.Nodes))
	for _, members := range declared.IPSets {
		for _, m := range members {
			if config.IsTailnetNode(m) {
				names = append(names, strings.ToLower(m))
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// allNamedNodes are namedNodes with those grants name.
func allNamedNodes(declared config.TailnetDeclared) []string {
	names := namedNodes(declared)
	for _, g := range declared.Grants {
		for _, s := range append([]string{g.Target}, g.From...) {
			if config.IsTailnetNode(s) {
				names = append(names, strings.ToLower(s))
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// declaredSections are the sections of the policy file something is
// declared for. The others are left alone.
func declaredSections(declared config.TailnetDeclared) []string {
	var sections []string
	if len(declared.Grants) > 0 {
		sections = append(sections, "grants")
	}
	if len(declared.IPSets) > 0 {
		sections = append(sections, "ipsets")
	}
	return sections
}

// updatePolicy writes the declared sections, with the nodes on the tailnet,
// into policy, returning it with the sections that changed, and the declared
// nodes left out as they aren't on the tailnet yet.
func updatePolicy(
	policy []byte,
	declared config.TailnetDeclared,
	nodes map[string]tailnetNode,
) (policyUpdate, []error) {
	res := &nodeResolver{
		nodes:    nodes,
		declared: declared.Nodes,
		waiting:  map[string]bool{},
	}
	want := map[string][]byte{}
	for _, name := range declaredSections(declared) {
		switch name {
		case "grants":
			grants, err := res.grants(declared.Grants)
			if err != nil {
				return policyUpdate{}, []error{err}
			}
			section, err := grantsSection(grants)
			if err != nil {
				return policyUpdate{}, []error{err}
			}
			want[name] = section
		case "ipsets":
			want[name] = ipsetsSection(res.ipsets(declared.IPSets))
		}
	}
	if len(res.errs) > 0 {
		return policyUpdate{}, res.errs
	}
	updated, sections, err := splicePolicy(policy, want)
	if err != nil {
		return policyUpdate{}, []error{err}
	}
	return policyUpdate{policy: updated, sections: sections, waiting: slices.Sorted(maps.Keys(res.waiting))}, nil
}

// policyUpdate is the policy file with the declared sections written into
// it, the sections that changed, and the declared nodes left out as they
// aren't on the tailnet yet.
type policyUpdate struct {
	policy   []byte
	sections []policySection
	waiting  []string
}

// nodeResolver turns the nodes grants and IP sets name into their addresses.
type nodeResolver struct {
	nodes    map[string]tailnetNode
	declared map[string][]string
	waiting  map[string]bool
	errs     []error
}

// policyEntry is a string in the policy file, with a comment beside it.
type policyEntry struct {
	value, comment string
}

// resolve gives what s stands for in the policy file: a node's addresses,
// with its name beside them, or s as written. It's false for a node that's
// declared but not on the tailnet yet, or one that's neither.
func (r *nodeResolver) resolve(s, where string) ([]policyEntry, bool) {
	if !config.IsTailnetNode(s) {
		return []policyEntry{
			{value: s},
		}, true
	}
	name := strings.ToLower(s)
	n, ok := r.nodes[name]
	if !ok {
		if _, declared := r.declared[name]; declared {
			r.waiting[name] = true
		} else {
			err := fmt.Errorf(
				"%s names node %s, which isn't on the tailnet, and no role declares it in tailnet_nodes",
				where,
				s,
			)
			if !slices.ContainsFunc(r.errs, func(e error) bool { return e.Error() == err.Error() }) {
				r.errs = append(r.errs, err)
			}
		}
		return nil, false
	}
	var entries []policyEntry
	for _, a := range n.addresses {
		// The API is trusted, but it's going into the policy file.
		if addr, err := netip.ParseAddr(a); err == nil {
			entries = append(entries, policyEntry{value: addr.String(), comment: name})
		}
	}
	if len(entries) == 0 {
		r.errs = append(r.errs, fmt.Errorf("%s names node %s, which has no addresses", where, s))
		return nil, false
	}
	return entries, true
}

// policyGrant is a grant as it's written to the policy file.
type policyGrant struct {
	src, dst []policyEntry
	ip       []string
	app      map[string][]any
}

// grants merges the declared grants of the same target, ports and
// capabilities into one, leaving out sources that aren't on the tailnet
// yet, and the grants whose target or every source isn't.
func (r *nodeResolver) grants(declared []config.TailnetGrant) ([]policyGrant, error) {
	type merged struct {
		target string
		ip     []string
		app    map[string][]any
		appKey string
		from   []string
		where  string
	}
	byKey := map[string]*merged{}
	for _, g := range declared {
		ip := slices.Sorted(slices.Values(g.IP))
		ip = slices.Compact(ip)
		var appKey []byte
		if len(g.App) > 0 {
			var err error
			if appKey, err = json.Marshal(g.App); err != nil {
				return nil, fmt.Errorf("%s: %s: app: %w", g.Source, g.Target, err)
			}
		}
		key := strings.Join([]string{g.Target, strings.Join(ip, "\x00"), string(appKey)}, "\x01")
		m, ok := byKey[key]
		if !ok {
			m = &merged{target: g.Target, ip: ip, app: g.App, appKey: string(appKey), where: g.Source}
			byKey[key] = m
		}
		for _, f := range g.From {
			if !slices.Contains(m.from, f) {
				m.from = append(m.from, f)
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(byKey), func(a, b string) int {
		ma, mb := byKey[a], byKey[b]
		return cmpStrings(
			[]string{ma.target, strings.Join(ma.ip, ","), ma.appKey},
			[]string{mb.target, strings.Join(mb.ip, ","), mb.appKey},
		)
	})
	out := make([]policyGrant, 0, len(keys))
	for _, key := range keys {
		m := byKey[key]
		dst, ok := r.resolve(m.target, m.where)
		var src []policyEntry
		for _, f := range slices.Sorted(slices.Values(m.from)) {
			if entries, found := r.resolve(f, m.where); found {
				src = append(src, entries...)
			}
		}
		if !ok || len(src) == 0 {
			continue
		}
		out = append(out, policyGrant{src: src, dst: dst, ip: m.ip, app: m.app})
	}
	return out, nil
}

func cmpStrings(a, b []string) int {
	for i := range a {
		if c := strings.Compare(a[i], b[i]); c != 0 {
			return c
		}
	}
	return 0
}

type policyIPSet struct {
	name    string
	members []policyEntry
}

// ipsets resolves the IP sets' members, leaving out nodes that aren't on
// the tailnet yet.
func (r *nodeResolver) ipsets(declared map[string][]string) []policyIPSet {
	out := make([]policyIPSet, 0, len(declared))
	for _, name := range slices.Sorted(maps.Keys(declared)) {
		set := policyIPSet{name: name}
		for _, m := range declared[name] {
			entries, _ := r.resolve(m, "IP set "+name)
			for _, e := range entries {
				if !slices.Contains(set.members, e) {
					set.members = append(set.members, e)
				}
			}
		}
		out = append(out, set)
	}
	return out
}

// grantsSection writes the grants as the value of the policy file's grants,
// indented to go one level into the file.
func grantsSection(grants []policyGrant) ([]byte, error) {
	var b strings.Builder
	if len(grants) == 0 {
		return []byte("[]"), nil
	}
	b.WriteString("[\n")
	for _, g := range grants {
		b.WriteString("\t\t{\n")
		writeEntries(&b, "\t\t\t", `"src"`, g.src)
		writeEntries(&b, "\t\t\t", `"dst"`, g.dst)
		if len(g.ip) > 0 {
			quoted := make([]string, len(g.ip))
			for i, ip := range g.ip {
				quoted[i] = string(hujson.String(ip))
			}
			b.WriteString("\t\t\t\"ip\": [" + strings.Join(quoted, ", ") + "],\n")
		}
		if len(g.app) > 0 {
			app, err := json.MarshalIndent(g.app, "\t\t\t", "\t")
			if err != nil {
				return nil, err
			}
			b.WriteString("\t\t\t\"app\": " + string(app) + ",\n")
		}
		b.WriteString("\t\t},\n")
	}
	b.WriteString("\t]")
	return []byte(b.String()), nil
}

func ipsetsSection(sets []policyIPSet) []byte {
	if len(sets) == 0 {
		return []byte("{}")
	}
	var b strings.Builder
	b.WriteString("{\n")
	for _, s := range sets {
		writeEntries(&b, "\t\t", string(hujson.String("ipset:"+s.name)), s.members)
	}
	b.WriteString("\t}")
	return []byte(b.String())
}

// writeEntries writes a member of an object whose value is a list of
// entries, one to a line with its comment, at the indent.
func writeEntries(b *strings.Builder, indent, key string, entries []policyEntry) {
	if len(entries) == 0 {
		b.WriteString(indent + key + ": [],\n")
		return
	}
	b.WriteString(indent + key + ": [\n")
	for _, e := range entries {
		b.WriteString(indent + "\t" + string(hujson.String(e.value)) + ",")
		if e.comment != "" {
			b.WriteString(" // " + e.comment)
		}
		b.WriteString("\n")
	}
	b.WriteString(indent + "],\n")
}

// splicePolicy replaces the values of the top-level members of policy named
// in want, adding those it doesn't have, and leaves the rest of it as it is.
// A member whose value means the same as what's wanted is left as written.
// It returns the changed policy and the sections that changed.
func splicePolicy(policy []byte, want map[string][]byte) ([]byte, []policySection, error) {
	out := slices.Clone(policy)
	var changed []policySection
	for _, name := range policySections {
		value, ok := want[name]
		if !ok {
			continue
		}
		v, err := hujson.Parse(out)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing the policy file: %w", err)
		}
		obj, ok := v.Value.(*hujson.Object)
		if !ok {
			return nil, nil, errors.New("the policy file isn't an object")
		}
		i := slices.IndexFunc(obj.Members, func(m hujson.ObjectMember) bool {
			lit, ok := m.Name.Value.(hujson.Literal)
			return ok && lit.String() == name
		})
		if i >= 0 {
			m := obj.Members[i].Value
			before := out[m.StartOffset:m.EndOffset]
			same, err := sameJSON(before, value)
			if err != nil {
				return nil, nil, fmt.Errorf("policy file %s: %w", name, err)
			}
			if same {
				continue
			}
			changed = append(changed, policySection{name: name, before: string(before), after: string(value)})
			out = slices.Concat(out[:m.StartOffset], value, out[m.EndOffset:])
			continue
		}
		changed = append(changed, policySection{name: name, after: string(value)})
		member := []byte("\n\t\"" + name + "\": " + string(value))
		if len(obj.Members) == 0 {
			at := v.StartOffset + len("{")
			out = slices.Concat(out[:at], member, []byte(",\n"), out[at:])
			continue
		}
		at := obj.Members[len(obj.Members)-1].Value.EndOffset
		out = slices.Concat(out[:at], []byte(","), member, out[at:])
	}
	return out, changed, nil
}

// sameJSON reports whether two HuJSON values mean the same.
func sameJSON(a, b []byte) (bool, error) {
	decode := func(raw []byte) (any, error) {
		std, err := hujson.Standardize(slices.Clone(raw))
		if err != nil {
			return nil, err
		}
		d := json.NewDecoder(bytes.NewReader(std))
		d.UseNumber()
		var v any
		return v, d.Decode(&v)
	}
	va, err := decode(a)
	if err != nil {
		return false, err
	}
	vb, err := decode(b)
	if err != nil {
		return false, err
	}
	return reflect.DeepEqual(va, vb), nil
}

func (p *tailnetPlan) lines() []string {
	lines := make([]string, 0, len(p.sections)+len(p.expiry))
	for _, s := range p.sections {
		mark := "~"
		if s.before == "" {
			mark = "+"
		}
		lines = append(lines, mark+" policy "+s.name)
	}
	for _, n := range p.expiry {
		lines = append(lines, "~ node "+n.name+"  key expiry: on → off")
	}
	return lines
}

// diffs are the changes to the policy file's sections, as unified diffs.
func (s policySection) diff() string {
	before := s.before
	if before != "" {
		before += "\n"
	}
	return text.UnifiedDiff(before, s.after+"\n", 3)
}

func (p *tailnetPlan) step() crossHostStep {
	return crossHostStep{
		name:     "tailnet changes",
		changes:  len(p.sections) + len(p.expiry),
		deferred: len(p.waiting),
		apply: func(ctx context.Context, out *renderer) bool {
			out.section("Applying tailnet changes")
			return p.apply(ctx, out)
		},
	}
}

// apply makes the planned changes. With nodes waiting to join, the nodes
// are listed again first, and the policy file worked out again from the one
// that was planned against, so those that have joined since are added.
func (p *tailnetPlan) apply(ctx context.Context, out *renderer) bool {
	updated, expiry := p.updated, p.expiry
	if len(p.waiting) > 0 {
		var ok bool
		if updated, expiry, ok = p.rejoin(ctx, out); !ok {
			return false
		}
	}

	ok := true
	if !bytes.Equal(updated, p.policy) {
		ok = out.applyItem(
			"policy file",
			func() error {
				if err := p.provider.ValidatePolicy(ctx, updated); err != nil {
					return err
				}
				return p.provider.SetPolicy(ctx, updated, p.etag)
			},
		) == nil
	}
	for _, n := range expiry {
		err := out.applyItem(
			"node "+n.name+" key expiry",
			func() error { return p.provider.DisableKeyExpiry(ctx, n.id) },
		)
		ok = ok && err == nil
	}
	return ok
}

// rejoin lists the nodes again, returning the policy file worked out with
// those that have joined since the plan, and the nodes whose key expiry is
// to be turned off with theirs added.
func (p *tailnetPlan) rejoin(ctx context.Context, out *renderer) ([]byte, []tailnetNode, bool) {
	nodes, err := p.provider.Nodes(ctx)
	if err != nil {
		out.item(out.p.failure("listing nodes: " + err.Error())...)
		return nil, nil, false
	}
	byName := nodesByName(nodes)
	u, errs := updatePolicy(p.policy, p.declared, byName)
	for _, err := range errs {
		out.item(out.p.failure(err.Error())...)
	}
	if len(errs) > 0 {
		return nil, nil, false
	}
	expiry := p.expiry
	for _, name := range p.waiting {
		n, ok := byName[name]
		if !ok {
			continue
		}
		if !n.keyExpiryDisabled {
			expiry = append(expiry, n)
		}
		if w := lockWarning(n); w != "" {
			out.item(out.p.warning(w)...)
		}
	}
	for _, name := range u.waiting {
		out.item(out.p.warning("node " + name + " still hasn't joined the tailnet; it's added once it has")...)
	}
	return u.policy, expiry, true
}

// findTailnetLeftovers offers the nodes roles declared that none do now,
// and the nodes on the tailnet the configuration doesn't name, other than
// those prune was told to ignore.
func (r *Runner) findTailnetLeftovers(ctx context.Context) ([]*leftover, error) {
	declared, err := r.TailnetDeclared()
	if err != nil {
		return nil, err
	}
	provider, err := r.Tailnet(r.TailnetSettings)
	if err != nil {
		return nil, err
	}
	nodes, err := provider.Nodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing nodes: %w", err)
	}
	byName := nodesByName(nodes)
	named := map[string]bool{}
	for _, name := range allNamedNodes(declared) {
		named[name] = true
	}
	update := func(change func(*config.TailnetState)) error {
		s := config.TailnetState{
			Nodes:   slices.Clone(r.TailnetState.Nodes),
			Ignored: slices.Clone(r.TailnetState.Ignored),
		}
		change(&s)
		return r.saveTailnetState(s)
	}
	forget := func(name string) func() error {
		return func() error {
			return update(func(s *config.TailnetState) {
				s.Nodes = slices.DeleteFunc(s.Nodes, func(n string) bool { return n == name })
			})
		}
	}
	remove := func(name string, then func() error) func() error {
		return func() error {
			if n, ok := byName[name]; ok {
				if err := provider.DeleteNode(ctx, n.id); err != nil {
					return err
				}
			}
			if then != nil {
				return then()
			}
			return nil
		}
	}

	var items []*leftover
	for _, name := range r.TailnetState.Nodes {
		if _, ok := declared.Nodes[name]; ok {
			continue
		}
		items = append(items, &leftover{
			where:  "the tailnet",
			label:  "node " + name,
			remove: remove(name, forget(name)),
			forget: forget(name),
		})
	}
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		if named[name] || slices.Contains(r.TailnetState.Nodes, name) || slices.Contains(r.TailnetState.Ignored, name) {
			continue
		}
		items = append(items, &leftover{
			where:  "the tailnet",
			label:  "node " + name,
			remove: remove(name, nil),
			ignore: func() error {
				return update(func(s *config.TailnetState) {
					s.Ignored = append(s.Ignored, name)
					slices.Sort(s.Ignored)
				})
			},
		})
	}
	return items, nil
}
