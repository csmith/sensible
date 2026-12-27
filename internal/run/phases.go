package run

import (
	"maps"
	"reflect"
	"slices"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

// phase splits the host's resources into rounds when its roles depend on
// each other, or wait to be ready. Each round but the last has the resources
// of the roles in its phase and those before it, that are the same in the
// full set, then waits for its roles to be ready. A resource that roles in
// several phases build, such as a merged list, is left to the last round, as
// is anything that removes what no role declares. A parent's migration is
// finished in the first round with all of its children's stacks. The last
// round is the full set, then waits for the last phase's roles. The plan
// checks the full set and every wait, with phaseOf giving the phase of each.
// resources gives the resources of some of the roles.
func (c *compiled) phase(cfg config.Config, resources func(roles []string) (host.ResourceList, error)) error {
	last := len(cfg.Phases) - 1
	if last < 0 || (last == 0 && len(cfg.Phases[0].Ready) == 0) {
		return nil
	}
	full := c.resources
	c.phaseOf = make([]int, len(full))
	for i := range c.phaseOf {
		c.phaseOf[i] = last
	}
	var roles []string
	for k, p := range cfg.Phases[:last] {
		roles = append(roles, p.Roles...)
		some, err := resources(roles)
		if err != nil {
			return err
		}
		var round host.ResourceList
		for _, r := range some {
			// Later roles' things would look undeclared to it.
			if host.IsHostCleanUp(r) {
				continue
			}
			if !stacksInRound(r, round) {
				continue
			}
			i := slices.IndexFunc(full, func(f host.Resource) bool { return reflect.DeepEqual(f, r) })
			if i < 0 {
				continue
			}
			round = append(round, r)
			c.phaseOf[i] = min(c.phaseOf[i], k)
		}
		c.rounds = append(c.rounds, append(round, readies(p)...))
	}
	c.rounds = append(c.rounds, slices.Concat(full, readies(cfg.Phases[last])))
	c.resources = slices.Clone(full)
	for k, p := range cfg.Phases {
		for _, r := range readies(p) {
			c.resources = append(c.resources, r)
			c.phaseOf = append(c.phaseOf, k)
		}
	}
	return nil
}

// stacksInRound reports whether every stack r needs to be up first is in the
// round. A parent's migration finishes once all of its children's stacks are
// up, which may be in later phases than the parent.
func stacksInRound(r host.Resource, round host.ResourceList) bool {
	m, ok := r.(host.Migration)
	if !ok || m.Phase != host.PhaseAfter {
		return true
	}
	return !slices.ContainsFunc(
		m.Children,
		func(dir string) bool {
			return !slices.ContainsFunc(
				round,
				func(o host.Resource) bool { return o.ID() == host.ComposeStack{Dir: dir}.ID() },
			)
		},
	)
}

func readies(p config.Phase) host.ResourceList {
	out := make(host.ResourceList, 0, len(p.Ready))
	for _, role := range slices.Sorted(maps.Keys(p.Ready)) {
		out = append(out, host.Ready{Role: role, Command: p.Ready[role]})
	}
	return out
}

// planRounds picks the rounds to apply once the plan is checked. If every
// phase but the last is already fully applied, the plan's resources are
// applied as they were checked. Otherwise the rounds from the first phase
// that isn't are, and the resources of later phases that couldn't be
// checked are shown as deferred, as they may need what that phase sets up.
func (h *hostRun) planRounds() {
	if h.phaseOf == nil {
		return
	}
	last := len(h.rounds) - 1
	first := last
	for i, c := range h.checked {
		if k := h.phaseOf[i]; k >= 0 && k < first && c.Status != host.StatusInSync {
			first = k
		}
	}
	if first == last {
		h.rounds = nil
		return
	}
	for i, c := range h.checked {
		if h.phaseOf[i] > first && c.Status == host.StatusFailed {
			h.checked[i].Status, h.checked[i].Error = host.StatusDeferred, ""
		}
	}
	h.rounds = h.rounds[first:]
	if h.updatePackages {
		h.rounds[0] = slices.Concat(
			host.ResourceList{
				host.PackageUpdate{},
			},
			h.rounds[0],
		)
	}
}

// applyRounds checks and applies each round in turn, stopping at the first
// that fails.
func (h *hostRun) applyRounds(out *renderer) bool {
	for _, round := range h.rounds {
		checked, err := h.agent.check(host.Check{Resources: round, Ignored: h.ignored})
		if err != nil {
			h.err = err
			out.applyError(h, err)
			return false
		}
		h.resources, h.checked = round, checked
		if slices.ContainsFunc(checked, func(c host.Checked) bool { return c.Status == host.StatusFailed }) {
			h.failed = true
			out.checkFailed(h)
			return false
		}
		if !h.pending() {
			continue
		}
		out.newRound(h)
		if !h.applyChecked(out) {
			return false
		}
	}
	return true
}
