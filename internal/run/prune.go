package run

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

// PruneOptions select the hosts for Prune.
type PruneOptions struct {
	ConfigDir string
	// Hosts limits the run to these inventory names. Empty means all hosts.
	Hosts []string
}

// Prune finds what the selected hosts have left over, such as volumes no
// role declares any more, and offers to remove each item.
func Prune(ctx context.Context, opts PruneOptions) error {
	out := os.Stdout
	repo, err := openRepo(opts.ConfigDir, out)
	if err != nil {
		return err
	}
	names, err := selectHosts(repo.Inventory(), opts.Hosts)
	if err != nil {
		return err
	}
	targets := make([]target, len(names))
	for i, name := range names {
		targets[i] = newTarget(repo, name)
	}
	r := &Runner{
		Out:     out,
		Ask:     askOnTerminal,
		Builds:  NewEmbeddedBuilds(),
		Compile: compiler(repo),

		OIDC:         newOIDCProvider,
		OIDCSettings: repo.OIDC(),
		OIDCOwners:   oidcOwners(repo.Inventory()),

		Tailnet:          newTailnetProvider,
		TailnetSettings:  repo.Tailnet(),
		TailnetDeclared:  repo.TailnetDeclared,
		TailnetState:     repo.TailnetState(),
		SaveTailnetState: repo.SaveTailnetState,
	}
	return r.Prune(ctx, targets)
}

// leftover is one item that prune offers to remove.
type leftover struct {
	h *hostRun
	// where names what it's left on when it isn't on a host, e.g. "the
	// tailnet".
	where string
	// label says what's removed, e.g. a path.
	label string
	// path, if set, is the path on the host that's removed.
	path   string
	remove func() error
	// forget, if set, drops sensible's record of it, so it stays as it is
	// and is no longer sensible's.
	forget func() error
	// ignore, if set and forget isn't, records that it's meant to stay.
	ignore func() error
	// preview, if set, shows what's there.
	preview func() (host.Previewed, error)
	// question, if set, is asked instead of "Remove <label> from <host>?".
	question string
	// with is what removing it removes along with it.
	with []string
	// after, if set, must be removed first, or this is kept.
	after *leftover
	// each, if set, are the leftovers this offers together, any of which
	// can be asked about on its own instead.
	each []*leftover
	// approved is set once it's been agreed to along with others under the
	// same directory, so it's removed without asking.
	approved bool
	removed  bool
}

func (l *leftover) place() string {
	if l.h != nil {
		return l.h.name
	}
	return l.where
}

// Prune checks the targets and offers to remove each of their leftovers.
// Hosts with changes still to apply are skipped, as their leftovers may
// change once the changes are applied.
func (r *Runner) Prune(ctx context.Context, targets []target) error {
	out := newRenderer(r.Out)
	runs := r.connect(ctx, targets)
	defer byeAll(runs)
	out.agents(runs)

	r.checkAll(runs)
	openOIDC := r.openOIDCOnce()
	byName := map[string]*hostRun{}
	for _, h := range runs {
		byName[h.name] = h
	}
	var wg sync.WaitGroup
	for _, h := range runs {
		if h.agent == nil {
			continue
		}
		t := out.beginSection("Finding leftovers on " + h.name)
		wg.Go(
			func() {
				<-h.done
				if h.err == nil && !h.failed && !h.pending() {
					h.findLeftovers()
					if h.err == nil {
						h.findUnusedOIDCClients(ctx, openOIDC, r.OIDCOwners, byName)
						h.findUnusedOIDCAPIs(ctx, openOIDC)
					}
				}
				out.finish(t, indentItems(leftoverLines(h, out.p))...)
			},
		)
	}
	wg.Wait()

	failed := anyFailed(runs)
	var items []*leftover
	for _, h := range runs {
		items = append(items, h.leftovers...)
	}
	if r.TailnetSettings.Provider != "" {
		t := out.beginSection("Finding leftovers on the tailnet")
		found, err := r.findTailnetLeftovers(ctx)
		var lines []string
		switch {
		case err != nil:
			failed = true
			lines = out.p.failure(err.Error())
		case len(found) == 0:
			lines = []string{out.p.dim("✓ nothing left over")}
		}
		for _, l := range found {
			lines = append(lines, out.p.change("-")+" "+l.label)
		}
		out.finish(t, indentItems(lines)...)
		items = append(items, found...)
	}
	if len(items) == 0 {
		if !failed {
			out.line("")
			out.line(out.p.bold("Nothing to prune"))
		}
		return failedErr(failed)
	}

	out.line("")
	out.section("Pruning")
	for i, l := range items {
		ok, err := r.pruneOne(out, l, items[i:])
		if err != nil {
			return errors.Join(err, failedErr(failed))
		}
		failed = failed || !ok
	}
	return failedErr(failed)
}

// pruneOne asks what to do with a leftover and does it, reporting whether
// that succeeded. It only returns an error if the question couldn't be
// asked. pending are the leftovers not dealt with yet, including l, which can
// be approved along with it.
func (r *Runner) pruneOne(out *renderer, l *leftover, pending []*leftover) (bool, error) {
	if l.after != nil && !l.after.removed {
		out.item(out.p.dim("- " + l.place() + ": " + l.label + "  kept with " + l.after.label))
		return true, nil
	}
	if len(l.each) > 0 {
		return r.pruneEach(out, l)
	}
	if l.approved {
		return doLeftover(out, l, l.remove, ""), nil
	}
	prompt := fmt.Sprintf("Remove %s from %s? ", l.label, l.place())
	if l.question != "" {
		prompt = l.place() + ": " + l.question + "? "
	}
	keep, keepWord, kept := l.ignore, "ignore", "ignored"
	if l.forget != nil {
		keep, keepWord, kept = l.forget, "forget", "forgotten"
	}
	choices := pruneYesNo
	if keep != nil {
		choices += ", " + keepWord[:1] + "=" + keepWord
	}
	if l.preview != nil {
		choices += ", p=preview"
	}
	dirs := sharedDirs(l, pending)
	if len(dirs) > 0 {
		choices += ", d=directory"
	}
	answer, err := r.askAbout(out, l, prompt+"["+choices+"] ", dirs)
	if err != nil {
		return false, err
	}
	keeping := keep != nil && (answer == keepWord[:1] || answer == keepWord)
	if !keeping && answer != "y" && answer != "yes" {
		out.item(out.p.dim("- " + l.place() + ": " + l.label + "  kept"))
		return true, nil
	}
	if keeping {
		return doLeftover(out, l, keep, kept), nil
	}
	return doLeftover(out, l, l.remove, ""), nil
}

// askAbout asks the question until it's answered with something other than a
// preview or going back from choosing a directory. Choosing a directory
// answers yes.
func (r *Runner) askAbout(out *renderer, l *leftover, question string, dirs []sharedDir) (string, error) {
	for {
		answer, err := r.Ask(question)
		switch {
		case err != nil:
			return "", err
		case l.preview != nil && (answer == "p" || answer == "preview"):
			out.item(previewLines(l, out.p)...)
		case len(dirs) > 0 && (answer == "d" || answer == "directory"):
			if err := r.approveDir(out, l, dirs); err != nil {
				return "", err
			}
			if l.approved {
				return "yes", nil
			}
		default:
			return answer, nil
		}
	}
}

const pruneYesNo = "y=yes, n=no (default)"

// sharedDir is a directory with several pending leftovers under it.
type sharedDir struct {
	path   string
	covers []*leftover
}

// sharedDirs lists the directories above l, nearest first, that have other
// pending leftovers on its host under them. It leaves out the root.
func sharedDirs(l *leftover, pending []*leftover) []sharedDir {
	if l.path == "" {
		return nil
	}
	var dirs []sharedDir
	for dir := filepath.Dir(l.path); dir != "/"; dir = filepath.Dir(dir) {
		d := sharedDir{path: dir + "/"}
		for _, other := range pending {
			if other.h == l.h && strings.HasPrefix(other.path, d.path) {
				d.covers = append(d.covers, other)
			}
		}
		if len(d.covers) > 1 {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

// approveDir asks which of the directories to approve, if any, and approves
// what it covers.
func (r *Runner) approveDir(out *renderer, l *leftover, dirs []sharedDir) error {
	lines := make([]string, len(dirs))
	for i, d := range dirs {
		lines[i] = fmt.Sprintf("  %d  %s", i+1, printable(d.path)) + out.p.dim(
			"  "+plural(len(d.covers), "pending removal"),
		)
	}
	out.item(lines...)
	which := "1"
	if len(dirs) > 1 {
		which = fmt.Sprintf("1-%d", len(dirs))
	}
	answer, err := r.Ask(
		fmt.Sprintf("Remove the leftovers under which directory on %s? [%s, b=back (default)] ", l.place(), which),
	)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(answer)
	if err != nil || n < 1 || n > len(dirs) {
		return nil
	}
	for _, c := range dirs[n-1].covers {
		c.approved = true
	}
	return nil
}

// pruneEach lists a group of leftovers and asks whether to remove them all
// or to ask about each.
func (r *Runner) pruneEach(out *renderer, l *leftover) (bool, error) {
	var lines []string
	extra := 0
	for _, m := range l.each {
		lines = append(lines, "  "+m.label)
		if len(m.with) > 0 {
			lines = append(lines, out.p.dim("    "+alsoRemoves(m.with)))
			extra += len(m.with)
		}
	}
	label := l.label
	if extra > 0 {
		label += fmt.Sprintf(" and %d more (%d listed)", extra, len(l.each)+extra)
	}
	prompt := fmt.Sprintf("Remove %s from %s? [%s, e=ask individually, p=show list] ", label, l.place(), pruneYesNo)
	for {
		out.item(slices.Clone(lines)...)
		answer, err := r.Ask(prompt)
		if err != nil {
			return false, err
		}
		switch answer {
		case "p", "preview":
			continue
		case "e", "each":
			ok := true
			for _, m := range l.each {
				mok, err := r.pruneOne(out, m, nil)
				if err != nil {
					return false, err
				}
				ok = ok && mok
			}
			return ok, nil
		case "y", "yes":
			ok := true
			for _, m := range l.each {
				ok = doLeftover(out, m, m.remove, "") && ok
			}
			return ok, nil
		default:
			out.item(out.p.dim("- " + l.place() + ": " + l.label + "  kept"))
			return true, nil
		}
	}
}

// doLeftover removes a leftover, or keeps it if kept says how, reporting
// whether that succeeded.
func doLeftover(out *renderer, l *leftover, act func() error, kept string) bool {
	if err := act(); err != nil {
		out.item(out.p.failure(l.place() + ": " + l.label + ": " + err.Error())...)
		return false
	}
	if kept != "" {
		out.item(out.p.dim("- " + l.place() + ": " + l.label + "  " + kept))
		return true
	}
	l.removed = true
	out.item(out.p.ok("✓") + " " + l.place() + ": " + l.label)
	return true
}

func alsoRemoves(names []string) string {
	return "also removes: " + strings.Join(names, ", ")
}

func previewLines(l *leftover, p palette) []string {
	shown, err := l.preview()
	if err != nil {
		return p.failure(l.place() + ": " + l.label + ": " + err.Error())
	}
	lines := make([]string, 0, len(shown.Lines)+1)
	for _, line := range shown.Lines {
		lines = append(lines, "  "+printable(line))
	}
	switch {
	case shown.Cut != "":
		lines = append(lines, p.dim("  … "+shown.Cut))
	case len(lines) == 0:
		lines = append(lines, p.dim("  empty"))
	}
	return lines
}

func (h *hostRun) findLeftovers() {
	found, err := h.agent.leftovers()
	if err != nil {
		h.err = err
		return
	}
	for _, f := range found {
		if f.Error != "" {
			h.failed = true
			h.unlisted = append(h.unlisted, f)
		}
		var group *leftover
		if f.Group != "" && len(f.Items) > 1 {
			group = &leftover{h: h, label: fmt.Sprintf("%d %s", len(f.Items), f.Group)}
			h.leftovers = append(h.leftovers, group)
		}
		for _, item := range f.Items {
			l := &leftover{
				h:      h,
				label:  item,
				with:   f.With[item],
				remove: func() error { return h.agent.remove(f.ID, item, false) },
			}
			if slices.Contains(f.Forgettable, item) {
				l.forget = func() error { return h.agent.remove(f.ID, item, true) }
			} else if h.ignore != nil {
				l.ignore = func() error { return h.ignore(f.ID, item) }
			}
			if filepath.IsAbs(item) {
				l.path = filepath.Clean(item)
				l.preview = func() (host.Previewed, error) { return h.agent.preview(f.ID, item) }
			} else if len(l.with) > 0 {
				l.preview = func() (host.Previewed, error) {
					return host.Previewed{
						Lines: []string{alsoRemoves(l.with)},
					}, nil
				}
			}
			if group != nil {
				group.each = append(group.each, l)
			} else {
				h.leftovers = append(h.leftovers, l)
			}
		}
	}
	h.findUnusedSecrets()
}

// findUnusedSecrets offers the values saved for stacks the host no longer
// has, and those its stacks no longer use. A removed stack's volume
// directory may hold data that uses them, so they're only offered once it's
// gone: they come after the host's other leftovers, and are kept unless the
// directory is removed first. If the host's leftovers couldn't all be
// listed, or it's ignored, the directory may be there unlisted.
func (h *hostRun) findUnusedSecrets() {
	volumes := slices.Clone(h.leftovers)
	ignoredVolumes := h.ignored[host.Volumes{Path: config.VolumesDir}.ID()]
	for _, s := range h.unusedSecrets {
		label := "unused " + secretsLabel(s)
		if s.inUse {
			h.leftovers = append(
				h.leftovers,
				&leftover{h: h, label: label, question: "remove " + label, remove: s.drop},
			)
			continue
		}
		if len(h.unlisted) > 0 {
			continue
		}
		dir := filepath.Join(config.VolumesDir, s.stack)
		if slices.Contains(ignoredVolumes, dir) {
			continue
		}
		l := &leftover{h: h, label: label, question: "remove " + label, remove: s.drop}
		if i := slices.IndexFunc(volumes, func(v *leftover) bool { return v.label == dir }); i >= 0 {
			l.after = volumes[i]
		}
		h.leftovers = append(h.leftovers, l)
	}
}

func secretsLabel(s savedSecrets) string {
	names := make([]string, len(s.names))
	for i, name := range s.names {
		names[i] = s.stack + "." + name
	}
	if len(names) == 1 {
		return "secret " + names[0]
	}
	return "secrets " + strings.Join(names, ", ")
}

func leftoverLines(h *hostRun, p palette) []string {
	if h.err != nil {
		return p.failure(h.err.Error())
	}
	var lines []string
	pending := 0
	quiet := quietRecords(h.checked)
	for _, c := range h.checked {
		if quiet[c.ID] {
			continue
		}
		switch c.Status {
		case host.StatusFailed:
			lines = append(lines, p.failure(displayID(c.ID)+": "+c.Error)...)
		case host.StatusDrifted, host.StatusDeferred:
			pending++
		default:
		}
	}
	if pending > 0 {
		lines = append(lines, p.change("! "+plural(pending, "change")+" to apply first"))
	}
	for _, f := range h.unlisted {
		lines = append(lines, p.failure(displayID(f.ID)+": "+f.Error)...)
	}
	for _, l := range h.leftovers {
		line := p.change("-") + " " + l.label
		if l.after != nil {
			line += p.dim("  once " + l.after.label + " is removed")
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		lines = append(lines, p.dim("✓ nothing left over"))
	}
	return lines
}

func (a *agent) leftovers() ([]host.Leftovers, error) {
	if err := a.conn.Send(host.Prune{}); err != nil {
		return nil, err
	}
	var found []host.Leftovers
	for {
		msg, err := a.receive()
		if err != nil {
			return nil, err
		}
		switch m := msg.(type) {
		case host.Leftovers:
			found = append(found, m)
		case host.Done:
			return found, nil
		default:
			return nil, fmt.Errorf("unexpected %T while finding leftovers", msg)
		}
	}
}

func (a *agent) remove(id, item string, forget bool) error {
	if err := a.conn.Send(host.Remove{ID: id, Item: item, Forget: forget}); err != nil {
		return err
	}
	removed, err := receive[host.Removed](a)
	if err != nil {
		return err
	}
	if removed.ID != id || removed.Item != item {
		return fmt.Errorf("agent removed %s from %s, not %s", removed.Item, removed.ID, item)
	}
	if removed.Error != "" {
		return errors.New(removed.Error)
	}
	return nil
}

func (a *agent) preview(id, item string) (host.Previewed, error) {
	if err := a.conn.Send(host.Preview{ID: id, Item: item}); err != nil {
		return host.Previewed{}, err
	}
	shown, err := receive[host.Previewed](a)
	if err != nil {
		return host.Previewed{}, err
	}
	if shown.ID != id || shown.Item != item {
		return host.Previewed{}, fmt.Errorf("agent previewed %s from %s, not %s", shown.Item, shown.ID, item)
	}
	if shown.Error != "" {
		return host.Previewed{}, errors.New(shown.Error)
	}
	return shown, nil
}
