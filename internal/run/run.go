package run

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"chameth.com/x/text"
	"filippo.io/age"
	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/features"
	"chameth.com/sensible/internal/host"
)

// Options select the hosts for Run and what to do with them.
type Options struct {
	ConfigDir string
	// Hosts limits the run to these inventory names. Empty means all hosts.
	Hosts []string
	// Yes applies without asking for confirmation.
	Yes bool
	// UpdatePackages brings each host's packages up to date before anything
	// else.
	UpdatePackages bool
}

// Run plans the selected hosts and applies the plan once confirmed.
func Run(ctx context.Context, opts Options) error {
	out := os.Stdout
	repo, err := openRepo(opts.ConfigDir, out)
	if err != nil {
		return err
	}
	names, err := selectHosts(repo.Inventory(), opts.Hosts)
	if err != nil {
		return err
	}
	builder := NewEmbeddedBuilds()
	targets := make([]target, len(names))
	for i, name := range names {
		targets[i] = newTarget(repo, name)
	}

	r := &Runner{
		Out:            out,
		Confirm:        confirmOnTerminal,
		Ask:            askOnTerminal,
		Builds:         builder,
		Compile:        compiler(repo),
		DNS:            newDNSProvider,
		DNSSettings:    repo.DNS(),
		Vhosts:         repo.Vhosts(),
		UnmappedVhosts: repo.UnmappedVhosts(),
		DNSNames:       dnsNames(repo.Inventory()),

		DNSState:     repo.DNSState(),
		SaveDNSState: repo.SaveDNSState,

		OIDC:           newOIDCProvider,
		OIDCSettings:   repo.OIDC(),
		OIDCOwners:     oidcOwners(repo.Inventory()),
		OIDCAPIOwners:  oidcAPIOwners(repo.Inventory()),
		SaveOIDCClient: repo.SaveOIDCClient,

		Tailnet:          newTailnetProvider,
		TailnetSettings:  repo.Tailnet(),
		TailnetDeclared:  repo.TailnetDeclared,
		TailnetState:     repo.TailnetState(),
		SaveTailnetState: repo.SaveTailnetState,

		KnownHosts: func(skip []string) []string { return knownHosts(repo.Inventory(), skip) },

		UpdatePackages: opts.UpdatePackages,
	}
	return r.Execute(ctx, targets, opts.Yes)
}

// compiler builds a host's resources from the repo, as apply makes them.
func compiler(repo *config.Repo) func(target, host.Facts) (compiled, error) {
	return func(t target, facts host.Facts) (compiled, error) {
		cfg, err := repo.HostConfig(t.name, facts.OSFamily)
		if err != nil {
			return compiled{}, err
		}
		pinned := repo.Inventory().Hosts[t.name].HostKeys
		fh := features.Host{
			Name:        t.name,
			Config:      cfg,
			Facts:       facts,
			SensibleKey: t.sensibleKey,
			HostKeyPin:  hostKeyPin(pinned, facts.ManagedHostKey),
			KnownHosts:  knownHosts(repo.Inventory(), nil),
		}
		resources, err := features.Resources(fh)
		if err != nil {
			return compiled{}, err
		}
		c := compiled{resources: resources}
		if c.hostKey, err = newHostKeyMove(repo, fh, pinned); err != nil {
			return compiled{}, err
		}
		err = c.phase(
			cfg,
			func(roles []string) (host.ResourceList, error) {
				some, err := repo.HostConfigOf(t.name, facts.OSFamily, roles, cfg)
				if err != nil {
					return nil, err
				}
				return features.Resources(
					features.Host{
						Name:        t.name,
						Config:      some,
						Facts:       facts,
						SensibleKey: t.sensibleKey,
						HostKeyPin:  fh.HostKeyPin,
						KnownHosts:  fh.KnownHosts,
					},
				)
			},
		)
		if err != nil {
			return compiled{}, err
		}
		for _, f := range cfg.Files {
			if f.AcceptRemote {
				if c.remoteSources == nil {
					c.remoteSources = map[string]string{}
				}
				c.remoteSources[f.Path] = f.Source
			}
		}
		generated := slices.ContainsFunc(
			cfg.Generated,
			func(v config.GeneratedValues) bool { return len(v.Generated) > 0 },
		)
		if generated || slices.ContainsFunc(cfg.IssuedCerts, config.Cert.Unsaved) {
			c.save = func() error {
				if err := repo.SaveCerts(t.name, cfg.IssuedCerts); err != nil {
					return err
				}
				return repo.SaveGenerated(t.name, cfg.Generated)
			}
		}
		c.unusedSecrets = unusedSecrets(repo, t.name, cfg)
		c.ignored = repo.Inventory().Hosts[t.name].Ignored
		c.ignore = func(id, item string) error { return repo.IgnoreLeftover(t.name, id, item) }
		c.oidcClients, c.oidcAPIs = cfg.OIDCClients, cfg.OIDCAPIs
		c.oidc = oidcRecords{
			clients: repo.Inventory().Hosts[t.name].OIDCClients,
			save: func(id string, saved config.SavedOIDCClient) error {
				return repo.SaveOIDCClient(t.name, id, saved)
			},
			drop:    func(id string) error { return repo.DropOIDCClient(t.name, id) },
			apis:    repo.Inventory().Hosts[t.name].OIDCAPIs,
			saveAPI: func(identifier string) error { return repo.SaveOIDCAPI(t.name, identifier) },
			dropAPI: func(identifier string) error { return repo.DropOIDCAPI(t.name, identifier) },
		}
		return c, nil
	}
}

// unusedSecrets are the host's saved generated values for roles it no
// longer has, and those its roles no longer use. A removed stack whose
// volume directory is still declared keeps its values, as the volumes may
// hold data that uses them, unless its role uses some of them.
func unusedSecrets(repo *config.Repo, name string, cfg config.Config) []savedSecrets {
	saved := repo.Inventory().Hosts[name].Generated
	var unused []savedSecrets
	for _, stack := range slices.Sorted(maps.Keys(saved)) {
		names := slices.Sorted(maps.Keys(saved[stack]))
		inUse := false
		if i := slices.IndexFunc(
			cfg.Generated,
			func(v config.GeneratedValues) bool { return v.Name == stack },
		); i >= 0 {
			names, inUse = cfg.Generated[i].Unused, true
		}
		// A role that uses none of them may be a removed stack's.
		dir := filepath.Join(config.VolumesDir, stack)
		if len(names) == len(saved[stack]) &&
			slices.ContainsFunc(cfg.Volumes, func(v config.Volume) bool { return filepath.Dir(v.Path) == dir }) {
			continue
		}
		if len(names) == 0 {
			continue
		}
		unused = append(
			unused,
			savedSecrets{
				stack: stack,
				names: names,
				inUse: inUse,
				drop:  func() error { return repo.DropGenerated(name, stack, names) },
			},
		)
	}
	return unused
}

func openRepo(dir string, out io.Writer) (*config.Repo, error) {
	var repo *config.Repo
	repo, err := config.Open(
		dir,
		func() (age.Identity, error) {
			r := newRenderer(out)
			r.section("Resolving secrets")
			t := r.beginItem("age identity")
			id, err := repo.CommandIdentity()()
			if err != nil {
				r.finish(t, itemIndent+r.p.fail("✗ age identity"))
				return nil, err
			}
			r.finish(t, itemIndent+r.p.ok("✓")+" age identity")
			return id, nil
		},
	)
	return repo, err
}

// unknownHost explains that name isn't in the inventory, pointing at the
// right name when it's a host's address.
func unknownHost(inv config.Inventory, name string) error {
	for _, n := range slices.Sorted(maps.Keys(inv.Hosts)) {
		if inv.Hosts[n].Address == name {
			return fmt.Errorf("%s is the address of %s; use its name from hosts.d", name, n)
		}
	}
	return fmt.Errorf("unknown host %q; hosts.d has %s", name, strings.Join(slices.Sorted(maps.Keys(inv.Hosts)), ", "))
}

func selectHosts(inv config.Inventory, requested []string) ([]string, error) {
	if len(requested) == 0 {
		names := make([]string, 0, len(inv.Hosts))
		for name := range inv.Hosts {
			names = append(names, name)
		}
		sort.Strings(names)
		return names, nil
	}
	var names []string
	for _, name := range requested {
		if _, ok := inv.Hosts[name]; !ok {
			return nil, unknownHost(inv, name)
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

// target is a host to connect to. err is set when the host can't be
// reached at all, e.g. because it has no credentials.
type target struct {
	name        string
	dnsName     string
	sensibleKey string
	// hostKeys are the host's pinned host keys.
	hostKeys  []config.HostKey
	transport Transport
	// fallback has the pending credentials, tried if transport's are rejected.
	fallback *fallback
	err      error
}

// fallback is a host's pending credentials, which an interrupted bootstrap
// may have left the host with.
type fallback struct {
	transport   Transport
	sensibleKey string
	// save makes the pending credentials current.
	save func() error
}

// savingCredentials keeps hosts that connect at the same time from writing
// the repo at once.
var savingCredentials sync.Mutex

func newTarget(repo *config.Repo, name string) target {
	entry := repo.Inventory().Hosts[name]
	t := target{name: name, dnsName: entry.DNSName, hostKeys: entry.HostKeys}
	address := hostAddress(name, entry)
	if address == "" {
		t.err = errors.New("no address")
		return t
	}
	if entry.SSHKey.IsZero() {
		t.err = fmt.Errorf("no credentials; run `sensible bootstrap %s`", name)
		return t
	}
	creds, err := revealCredentials(name, entry.SSHKey, entry.SudoPassword)
	if err != nil {
		t.err = err
		return t
	}
	t.sensibleKey = creds.authorizedKey
	t.transport = openSSH(name, address, entry.HostKeys, creds)
	if !entry.PendingSSHKey.IsZero() {
		if pending, err := revealCredentials(name, entry.PendingSSHKey, entry.PendingSudoPassword); err == nil {
			t.fallback = &fallback{
				transport:   openSSH(name, address, entry.HostKeys, pending),
				sensibleKey: pending.authorizedKey,
				save: func() error {
					savingCredentials.Lock()
					defer savingCredentials.Unlock()
					return repo.WriteCredentials(name, pending.keyPEM, pending.password, time.Now())
				},
			}
		}
	}
	return t
}

func openSSH(name, address string, known []config.HostKey, creds credentials) *OpenSSH {
	return &OpenSSH{
		Name:              name,
		Address:           address,
		Signer:            creds.signer,
		Password:          creds.password,
		HostKey:           checkHostKey(name, known),
		HostKeyAlgorithms: hostKeyAlgorithms(known),
	}
}

func dnsNames(inv config.Inventory) map[string]string {
	names := map[string]string{}
	for name, e := range inv.Hosts {
		if e.DNSName != "" {
			names[name] = e.DNSName
		}
	}
	return names
}

func revealCredentials(name string, sshKey, sudoPassword config.Secret) (credentials, error) {
	key, err := sshKey.Reveal()
	if err != nil {
		return credentials{}, fmt.Errorf("ssh_key: %w", err)
	}
	if key == sshKey.Placeholder() {
		return credentials{}, errors.New("ssh_key can't be decrypted to connect; use --facts")
	}
	signer, err := ssh.ParsePrivateKey([]byte(key))
	if err != nil {
		return credentials{}, fmt.Errorf("ssh_key: %w", err)
	}
	password, err := sudoPassword.Reveal()
	if err != nil {
		return credentials{}, fmt.Errorf("sudo_password: %w", err)
	}
	return credentials{
		keyPEM:        key,
		signer:        signer,
		password:      password,
		authorizedKey: authorizedKey(signer.PublicKey(), name),
	}, nil
}

// hostAddress is where to reach a host. The machine this runs on is reached
// over loopback, as its configured address may not be reachable from itself.
func hostAddress(name string, entry config.HostEntry) string {
	if !isLocal(name) {
		return entry.Address
	}
	if _, port, err := net.SplitHostPort(entry.Address); err == nil {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return "127.0.0.1"
}

func isLocal(name string) bool {
	hostname, err := os.Hostname()
	if err != nil {
		return false
	}
	short, _, _ := strings.Cut(hostname, ".")
	return hostname == name || short == name
}

// compiled is what a host should have.
type compiled struct {
	resources host.ResourceList
	// rounds and phaseOf are set when the host's roles depend on each
	// other. See phase.
	rounds  []host.ResourceList
	phaseOf []int
	// save keeps values generated for the resources, so later runs use the
	// same ones. It's nil if nothing was generated.
	save func() error
	// unusedSecrets are what prune offers to drop from the host's state.
	unusedSecrets []savedSecrets
	// ignored are the leftovers that are meant to stay, as items by the ID
	// of the resource that lists them, and ignore records another.
	ignored map[string][]string
	ignore  func(id, item string) error
	// oidcClients and oidcAPIs are the OIDC clients and APIs the host
	// declares, and oidc those sensible manages for it.
	oidcClients map[string]config.OIDCClientConfig
	oidcAPIs    map[string]config.OIDCAPIConfig
	oidc        oidcRecords
	// remoteSources maps the path of each file that's asked about when
	// it's been changed on the host to its source in the config.
	remoteSources map[string]string
	// hostKey moves the host's pin to its managed host key, if it has one.
	hostKey *hostKeyMove
}

// savedSecrets are the generated values saved for one of a host's roles.
type savedSecrets struct {
	stack string
	names []string
	// inUse is set when the host still has the role, which no longer uses
	// these values.
	inUse bool
	drop  func() error
}

// Runner plans and applies a set of targets. Its fields are the parts that
// vary between real runs and tests.
type Runner struct {
	Out     io.Writer
	Confirm func(prompt string) (bool, error)
	// Ask returns the answer to a prompt, trimmed and in lower case.
	Ask         func(prompt string) (string, error)
	Builds      Builds
	Compile     func(t target, facts host.Facts) (compiled, error)
	DNS         func(settings config.DNSSettings) (dnsProvider, error)
	DNSSettings config.DNSSettings
	// Vhosts maps each vhost to the hosts serving it, and DNSNames each
	// host to its dns_name, for all hosts, not just those in the run.
	// UnmappedVhosts are the hosts that may serve vhosts Vhosts doesn't map.
	Vhosts         map[string][]string
	UnmappedVhosts []string
	DNSNames       map[string]string
	// DNSState maps each name sensible has set records for to the types it
	// manages there, and SaveDNSState replaces it. With no SaveDNSState,
	// names aren't recorded.
	DNSState     map[string][]string
	SaveDNSState func(map[string][]string) error
	OIDC         func(settings config.OIDCSettings) (oidcProvider, error)
	OIDCSettings config.OIDCSettings
	// OIDCOwners maps each OIDC client sensible manages to the hosts it's
	// for, with what's recorded for each, and OIDCAPIOwners each API to its
	// host, for all hosts. SaveOIDCClient records a client for a host
	// outside the run.
	OIDCOwners      map[string]map[string]config.SavedOIDCClient
	OIDCAPIOwners   map[string]string
	SaveOIDCClient  func(host, id string, saved config.SavedOIDCClient) error
	Tailnet         func(settings config.TailnetSettings) (tailnetProvider, error)
	TailnetSettings config.TailnetSettings
	// TailnetDeclared gathers what every host's roles declare for the
	// tailnet. TailnetState is what's recorded about it, which
	// SaveTailnetState replaces; with no SaveTailnetState, it isn't saved.
	TailnetDeclared  func() (config.TailnetDeclared, error)
	TailnetState     config.TailnetState
	SaveTailnetState func(config.TailnetState) error
	// KnownHosts are the lines ssh_known_hosts writes, from the pins as they
	// stand, leaving out the hosts in skip.
	KnownHosts func(skip []string) []string
	// UpdatePackages puts a PackageUpdate before each host's resources.
	UpdatePackages bool
}

// hostRun is one target's progress through a run.
type hostRun struct {
	target
	agent     *agent
	upgraded  bool
	facts     host.Facts
	resources host.ResourceList
	save      func() error
	// unusedSecrets, ignored and ignore are kept from compiling for prune.
	unusedSecrets []savedSecrets
	ignored       map[string][]string
	ignore        func(id, item string) error
	oidcClients   map[string]config.OIDCClientConfig
	oidcAPIs      map[string]config.OIDCAPIConfig
	oidc          oidcRecords
	remoteSources map[string]string
	hostKey       *hostKeyMove
	// movedTo is the managed host key the host's pin moved to in this run.
	movedTo ssh.PublicKey
	// knownHostsAfter are the hosts in the run whose pins are to move, which
	// the host's ssh_known_hosts leaves out until they have, when it's
	// written again.
	knownHostsAfter []string
	// overwrite maps the path of each file whose changes on the host are to
	// be overwritten to the SHA-256 of what it held.
	overwrite map[string]string
	// rounds are applied in turn, each checked first, when an earlier one
	// has to be fully applied before the next is checked, and phaseOf is
	// the phase of each resource. updatePackages puts a PackageUpdate
	// before the first round.
	rounds         []host.ResourceList
	phaseOf        []int
	updatePackages bool
	// oidcChanged is set when the OIDC changes register a secret generated
	// for the host, and saveFailed when its generated values couldn't be
	// saved.
	oidcChanged bool
	saveFailed  bool
	checked     []host.Checked
	failed      bool
	// leftovers are what prune offers to remove, and unlisted the
	// resources whose leftovers couldn't be listed.
	leftovers []*leftover
	unlisted  []host.Leftovers
	// done is closed when the host's current step, connecting or checking,
	// has finished.
	done chan struct{}
}

var errFailed = errors.New("one or more targets failed")

// Execute connects to the targets, shows the combined plan and, once
// confirmed, applies it.
func (r *Runner) Execute(ctx context.Context, targets []target, yes bool) error {
	out := newRenderer(r.Out)
	runs := r.connect(ctx, targets)
	defer byeAll(runs)
	out.agents(runs)

	r.planAll(runs, runs)
	out.plan(runs)
	if !yes {
		r.askAboutRemoteChanges(runs, out)
	}
	var dns dnsPlan
	names, warnings, afterMove := r.managedNames(runs)
	if len(names) > 0 || len(warnings) > 0 {
		t := out.beginSection("Resolving DNS changes")
		dns = r.planDNS(ctx, names, warnings)
		out.finish(t, out.dnsLines(dns)...)
	}

	var oidc oidcPlan
	if r.OIDCSettings.PocketID.MetadataDocumentURLs != nil ||
		slices.ContainsFunc(runs, func(h *hostRun) bool { return len(h.oidcClients) > 0 || len(h.oidcAPIs) > 0 }) ||
		len(droppedClients(runs, nil, r.OIDCOwners)) > 0 {
		t := out.beginSection("Resolving OIDC changes")
		oidc = r.planOIDC(ctx, runs)
		out.finish(t, out.crossHostLines(oidc.lines(), nil, oidc.errs, oidc.unchanged)...)
	}

	var tailnet tailnetPlan
	if r.TailnetSettings.Provider != "" {
		t := out.beginSection("Resolving tailnet changes")
		tailnet = r.planTailnet(ctx)
		out.finish(t, out.tailnetLines(tailnet)...)
	}

	failed := len(dns.errs) > 0 || len(oidc.errs) > 0 || len(tailnet.errs) > 0 || anyFailed(runs)
	steps := slices.DeleteFunc(
		[]crossHostStep{r.dnsStep(dns, afterMove), oidc.step(), tailnet.step()},
		func(s crossHostStep) bool { return s.changes == 0 && s.deferred == 0 },
	)
	s := summarise(runs, steps)
	if s.empty() {
		// With failures, there may be changes that couldn't be planned.
		if !failed {
			out.line("")
			out.line(out.p.bold("No changes"))
		}
		return failedErr(failed)
	}
	out.line("")
	if yes {
		out.line(out.p.bold(s.String()))
	} else {
		ok, err := r.Confirm("Apply " + s.String() + "? [y/N] ")
		if err != nil || !ok {
			return errors.Join(err, failedErr(failed))
		}
	}

	saveGenerated(runs, out)
	r.applyAll(ctx, runs, out)
	if !r.writeKnownHosts(runs, out) {
		failed = true
	}
	for _, st := range steps {
		if !st.apply(ctx, out) {
			failed = true
		}
	}
	out.appliedOutputs()
	return failedErr(failed || anyFailed(runs))
}

// askAboutRemoteChanges asks what to do with each file that's been changed
// on its host since sensible last wrote it, then plans again the hosts whose
// answers change their plans. Files not asked about are left as they are.
func (r *Runner) askAboutRemoteChanges(runs []*hostRun, out *renderer) {
	type remote struct {
		h       *hostRun
		path    string
		content []byte
	}
	var remotes []remote
	for _, h := range runs {
		for _, c := range h.checked {
			path, ok := strings.CutPrefix(c.ID, "file:")
			if ok && c.Remote != nil && h.remoteSources[path] != "" {
				remotes = append(remotes, remote{h: h, path: path, content: c.Remote.Content})
			}
		}
	}
	if len(remotes) == 0 || r.Ask == nil {
		return
	}

	out.section("Resolving changes made on hosts")
	replan := map[*hostRun]bool{}
	taken := map[string]bool{}
	for _, rc := range remotes {
		source := rc.h.remoteSources[rc.path]
		name := rc.h.name + ": file " + rc.path
		// Read again, as an earlier answer may have taken another host's
		// version.
		config, err := os.ReadFile(source)
		if err != nil {
			out.item(out.p.failure(name + ": " + err.Error())...)
			continue
		}
		if bytes.Equal(config, rc.content) {
			continue
		}
		out.item(
			append(
				[]string{
					out.p.change("!") + " " + name,
					out.p.dim("  overwriting the host's version would make these changes:"),
				},
				out.p.diff(remoteDiff(rc.content, config))...,
			)...,
		)
		answer, err := r.askRemote()
		if err != nil {
			out.item(out.p.failure(err.Error() + "; leaving the rest as they are")...)
			break
		}
		switch answer {
		case "take":
			if err := os.WriteFile(source, rc.content, 0o644); err != nil {
				out.item(out.p.failure(name + ": " + err.Error())...)
				continue
			}
			taken[source] = true
			out.item(out.p.ok("✓") + " wrote the host's version to " + source)
		case "overwrite":
			if rc.h.overwrite == nil {
				rc.h.overwrite = map[string]string{}
			}
			sum := sha256.Sum256(rc.content)
			rc.h.overwrite[rc.path] = hex.EncodeToString(sum[:])
			replan[rc.h] = true
		default:
		}
	}

	var again []*hostRun
	for _, h := range runs {
		if replan[h] ||
			slices.ContainsFunc(slices.Collect(maps.Values(h.remoteSources)), func(s string) bool { return taken[s] }) {
			again = append(again, h)
		}
	}
	if len(again) > 0 {
		r.planAll(again, runs)
		out.plan(again)
	}
}

// askRemote asks what to do with a file that's been changed on its host,
// until it gets an answer: "take", "overwrite" or "leave".
func (r *Runner) askRemote() (string, error) {
	for {
		answer, err := r.Ask("Take the host's version into the config, overwrite it, or leave it? [t/o/L] ")
		if err != nil {
			return "", err
		}
		switch answer {
		case "t", "take":
			return "take", nil
		case "o", "overwrite":
			return "overwrite", nil
		case "", "l", "leave":
			return "leave", nil
		default:
		}
	}
}

// remoteDiff describes replacing remote, what a file on a host holds, with
// config, what the config gives it.
func remoteDiff(remote, config []byte) string {
	if !utf8.Valid(remote) || !utf8.Valid(config) {
		return "change binary content\n"
	}
	return text.UnifiedDiff(printable(string(remote)), printable(string(config)), 3)
}

// crossHostStep is a change worked out from the configuration of more than
// one host, such as DNS records. A host that couldn't be planned counts as
// one outside the run.
type crossHostStep struct {
	// name is plural, e.g. "DNS changes".
	name    string
	changes int
	// deferred are changes worked out again during apply, such as for nodes
	// waiting to join the tailnet.
	deferred int
	// apply reports whether every change succeeded.
	apply func(ctx context.Context, out *renderer) bool
}

func anyFailed(runs []*hostRun) bool {
	return slices.ContainsFunc(runs, func(h *hostRun) bool { return h.err != nil || h.failed })
}

func failedErr(failed bool) error {
	if failed {
		return errFailed
	}
	return nil
}

// connect starts connecting to each target, closing its done when finished.
func (r *Runner) connect(ctx context.Context, targets []target) []*hostRun {
	runs := make([]*hostRun, len(targets))
	for i, t := range targets {
		h := &hostRun{target: t, done: make(chan struct{})}
		runs[i] = h
		if h.err != nil {
			close(h.done)
			continue
		}
		go func() {
			defer close(h.done)
			h.connect(ctx, r.Builds)
		}()
	}
	return runs
}

func byeAll(runs []*hostRun) {
	for _, h := range runs {
		if h.agent != nil {
			h.agent.bye()
		}
	}
}

func (h *hostRun) connect(ctx context.Context, builds Builds) {
	a, upgraded, err := connect(ctx, h.transport, builds)
	if errors.Is(err, errCredentialsRejected) && h.fallback != nil {
		debugf("%s rejected its credentials; trying the pending ones", h.name)
		a, upgraded, err = connect(ctx, h.fallback.transport, builds)
		if err == nil {
			// The host has the pending credentials, so its access files must
			// keep their key, and later runs should use them.
			h.sensibleKey, h.transport = h.fallback.sensibleKey, h.fallback.transport
			if err = h.fallback.save(); err != nil {
				a.bye()
				err = fmt.Errorf("saving the pending credentials the host has: %w", err)
			}
		}
	}
	if err != nil {
		h.err = err
		return
	}
	h.agent, h.upgraded = a, upgraded
	if h.facts, err = a.facts(); err != nil {
		h.err = err
	}
}

// checkAll starts checking each connected host, closing its done when
// finished.
func (r *Runner) checkAll(runs []*hostRun) {
	r.compileAll(runs)
	r.startChecks(runs)
}

// planAll is checkAll for an apply, where all are the hosts in the run.
func (r *Runner) planAll(runs, all []*hostRun) {
	r.compileAll(runs)
	r.holdKnownHosts(runs, all)
	r.startChecks(runs)
}

func (r *Runner) compileAll(runs []*hostRun) {
	for _, h := range runs {
		if h.agent == nil || h.err != nil {
			continue
		}
		h.err = r.compile(h)
	}
}

func (r *Runner) startChecks(runs []*hostRun) {
	for _, h := range runs {
		h.done = make(chan struct{})
		if h.agent == nil || h.err != nil {
			close(h.done)
			continue
		}
		go func() {
			defer close(h.done)
			h.check()
		}()
	}
}

// holdKnownHosts leaves the hosts in all whose pins are to move out of the
// ssh_known_hosts of each host in runs, as the keys they're pinned to now are
// about to be replaced. writeKnownHosts writes the files again once they've
// moved.
func (r *Runner) holdKnownHosts(runs, all []*hostRun) {
	var moving []string
	for _, h := range all {
		if h.agent != nil && h.moving() {
			moving = append(moving, h.name)
		}
	}
	if len(moving) == 0 || r.KnownHosts == nil {
		return
	}
	held := features.KnownHostsFile(r.KnownHosts(moving))
	for _, h := range runs {
		if h.agent == nil || h.err != nil {
			continue
		}
		for _, list := range append([]host.ResourceList{h.resources}, h.rounds...) {
			for i, res := range list {
				if f, ok := res.(host.File); ok && f.Path == held.Path {
					list[i] = held
					h.knownHostsAfter = moving
				}
			}
		}
	}
}

// writeKnownHosts writes ssh_known_hosts again on the hosts holdKnownHosts
// held it back on, from the pins as the run left them. It reports whether
// every write succeeded.
func (r *Runner) writeKnownHosts(runs []*hostRun, out *renderer) bool {
	var writing []*hostRun
	for _, h := range runs {
		if h.rewritesKnownHosts() {
			writing = append(writing, h)
		}
	}
	if len(writing) == 0 {
		return true
	}
	out.section("Writing ssh_known_hosts")
	file := host.ResourceList{features.KnownHostsFile(r.KnownHosts(nil))}
	ok := true
	for _, h := range writing {
		if err := out.applyItem(h.name, func() error { return applyAccess(h.agent, file) }); err != nil {
			ok = false
		}
	}
	return ok
}

// rewritesKnownHosts is whether the host's ssh_known_hosts is to be written
// again once the run's pins have moved.
func (h *hostRun) rewritesKnownHosts() bool {
	return h.err == nil && h.agent != nil && len(h.knownHostsAfter) > 0
}

func (r *Runner) compile(h *hostRun) error {
	c, err := r.Compile(h.target, h.facts)
	if err != nil {
		return err
	}
	if r.UpdatePackages {
		c.resources = append(
			host.ResourceList{
				host.PackageUpdate{},
			},
			c.resources...,
		)
		if c.phaseOf != nil {
			c.phaseOf = append([]int{-1}, c.phaseOf...)
		}
	}
	for _, list := range append([]host.ResourceList{c.resources}, c.rounds...) {
		for i, res := range list {
			if f, ok := res.(host.File); ok && f.Record != "" && h.overwrite[f.Path] != "" {
				f.Overwrite = h.overwrite[f.Path]
				list[i] = f
			}
		}
	}
	h.rounds, h.phaseOf, h.updatePackages = c.rounds, c.phaseOf, r.UpdatePackages
	h.resources, h.save, h.unusedSecrets = c.resources, c.save, c.unusedSecrets
	h.ignored, h.ignore = c.ignored, c.ignore
	h.oidcClients, h.oidcAPIs, h.oidc = c.oidcClients, c.oidcAPIs, c.oidc
	h.remoteSources, h.hostKey = c.remoteSources, c.hostKey
	h.knownHostsAfter = nil
	return nil
}

func (h *hostRun) check() {
	checked, err := h.agent.check(host.Check{Resources: h.resources, Ignored: h.ignored})
	if err != nil {
		h.err = err
		return
	}
	h.checked, h.failed = checked, false
	h.planRounds()
	for _, c := range h.checked {
		if c.Status == host.StatusFailed {
			h.failed = true
		}
	}
}

// saveGenerated saves the values generated for each host about to be
// applied, or whose OIDC clients' secrets are about to be registered, so
// they're used from then on. A host whose values can't be saved isn't
// applied.
func saveGenerated(runs []*hostRun, out *renderer) {
	var saving []*hostRun
	for _, h := range runs {
		if h.agent != nil && (h.pending() || h.oidcChanged) && h.save != nil {
			saving = append(saving, h)
		}
	}
	if len(saving) == 0 {
		return
	}
	out.section("Saving generated secrets")
	for _, h := range saving {
		if err := h.save(); err != nil {
			h.err, h.saveFailed = err, true
			out.item(out.p.failure(h.name + ": " + err.Error())...)
			continue
		}
		out.item(out.p.ok("✓") + " " + h.name)
	}
}

func (r *Runner) applyAll(ctx context.Context, runs []*hostRun, out *renderer) {
	var wg sync.WaitGroup
	for _, h := range runs {
		if h.agent != nil && (h.pending() || h.moving()) {
			wg.Go(func() { h.apply(ctx, out, r.Builds) })
		}
	}
	wg.Wait()
}

func (h *hostRun) apply(ctx context.Context, out *renderer, builds Builds) {
	var ok bool
	if h.rounds == nil {
		ok = h.applyChecked(out)
	} else {
		ok = h.applyRounds(out)
	}
	// Only once everything else has applied, as the new key's drop-in has
	// the rest of sshd's settings.
	if ok && h.moving() {
		h.moveHostKey(ctx, out, builds)
	}
	out.applyDone(h)
}

// applyChecked applies the resources of the last check, returning whether
// they all applied.
func (h *hostRun) applyChecked(out *renderer) bool {
	done, err := h.agent.apply(
		func(a host.Applying) { out.applying(h, a) },
		func(a host.Applied) { out.applied(h, a) },
	)
	if err != nil {
		h.err = err
		out.applyError(h, err)
	}
	if done.Failed {
		h.failed = true
	}
	return err == nil && !done.Failed
}

func (h *hostRun) pending() bool {
	return h.err == nil && slices.ContainsFunc(
		h.checked,
		func(c host.Checked) bool { return c.Status == host.StatusDrifted || c.Status == host.StatusDeferred },
	)
}

type summary struct {
	changes, targets, deferred int
}

func summarise(runs []*hostRun, steps []crossHostStep) summary {
	var s summary
	for _, h := range runs {
		if h.moving() {
			s.changes++
		}
		if h.rewritesKnownHosts() {
			s.changes++
		}
		if !h.pending() && !h.moving() && !h.rewritesKnownHosts() {
			continue
		}
		s.targets++
		quiet := quietRecords(h.checked)
		for _, c := range h.checked {
			if quiet[c.ID] {
				continue
			}
			switch c.Status {
			case host.StatusDrifted:
				s.changes++
			case host.StatusDeferred:
				s.deferred++
			default:
			}
		}
	}
	for _, st := range steps {
		s.targets++
		s.changes += st.changes
		s.deferred += st.deferred
	}
	return s
}

func (s summary) String() string {
	text := fmt.Sprintf("%s on %s", plural(s.changes, "change"), plural(s.targets, "target"))
	if s.deferred > 0 {
		text += fmt.Sprintf("; %d more will be checked during apply", s.deferred)
	}
	return text
}

func (s summary) empty() bool {
	return s.changes == 0 && s.deferred == 0
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Transport starts an agent somewhere and returns its streams.
type Transport interface {
	Start(ctx context.Context) (*AgentPipe, error)
}

// AgentPipe is a started agent.
type AgentPipe struct {
	Reader io.Reader
	Writer io.Writer
	Close  func() error
	// EarlyExit is reported when the agent's output ends before its Hello.
	EarlyExit error
}

// Builds provides agent binaries for a GOARCH.
type Builds interface {
	Build(ctx context.Context, goarch string) (Build, error)
}

// connect starts an agent and upgrades it if it isn't the current build.
func connect(ctx context.Context, t Transport, builds Builds) (*agent, bool, error) {
	pipe, err := t.Start(ctx)
	if err != nil {
		return nil, false, err
	}
	a := &agent{conn: host.NewConn(pipe.Reader, pipe.Writer), close: pipe.Close}
	hello, err := a.hello(pipe.EarlyExit)
	if err != nil {
		_ = a.close()
		return nil, false, err
	}
	if !slices.Contains(agentArchs, hello.Arch) {
		_ = a.close()
		return nil, false, fmt.Errorf("unsupported architecture %q", hello.Arch)
	}
	b, err := builds.Build(ctx, hello.Arch)
	if err != nil {
		_ = a.close()
		return nil, false, err
	}
	upgraded := b.Hash != hello.Hash
	if upgraded {
		if hello, err = a.upgrade(b, pipe.EarlyExit); err != nil {
			_ = a.close()
			return nil, false, fmt.Errorf("upgrading agent: %w", err)
		}
	}
	if hello.Proto < host.ProtocolVersion {
		_ = a.close()
		return nil, false, fmt.Errorf(
			"agent speaks protocol %d, but this controller needs %d (run go generate before building)",
			hello.Proto,
			host.ProtocolVersion,
		)
	}
	// Only now is the agent known to understand Ping.
	a.keepAlive(pingInterval)
	return a, upgraded, nil
}

// agent is a connected agent that has said Hello.
type agent struct {
	conn  *host.Conn
	close func() error
	// stopPings, if set, stops keepAlive.
	stopPings func()
}

// pingInterval is well inside the 30 minutes sensible-config gives sshd's
// ChannelTimeout.
var pingInterval = 5 * time.Minute

// keepAlive pings the agent until bye, so the session isn't closed for being
// idle while the controller waits at a prompt or the agent is busy with a
// long step. The agent only reads pings between requests, but sending them
// is enough for sshd to see traffic.
func (a *agent) keepAlive(every time.Duration) {
	stop := make(chan struct{})
	a.stopPings = sync.OnceFunc(func() { close(stop) })
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if a.conn.Send(host.Ping{}) != nil {
					return
				}
			}
		}
	}()
}

func (a *agent) hello(earlyExit error) (host.Hello, error) {
	msg, err := a.receive()
	if err != nil {
		if earlyExit != nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return host.Hello{}, earlyExit
		}
		if errors.As(err, new(agentError)) {
			return host.Hello{}, err
		}
		return host.Hello{}, fmt.Errorf("waiting for agent: %w", err)
	}
	hello, ok := msg.(host.Hello)
	if !ok {
		return host.Hello{}, fmt.Errorf("agent sent %T before Hello", msg)
	}
	return hello, nil
}

// upgrade replaces the agent with the given build.
func (a *agent) upgrade(b Build, earlyExit error) (host.Hello, error) {
	if err := a.conn.Send(host.Upgrade{Binary: b.Binary}); err != nil {
		return host.Hello{}, err
	}
	hello, err := a.hello(earlyExit)
	if err != nil {
		return host.Hello{}, err
	}
	if hello.Hash != b.Hash {
		return host.Hello{}, fmt.Errorf("agent still reports build %.12s after upgrade", hello.Hash)
	}
	return hello, nil
}

func goarch(machine string) (string, error) {
	switch machine {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q", machine)
	}
}

func (a *agent) facts() (host.Facts, error) {
	if err := a.conn.Send(host.FactsRequest{}); err != nil {
		return host.Facts{}, err
	}
	reply, err := receive[host.FactsReply](a)
	return reply.Facts, err
}

func (a *agent) check(msg host.Check) ([]host.Checked, error) {
	resources := msg.Resources
	if err := a.conn.Send(msg); err != nil {
		return nil, err
	}
	var checked []host.Checked
	for {
		msg, err := a.receive()
		if err != nil {
			return nil, err
		}
		switch m := msg.(type) {
		case host.Checked:
			checked = append(checked, m)
		case host.Done:
			if len(checked) != len(resources) {
				return nil, fmt.Errorf("agent checked %d of %d resources", len(checked), len(resources))
			}
			return checked, nil
		default:
			return nil, fmt.Errorf("unexpected %T while checking", msg)
		}
	}
}

func (a *agent) apply(starting func(host.Applying), each func(host.Applied)) (host.Done, error) {
	if err := a.conn.Send(host.Apply{}); err != nil {
		return host.Done{}, err
	}
	for {
		msg, err := a.receive()
		if err != nil {
			return host.Done{Failed: true}, err
		}
		switch m := msg.(type) {
		case host.Applying:
			starting(m)
		case host.Applied:
			each(m)
		case host.Done:
			return m, nil
		default:
			return host.Done{Failed: true}, fmt.Errorf("unexpected %T while applying", msg)
		}
	}
}

func (a *agent) bye() {
	if a.stopPings != nil {
		a.stopPings()
	}
	_ = a.conn.Send(host.Bye{})
	_ = a.close()
}

// receive reads the next message, turning an Error from the agent into an
// error. Every string in it has its control characters made visible, as
// they can carry anything from the host, such as a file's content in a diff.
func (a *agent) receive() (any, error) {
	msg, err := a.conn.Receive()
	if err != nil {
		return nil, err
	}
	msg = printableStrings(msg)
	if e, ok := msg.(host.Error); ok {
		return nil, agentError(e.Message)
	}
	return msg, nil
}

func printableStrings(msg any) any {
	v := reflect.New(reflect.TypeOf(msg)).Elem()
	v.Set(reflect.ValueOf(msg))
	makePrintable(v)
	return v.Interface()
}

func makePrintable(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(printable(v.String()))
		}
	case reflect.Struct:
		for _, field := range v.Fields() {
			makePrintable(field)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			makePrintable(v.Index(i))
		}
	default:
	}
}

type agentError string

func (e agentError) Error() string {
	return "agent: " + string(e)
}

func receive[T any](a *agent) (T, error) {
	var zero T
	msg, err := a.receive()
	if err != nil {
		return zero, err
	}
	v, ok := msg.(T)
	if !ok {
		return zero, fmt.Errorf("expected %T from agent, got %T", zero, msg)
	}
	return v, nil
}

// providerClient is the HTTP client for DNS and OIDC providers' APIs. It
// refuses redirects, as Go would send their API keys on to wherever a
// redirect points.
func providerClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			return fmt.Errorf("refusing to follow a redirect to %s", req.URL.Redacted())
		},
	}
}
