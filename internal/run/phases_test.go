package run

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"filippo.io/age"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

// vpnPhases are a role that sets up a VPN, which is ready once a person has
// logged in to it, and a role that adds a repository only reachable over it.
var vpnPhases = []config.Phase{
	{
		Roles: []string{"vpn"},
		Ready: map[string]string{"vpn": "vpn status"},
	},
	{
		Roles: []string{"repo"},
	},
}

var (
	vpnPackage  = host.Package{Name: "vpn"}
	repoFile    = host.File{Path: "/etc/repo.conf", Content: "server = vpn\n"}
	repoPackage = host.Package{Name: "tool"}
	vpnReady    = host.Ready{Role: "vpn", Command: "vpn status"}
)

// vpnCompiled is the host's resources when the vpn role's are only the VPN
// package.
func vpnCompiled(t *testing.T) compiled {
	t.Helper()
	c := compiled{
		resources: host.ResourceList{vpnPackage, repoFile, repoPackage},
	}
	err := c.phase(
		config.Config{Phases: vpnPhases},
		func(roles []string) (host.ResourceList, error) {
			assert.Equal(t, []string{"vpn"}, roles)
			return host.ResourceList{vpnPackage}, nil
		},
	)
	require.NoError(t, err)
	return c
}

func TestCompiled_phaseSplitsResourcesIntoRounds(t *testing.T) {
	c := compiled{
		resources: host.ResourceList{
			vpnPackage,
			host.TailscaleSet{
				Settings: map[string]string{"accept-routes": "true"},
			},
			repoFile,
			host.OwnedDir{Path: "/srv/compose/vpn", Recursive: true},
			host.OwnedDir{Path: "/etc/repos.d"},
			host.ComposeProjects{Path: "/srv/compose"},
		},
	}

	err := c.phase(
		config.Config{Phases: vpnPhases},
		func([]string) (host.ResourceList, error) {
			return host.ResourceList{
				vpnPackage,
				// Different in the full set, so left to the last round.
				host.TailscaleSet{
					Settings: map[string]string{},
				},
				host.OwnedDir{Path: "/srv/compose/vpn", Recursive: true},
				// These would remove what the repo role declares.
				host.OwnedDir{Path: "/etc/repos.d"},
				host.ComposeProjects{Path: "/srv/compose"},
			}, nil
		},
	)

	require.NoError(t, err)
	assert.Equal(
		t,
		[]host.ResourceList{
			{
				vpnPackage,
				host.OwnedDir{Path: "/srv/compose/vpn", Recursive: true},
				vpnReady,
			},
			{
				vpnPackage,
				host.TailscaleSet{
					Settings: map[string]string{"accept-routes": "true"},
				},
				repoFile,
				host.OwnedDir{Path: "/srv/compose/vpn", Recursive: true},
				host.OwnedDir{Path: "/etc/repos.d"},
				host.ComposeProjects{Path: "/srv/compose"},
			},
		},
		c.rounds,
	)
	assert.Equal(t, slices.Concat(c.rounds[1], host.ResourceList{vpnReady}), c.resources)
	assert.Equal(t, []int{0, 1, 1, 0, 1, 1, 0}, c.phaseOf)
}

func TestCompiled_phaseFinishesAParentsMigrationOnceItsChildrenAreIn(t *testing.T) {
	migration := func(phase string) host.Migration {
		return host.Migration{
			Parent:   "media",
			Children: []string{"/srv/compose/one", "/srv/compose/two"},
			Name:     "owner",
			Phase:    phase,
			On:       "1:1",
		}
	}
	before, after := migration(host.PhaseBefore), migration(host.PhaseAfter)
	one, two := host.ComposeStack{Dir: "/srv/compose/one"}, host.ComposeStack{Dir: "/srv/compose/two"}
	stacks := map[string]host.Resource{"one": one, "two": two}
	for _, tt := range []struct {
		name    string
		phases  []string
		rounds  []host.ResourceList
		phaseOf []int
	}{
		{
			name:   "one child is later",
			phases: []string{"one", "two", "tool"},
			rounds: []host.ResourceList{
				{before, one},
				{before, one, two, after},
				{before, one, two, after, repoPackage},
			},
			phaseOf: []int{0, 0, 1, 1, 2},
		},
		{
			name:   "every child is later",
			phases: []string{"", "one", "two", "tool"},
			rounds: []host.ResourceList{
				{before},
				{before, one},
				{before, one, two, after},
				{before, one, two, after, repoPackage},
			},
			phaseOf: []int{0, 1, 2, 2, 3},
		},
	} {
		t.Run(
			tt.name,
			func(t *testing.T) {
				var cfg config.Config
				for i, role := range tt.phases {
					p := config.Phase{
						Roles: []string{role},
					}
					if i == 0 {
						p.Roles = append(p.Roles, "media")
					}
					cfg.Phases = append(cfg.Phases, p)
				}
				c := compiled{
					resources: host.ResourceList{before, one, two, after, repoPackage},
				}

				err := c.phase(
					cfg,
					func(roles []string) (host.ResourceList, error) {
						some := host.ResourceList{before}
						for _, role := range []string{"one", "two"} {
							if slices.Contains(roles, role) {
								some = append(some, stacks[role])
							}
						}
						return append(some, after), nil
					},
				)

				require.NoError(t, err)
				assert.Equal(t, tt.rounds, c.rounds)
				assert.Equal(t, tt.phaseOf, c.phaseOf)
			},
		)
	}
}

func TestCompiled_phaseLeavesRolesThatDontWaitAsTheyAre(t *testing.T) {
	c := compiled{
		resources: host.ResourceList{vpnPackage},
	}

	err := c.phase(
		config.Config{
			Phases: []config.Phase{
				{
					Roles: []string{"a", "b"},
				},
			},
		},
		func([]string) (host.ResourceList, error) {
			t.Fatal("no phases to merge")
			return nil, nil
		},
	)

	require.NoError(t, err)
	assert.Nil(t, c.rounds)
	assert.Nil(t, c.phaseOf)
	assert.Equal(t, host.ResourceList{vpnPackage}, c.resources)
}

// vpnHost is an agent whose resources change once applied, where the
// repository's package can't be checked until the VPN is ready.
func vpnHost(ready bool) *fakeAgent {
	done := map[string]bool{}
	if ready {
		done[vpnPackage.ID()], done[vpnReady.ID()] = true, true
	}
	a := &fakeAgent{
		status: func(r host.Resource) host.Status {
			switch {
			case done[r.ID()]:
				return host.StatusInSync
			case r.ID() == repoPackage.ID() && !done[vpnReady.ID()]:
				return host.StatusFailed
			default:
				return host.StatusDrifted
			}
		},
	}
	a.applied = func(r host.Resource) { done[r.ID()] = true }
	return a
}

func TestExecute_waitsForARoleBeforeApplyingThoseThatDependOnIt(t *testing.T) {
	f := newRunnerFixture(t, nil)
	f.runner.Compile = func(target, host.Facts) (compiled, error) { return vpnCompiled(t), nil }
	agent := vpnHost(false)

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)

	require.NoError(t, err)
	out := f.out.String()
	assert.Contains(
		t,
		out,
		"> Resolving changes on acidburn\n"+
			"  ~ package vpn\n"+
			"    - old\n    + new\n"+
			"  ~ file /etc/repo.conf\n"+
			"    - old\n    + new\n"+
			"  ? package tool  deferred\n"+
			"  ~ ready vpn\n"+
			"    - old\n    + new\n",
	)
	assert.Contains(
		t,
		out,
		"> Applying changes on acidburn\n"+
			"  ✓ package vpn\n"+
			"  … waiting for vpn: vpn status\n"+
			"  ✓ ready vpn\n"+
			"  ✓ file /etc/repo.conf\n"+
			"  ✓ package tool\n",
	)
	assert.Equal(
		t,
		[]host.ResourceList{
			{vpnPackage, repoFile, repoPackage, vpnReady},
			{vpnPackage, vpnReady},
			{vpnPackage, repoFile, repoPackage},
		},
		agent.checks,
	)
}

func TestExecute_appliesAtOnceWhenDependenciesAreMet(t *testing.T) {
	f := newRunnerFixture(t, nil)
	f.runner.Compile = func(target, host.Facts) (compiled, error) { return vpnCompiled(t), nil }
	agent := vpnHost(true)

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  ✓ file /etc/repo.conf\n  ✓ package tool\n")
	assert.NotContains(t, f.out.String(), "waiting")
	assert.Len(t, agent.checks, 1)
}

func TestExecute_failureInAPhaseIsntDeferred(t *testing.T) {
	f := newRunnerFixture(t, nil)
	f.runner.Compile = func(target, host.Facts) (compiled, error) { return vpnCompiled(t), nil }
	agent := vpnHost(false)
	status := agent.status
	agent.status = func(r host.Resource) host.Status {
		if r.ID() == vpnPackage.ID() {
			return host.StatusFailed
		}
		return status(r)
	}

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "  ✗ package vpn: \n")
	assert.Contains(t, f.out.String(), "  ? package tool  deferred\n")
	assert.NotContains(t, f.out.String(), "waiting")
}

func TestExecute_roundThatCantBeCheckedStopsTheApply(t *testing.T) {
	f := newRunnerFixture(t, nil)
	f.runner.Compile = func(target, host.Facts) (compiled, error) { return vpnCompiled(t), nil }
	agent := vpnHost(false)
	status := agent.status
	// The repository stays unreachable after the VPN is ready.
	agent.status = func(r host.Resource) host.Status {
		if r.ID() == repoPackage.ID() {
			return host.StatusFailed
		}
		return status(r)
	}

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "  ✓ ready vpn\n  ✗ package tool: \n")
	assert.NotContains(t, f.out.String(), "✓ file /etc/repo.conf")
}

func TestCompiler_phasesRolesThatDependOnOthers(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	dir := t.TempDir()
	for name, content := range map[string]string{
		"sensible.yml":      "secrets:\n  recipients: [" + id.Recipient().String() + "]\ncas: [internal]\n",
		"hosts.d/hosts.yml": "alpha:\n  roles: {vpn: , repo: }\n",
		"roles/vpn/role.yml": "ready_when: vpn status\npackages:\n  install: [vpn]\n" +
			"certs:\n  vpn: {ca: internal, server: [vpn.example.com]}\n" +
			"files: [{path: /etc/vpn.conf, template: true, content: '{{.Values.key}}', values: {key: !generated key}}]\n",
		"roles/repo/role.yml": "depends_on: [vpn]\npackages:\n  install: [tool]\n",
	} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	repo, err := config.Open(dir, func() (age.Identity, error) { return id, nil })
	require.NoError(t, err)

	c, err := compiler(repo)(target{name: "alpha"}, host.Facts{OSFamily: "arch"})

	require.NoError(t, err)
	require.Len(t, c.rounds, 2)
	ids := func(l host.ResourceList) []string {
		out := make([]string, len(l))
		for i, r := range l {
			out[i] = r.ID()
		}
		return out
	}
	first := ids(c.rounds[0])
	assert.Contains(t, first, "package:vpn")
	assert.Contains(t, first, "file:/etc/vpn.conf")
	assert.Contains(t, first, "file:/srv/certs/vpn/tls.key")
	assert.NotContains(t, first, "package:tool")
	assert.Equal(t, "ready:vpn", first[len(first)-1])
	assert.Contains(t, ids(c.rounds[1]), "package:tool")
	assert.Equal(t, "ready:vpn", c.resources[len(c.resources)-1].ID())
}
