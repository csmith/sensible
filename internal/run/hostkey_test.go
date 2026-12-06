package run

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/features"
	"chameth.com/sensible/internal/host"
)

type pinRecorder struct {
	mu       sync.Mutex
	steps    []string
	pinErr   error
	replaced ssh.PublicKey
}

func (p *pinRecorder) move(old ssh.PublicKey) *hostKeyMove {
	return &hostKeyMove{
		needed: true,
		switchTo: host.ResourceList{
			host.ServiceAction{Name: "ssh", Action: "reload"},
		},
		cleanup: host.ResourceList{
			host.Command{Name: "cleanup"},
		},
		pinned: []config.HostKey{
			{PublicKey: old},
		},
		pin: func(key ssh.PublicKey) error {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.steps = append(p.steps, "pin "+ssh.FingerprintSHA256(key))
			return p.pinErr
		},
		replace: func(key ssh.PublicKey) error {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.steps = append(p.steps, "replace "+ssh.FingerprintSHA256(key))
			p.replaced = key
			return nil
		},
	}
}

func authorizedLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// countingTransport fails every Start after the first n.
type countingTransport struct {
	Transport
	mu sync.Mutex
	n  int
}

func (c *countingTransport) Start(ctx context.Context) (*AgentPipe, error) {
	c.mu.Lock()
	c.n--
	n := c.n
	c.mu.Unlock()
	if n < 0 {
		return nil, errors.New("refused")
	}
	return c.Transport.Start(ctx)
}

func checkedIDs(agent *fakeAgent) [][]string {
	agent.mu.Lock()
	defer agent.mu.Unlock()
	out := make([][]string, 0, len(agent.checks))
	for _, list := range agent.checks {
		var ids []string
		for _, r := range list {
			ids = append(ids, r.ID())
		}
		out = append(out, ids)
	}
	return out
}

func TestExecute_movesHostKeyPinAfterApplying(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	pins := &pinRecorder{}
	f := newRunnerFixture(t, testResources)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	agent := &fakeAgent{
		status: func(host.Resource) host.Status { return host.StatusDrifted },
		facts:  host.Facts{OSFamily: "debian", ManagedHostKey: authorizedLine(managed)},
	}

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)
	require.NoError(t, err)

	assert.Contains(t, f.out.String(), "pin sshd's managed host key")
	assert.Contains(t, f.out.String(), "4 changes on 1 target")
	fp := ssh.FingerprintSHA256(managed)
	assert.Equal(t, []string{"pin " + fp, "replace " + fp}, pins.steps)
	checks := checkedIDs(agent)
	require.Len(t, checks, 3)
	// The switch goes over the first connection, and the clean-up over the
	// one checked against the new key alone.
	assert.Equal(t, []string{"reload:ssh"}, checks[1])
	assert.Equal(t, []string{"command:cleanup"}, checks[2])
}

func TestExecute_movesHostKeyPinWithNothingElseToApply(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	pins := &pinRecorder{}
	f := newRunnerFixture(t, testResources)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	agent := &fakeAgent{
		facts: host.Facts{OSFamily: "debian", ManagedHostKey: authorizedLine(managed)},
	}

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)
	require.NoError(t, err)
	assert.NotContains(t, f.out.String(), "No changes")
	assert.Contains(t, f.out.String(), "1 change on 1 target")
	assert.Len(t, pins.steps, 2)
}

func TestExecute_leavesHostKeyPinWhenApplyFails(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	pins := &pinRecorder{}
	f := newRunnerFixture(t, testResources)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	agent := &fakeAgent{
		status:       func(host.Resource) host.Status { return host.StatusDrifted },
		applyFailure: "package:zsh",
		facts:        host.Facts{OSFamily: "debian", ManagedHostKey: authorizedLine(managed)},
	}

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)
	require.ErrorIs(t, err, errFailed)
	assert.Empty(t, pins.steps)
}

func TestExecute_keepsOldPinWhenNewKeyDoesNotConnect(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	pins := &pinRecorder{}
	f := newRunnerFixture(t, testResources)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	agent := &fakeAgent{
		facts: host.Facts{OSFamily: "debian", ManagedHostKey: authorizedLine(managed)},
	}
	tg := f.target("acidburn", agent)
	tg.transport = &countingTransport{Transport: tg.transport, n: 1}

	err := f.runner.Execute(t.Context(), []target{tg}, true)
	require.ErrorIs(t, err, errFailed)
	assert.Equal(t, []string{"pin " + ssh.FingerprintSHA256(managed)}, pins.steps)
	assert.Contains(t, f.out.String(), "so the old stay pinned")
	assert.Len(t, checkedIDs(agent), 2)
}

func TestExecute_failsMoveWithoutManagedKey(t *testing.T) {
	old := testKey(t)
	pins := &pinRecorder{}
	f := newRunnerFixture(t, testResources)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	agent := &fakeAgent{
		facts: host.Facts{OSFamily: "debian"},
	}

	err := f.runner.Execute(t.Context(), []target{f.target("acidburn", agent)}, true)
	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "reading the managed host key")
	assert.Empty(t, pins.steps)
}

func TestExecute_writesKnownHostsOnceHostKeysHaveMoved(t *testing.T) {
	old, managed, other := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey(), testKey(t)
	for _, tc := range []struct {
		name string
		// connects limits the moving host's connections, so one checked
		// against the new key alone fails.
		connects int
		want     []config.HostKey
	}{
		{
			name: "moved",
			want: []config.HostKey{
				{PublicKey: managed},
			},
		},
		{
			name:     "stopped part way",
			connects: 1,
			want: []config.HostKey{
				{PublicKey: old},
				{PublicKey: managed},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := knownHostsFixture(t, (&pinRecorder{}).move(old), other)
			drifted := func(host.Resource) host.Status { return host.StatusDrifted }
			moving := &fakeAgent{
				status: drifted,
				facts:  host.Facts{OSFamily: "debian", ManagedHostKey: authorizedLine(managed)},
			}
			staying := &fakeAgent{
				status: drifted,
				facts:  host.Facts{OSFamily: "debian"},
			}
			acidburn := f.target("acidburn", moving)
			if tc.connects > 0 {
				acidburn.transport = &countingTransport{Transport: acidburn.transport, n: tc.connects}
			}

			_ = f.runner.Execute(t.Context(), []target{acidburn, f.target("zerocool", staying)}, true)

			path := features.KnownHostsFile(nil).Path
			assert.Contains(t, f.out.String(), "file "+path+" again once the host keys of acidburn have moved")
			before := features.KnownHostsFile(
				testKnownHosts(
					[]string{"acidburn"},
					map[string][]config.HostKey{
						"zerocool": {
							{PublicKey: other},
						},
					},
				),
			).Content
			after := features.KnownHostsFile(testKnownHosts(nil, map[string][]config.HostKey{
				"acidburn": tc.want,
				"zerocool": {
					{PublicKey: other},
				},
			})).Content
			assert.NotContains(t, before, authorizedLine(old))
			for _, agent := range []*fakeAgent{moving, staying} {
				assert.Equal(t, []string{before, after}, checkedContents(agent, path))
			}
		})
	}
}

// knownHostsFixture runs acidburn, whose pins m moves, and zerocool, pinned
// to other, each with an ssh_known_hosts of both.
func knownHostsFixture(t *testing.T, m *hostKeyMove, other ssh.PublicKey) *runnerFixture {
	t.Helper()
	pins := map[string]*[]config.HostKey{
		"acidburn": &m.pinned,
		"zerocool": {
			{PublicKey: other},
		},
	}
	f := newRunnerFixture(t, nil)
	f.runner.KnownHosts = func(skip []string) []string {
		pinned := map[string][]config.HostKey{}
		for name, p := range pins {
			pinned[name] = *p
		}
		return testKnownHosts(skip, pinned)
	}
	f.runner.Compile = func(t target, _ host.Facts) (compiled, error) {
		c := compiled{
			resources: host.ResourceList{
				features.KnownHostsFile(f.runner.KnownHosts(nil)),
				host.Package{Name: "zsh"},
			},
		}
		if t.name == "acidburn" {
			c.hostKey = m
		}
		return c, nil
	}
	return f
}

// testKnownHosts lists the pinned keys of the hosts not in skip.
func testKnownHosts(skip []string, pinned map[string][]config.HostKey) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(pinned)) {
		if slices.Contains(skip, name) {
			continue
		}
		for _, k := range pinned[name] {
			out = append(out, name+" "+k.String())
		}
	}
	return out
}

// checkedContents are the contents of each File at path the agent checked.
func checkedContents(agent *fakeAgent, path string) []string {
	agent.mu.Lock()
	defer agent.mu.Unlock()
	var contents []string
	for _, list := range agent.checks {
		for _, r := range list {
			if file, ok := r.(host.File); ok && file.Path == path {
				contents = append(contents, file.Content)
			}
		}
	}
	return contents
}

func TestHostKeyMove_resumesWithKeyAlreadyPinned(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	pins := &pinRecorder{}
	m := pins.move(old)
	m.pinned = append(m.pinned, config.HostKey{PublicKey: managed})
	agent := &fakeAgent{}
	f := newRunnerFixture(t, nil)
	tg := f.target("acidburn", agent)
	a, _, err := connect(t.Context(), tg.transport, f.runner.Builds)
	require.NoError(t, err)
	defer a.bye()

	var done []string
	err = m.move(t.Context(), a, tg.transport, f.runner.Builds, managed, nil, func(s string) { done = append(done, s) })
	require.NoError(t, err)
	assert.Equal(t, []string{"replace " + ssh.FingerprintSHA256(managed)}, pins.steps)
	assert.Equal(
		t,
		[]config.HostKey{
			{PublicKey: managed},
		},
		m.pinned,
	)
	assert.Len(t, done, 2)
}

func TestHostKeyMove_stopsWhenPinCannotBeSaved(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	pins := &pinRecorder{pinErr: errors.New("read-only")}
	m := pins.move(old)
	agent := &fakeAgent{}
	f := newRunnerFixture(t, nil)
	tg := f.target("acidburn", agent)
	a, _, err := connect(t.Context(), tg.transport, f.runner.Builds)
	require.NoError(t, err)
	defer a.bye()

	err = m.move(t.Context(), a, tg.transport, f.runner.Builds, managed, nil, func(string) {})
	require.ErrorContains(t, err, "read-only")
	// sshd wasn't switched to a key that isn't pinned.
	assert.Empty(t, checkedIDs(agent))
}

func TestHostKeyPin(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	line := authorizedLine(managed)
	assert.Equal(
		t,
		features.HostKeyUnpinned,
		hostKeyPin(
			[]config.HostKey{
				{PublicKey: old},
			},
			line,
		),
	)
	assert.Equal(
		t,
		features.HostKeyUnpinned,
		hostKeyPin(
			[]config.HostKey{
				{PublicKey: old},
			},
			"",
		),
	)
	assert.Equal(
		t,
		features.HostKeyPinned,
		hostKeyPin(
			[]config.HostKey{
				{PublicKey: old},
				{PublicKey: managed},
			},
			line,
		),
	)
	assert.Equal(
		t,
		features.HostKeyPinnedAlone,
		hostKeyPin(
			[]config.HostKey{
				{PublicKey: managed},
			},
			line,
		),
	)
}

func TestPinnedTo(t *testing.T) {
	old, managed := testKey(t), testSigner(t, ssh.KeyAlgoECDSA384).PublicKey()
	o := &OpenSSH{
		Name: "acidburn",
		HostKey: checkHostKey("acidburn", []config.HostKey{
			{PublicKey: old},
		}),
		HostKeyAlgorithms: hostKeyAlgorithms([]config.HostKey{
			{PublicKey: old},
		}),
	}
	p := pinnedTo(o, managed).(*OpenSSH)
	require.NoError(t, p.HostKey("", nil, managed))
	require.ErrorIs(t, p.HostKey("", nil, old), errUnknownHostKey)
	assert.Equal(t, []string{ssh.KeyAlgoECDSA384}, p.HostKeyAlgorithms)
	// The original is unchanged.
	assert.NoError(t, o.HostKey("", nil, old))
}

func TestKnownHosts(t *testing.T) {
	ecdsa, ed25519 := mustHostKey(t, sshfpECDSA), mustHostKey(t, sshfpEd25519)
	ecdsaLine, ed25519Line := authorizedLine(ecdsa), authorizedLine(ed25519)
	inv := config.Inventory{
		Hosts: map[string]config.HostEntry{
			"web1": {
				Address: "192.0.2.1",
				DNSName: "web1.example.com",
				HostKeys: config.HostKeys{
					{PublicKey: ecdsa},
					{PublicKey: ed25519},
				},
			},
			"db1": {
				Address: "db1.example.com:2222",
				DNSName: "db1.example.com",
				HostKeys: config.HostKeys{
					{PublicKey: ecdsa},
				},
			},
			"v6": {
				Address: "2001:db8::1",
				HostKeys: config.HostKeys{
					{PublicKey: ed25519},
				},
			},
			"v6port": {
				Address: "[2001:db8::2]:2222",
				HostKeys: config.HostKeys{
					{PublicKey: ed25519},
				},
			},
			"local": {
				DNSName: "local.example.com",
				HostKeys: config.HostKeys{
					{PublicKey: ecdsa},
				},
			},
			"nameless": {
				HostKeys: config.HostKeys{
					{PublicKey: ecdsa},
				},
			},
			"unpinned": {
				Address: "192.0.2.9",
			},
		},
	}

	assert.Equal(
		t,
		[]string{
			"[db1.example.com]:2222 " + ecdsaLine,
			"local.example.com " + ecdsaLine,
			"2001:db8::1 " + ed25519Line,
			"[2001:db8::2]:2222 " + ed25519Line,
			"192.0.2.1,web1.example.com " + ecdsaLine,
			"192.0.2.1,web1.example.com " + ed25519Line,
		},
		knownHosts(inv, nil),
	)
}
