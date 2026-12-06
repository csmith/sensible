package run

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

const sshfpECDSA = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBKg1Mg342buMTTinUNqQjQTD" +
	"gE9Z1wzxo+VFVnvhS1jxv7ygYYgdCTEwQ7jqksQalXJeTz2u7jzcY7f1l3KMY6SJc6LZTtjkHVV/ZR6rnuwAFJX6Q9AM0mCz" +
	"ttvuLzqNQg=="

// sshfpECDSARR is the record `ssh-keygen -r` gives for the key above.
const sshfpECDSARR = "3 2 a30c26ae6b81efc76559ee33461a6073e0dccf7c7bf044cf9d6ac7f9df1a42a5"

const sshfpEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMVlO0GUzFx9S187QLQpkZNIoZCSjRE39FOqARW6psFY root@host"

// sshfpEd25519RR is the record `ssh-keygen -r` gives for the key above.
const sshfpEd25519RR = "4 2 a794c61652ff8aafe966ae3485fafd7bbfa98ea715403d866615be344362ba47"

const sshfpRSA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCiAUQsQgbgEIXHToM1EPyZR3dffZml0sDUKvdUzdtA8qnWgUBGrHm7jaBM" +
	"Sw7TGcI8WGLUGmtfeO7BD41foBP0/3UU3hiqfGzQU5jFpebYx0kpu3TnKo/Tcnrm8FZ8aRxAG0NgLEcvSvJ2QeYLjTd0z7vz" +
	"klNDhLxpmcbdgnvqF2/pYrFM56r2N1ydoQqqN1x6K9FGh+dsAvHMfK2pR0KKO2q4s6Yb9UaGDTUlRWeeqG1qiyQEpL9HGXz4" +
	"b+cAlHz/IfV4s8JAYa6WjUlTFlNYznbhTyIK4EPNvKEM/Cit3IORMY3J+hqMtXYOtgLGbNJHnlDjPySrepisEIC9+ozsK4uk" +
	"IhHjvtgGFiJlRjShrjykTf4cInp2i5rIWLRr1Lr1XdYZFN3QsBNAoMfyP2rO7HiWm/jj+btI0jA1+NcLiIg/UDRFyRk76qqt" +
	"ZQPtDDq3WI2v+JUDbDf8evvKZv3yuubRoe4jMPRqZBDYHZuJUToZGGkf254h5KMgOc3Z78k="

// sshfpRSARR is the record `ssh-keygen -r` gives for the key above.
const sshfpRSARR = "1 2 9b8c320d384d17b0d496ef7fbd0cf710ad51db8d27cc5157301c788feeb811a4"

func mustHostKey(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	key, err := parseHostKey(line)
	require.NoError(t, err)
	return key
}

func TestSSHFPRecords(t *testing.T) {
	assert.Equal(
		t,
		[]string{sshfpRSARR, sshfpECDSARR, sshfpEd25519RR},
		sshfpRecords(
			[]ssh.PublicKey{
				mustHostKey(t, sshfpRSA),
				mustHostKey(t, sshfpECDSA),
				mustHostKey(t, sshfpEd25519),
			},
		),
	)
}

func TestOfferedHostKeys(t *testing.T) {
	facts := host.Facts{
		HostKeys:       []string{sshfpRSA, sshfpEd25519, "ssh-mldsa44-ed25519 not-a-key", sshfpECDSA},
		ManagedHostKey: sshfpECDSA,
	}
	rsa := config.HostKey{PublicKey: mustHostKey(t, sshfpRSA)}
	managed := config.HostKey{PublicKey: mustHostKey(t, sshfpECDSA)}

	// Until the managed key is pinned, sshd offers the default keys.
	assert.Len(t, offeredHostKeys(facts, []config.HostKey{rsa}), 3)
	assert.Equal(t, []ssh.PublicKey{managed.PublicKey}, offeredHostKeys(facts, []config.HostKey{rsa, managed}))
	assert.Equal(t, []ssh.PublicKey{managed.PublicKey}, offeredHostKeys(facts, []config.HostKey{managed}))
}

func sshfpRunner() *Runner {
	return &Runner{
		DNSSettings: config.DNSSettings{Provider: "mydnshost", SSHFP: true},
		DNSNames:    map[string]string{"acidburn": "acidburn.example.com"},
	}
}

func TestManagedNames_sshfp(t *testing.T) {
	r := sshfpRunner()
	h := &hostRun{
		name:    "acidburn",
		dnsName: "acidburn.example.com",
		hostKeys: []config.HostKey{
			{PublicKey: mustHostKey(t, sshfpRSA)},
		},
		agent: &agent{},
		facts: host.Facts{
			DefaultIPv4: "203.0.113.2",
			HostKeys:    []string{sshfpRSA, sshfpEd25519},
		},
	}

	names, warnings, afterMove := r.managedNames([]*hostRun{h})
	require.Len(t, names, 1)
	assert.Equal(
		t,
		map[string][]string{
			"A":     {"203.0.113.2"},
			"SSHFP": {sshfpRSARR, sshfpEd25519RR},
		},
		names[0].types,
	)
	assert.Empty(t, warnings)
	assert.Empty(t, afterMove)

	// A host whose pin is moving waits for its new key.
	h.hostKey = &hostKeyMove{needed: true}
	names, warnings, afterMove = r.managedNames([]*hostRun{h})
	require.Len(t, names, 1)
	assert.Equal(
		t,
		map[string][]string{
			"A": {"203.0.113.2"},
		},
		names[0].types,
	)
	assert.Equal(
		t,
		[]string{"SSHFP records for acidburn.example.com are planned once acidburn's host key has moved"},
		warnings,
	)
	assert.Equal(t, []*hostRun{h}, afterMove)

	// One that reported no keys keeps the records it has.
	h.hostKey, h.facts.HostKeys = nil, nil
	names, _, _ = r.managedNames([]*hostRun{h})
	assert.Equal(
		t,
		map[string][]string{
			"A": {"203.0.113.2"},
		},
		names[0].types,
	)
}

func TestManagedNames_sshfpTurnedOffRemovesRecords(t *testing.T) {
	r := sshfpRunner()
	r.DNSSettings.SSHFP = false
	r.DNSState = map[string][]string{
		"acidburn.example.com": {"A", "SSHFP"},
	}
	h := &hostRun{
		name:    "acidburn",
		dnsName: "acidburn.example.com",
		agent:   &agent{},
		facts: host.Facts{
			DefaultIPv4: "203.0.113.2",
			HostKeys:    []string{sshfpRSA},
		},
	}

	names, _, _ := r.managedNames([]*hostRun{h})
	require.Len(t, names, 1)
	assert.Equal(
		t,
		map[string][]string{
			"A":     {"203.0.113.2"},
			"SSHFP": nil,
		},
		names[0].types,
	)

	var saved map[string][]string
	r.SaveDNSState = func(s map[string][]string) error { saved = s; return nil }
	require.NoError(t, r.recordDNS(names[0].stateChange()))
	assert.Equal(
		t,
		map[string][]string{
			"acidburn.example.com": {"A"},
		},
		saved,
	)

	// Once forgotten, there's nothing more to remove.
	names, _, _ = r.managedNames([]*hostRun{h})
	assert.Equal(
		t,
		map[string][]string{
			"A": {"203.0.113.2"},
		},
		names[0].types,
	)
}

func TestPlanDNS_sshfpReplacesStaleRecords(t *testing.T) {
	provider := &fakeDNS{
		zones: map[string]bool{"example.com": true},
		records: []dnsRecord{
			{
				id:      "1",
				name:    "acidburn",
				rtype:   "SSHFP",
				content: "1 2 9B8C320D384D17B0D496EF7FBD0CF710AD51DB8D27CC5157301C788FEEB811A4",
			},
			{
				id:      "2",
				name:    "acidburn",
				rtype:   "SSHFP",
				content: "4 1 0123456789abcdef",
			},
		},
	}
	r := sshfpRunner()
	r.DNS = func(config.DNSSettings) (dnsProvider, error) { return provider, nil }

	p := r.planDNS(
		t.Context(),
		[]managedName{
			{
				fqdn: "acidburn.example.com",
				types: map[string][]string{
					"SSHFP": {sshfpRSARR},
				},
			},
		},
		nil,
	)

	require.Empty(t, p.errs)
	require.Len(t, p.changes, 1)
	// The stored fingerprint's case doesn't matter.
	assert.Equal(t, []string{"2"}, ids(p.changes[0].records.remove))
	assert.Empty(t, p.changes[0].records.add)
}

func TestExecute_sshfpFollowsHostKeyMove(t *testing.T) {
	f, provider, _ := dnsFixture(t)
	f.runner.DNSSettings.SSHFP = true
	var state map[string][]string
	f.runner.SaveDNSState = func(s map[string][]string) error { state = s; return nil }
	old := mustHostKey(t, sshfpRSA)
	pins := &pinRecorder{}
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	acidburn := f.target(
		"acidburn",
		&fakeAgent{
			facts: host.Facts{
				DefaultIPv4:    "203.0.113.1",
				HostKeys:       []string{sshfpRSA, sshfpECDSA},
				ManagedHostKey: sshfpECDSA,
			},
		},
	)
	acidburn.dnsName = "acidburn.example.com"

	err := f.runner.Execute(t.Context(), []target{acidburn}, true)

	require.NoError(t, err)
	out := f.out.String()
	assert.Contains(t, out, "SSHFP records for acidburn.example.com are planned once acidburn's host key has moved")
	assert.Contains(t, out, "> Applying DNS changes\n  ✓ SSHFP acidburn.example.com\n")
	require.Len(t, provider.applied, 1)
	assert.Equal(
		t,
		[]dnsRecord{
			{name: "acidburn", rtype: "SSHFP", content: sshfpECDSARR},
		},
		provider.applied[0].changes.add,
	)
	assert.Contains(t, state["acidburn.example.com"], "SSHFP")
}

func TestExecute_sshfpLeftAloneWhenHostKeyMoveFails(t *testing.T) {
	f, provider, _ := dnsFixture(t)
	f.runner.DNSSettings.SSHFP = true
	old := mustHostKey(t, sshfpRSA)
	pins := &pinRecorder{}
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{resources: testResources, hostKey: pins.move(old)}, nil
	}
	acidburn := f.target(
		"acidburn",
		&fakeAgent{
			facts: host.Facts{DefaultIPv4: "203.0.113.1", ManagedHostKey: sshfpECDSA},
		},
	)
	acidburn.dnsName = "acidburn.example.com"
	acidburn.transport = &countingTransport{Transport: acidburn.transport, n: 1}

	err := f.runner.Execute(t.Context(), []target{acidburn}, true)

	require.ErrorIs(t, err, errFailed)
	assert.Empty(t, provider.applied)
}
