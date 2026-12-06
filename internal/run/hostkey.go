package run

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/features"
	"chameth.com/sensible/internal/host"
)

// hostKeyMove moves a host's pin to the host key sshd.manage_host_key gives
// it. The pins always include whichever key sshd offers, so a move that
// stops part way leaves the host reachable, and running it again finishes it.
type hostKeyMove struct {
	// needed is set when the managed key isn't yet the only one pinned.
	needed bool
	// switchTo makes sshd offer only the managed key, and cleanup removes
	// the others once they're unpinned.
	switchTo host.ResourceList
	cleanup  host.ResourceList
	pinned   []config.HostKey
	// pin adds a key to the host's pins, and replace makes one the only one.
	pin     func(ssh.PublicKey) error
	replace func(ssh.PublicKey) error
}

// newHostKeyMove is nil unless the host's config sets
// sshd.manage_host_key.
func newHostKeyMove(repo *config.Repo, h features.Host, pinned []config.HostKey) (*hostKeyMove, error) {
	if h.Config.SSHD == nil || !h.Config.SSHD.ManageHostKey {
		return nil, nil
	}
	switchTo, err := features.HostKeySwitch(h)
	if err != nil {
		return nil, err
	}
	return &hostKeyMove{
		needed:   h.HostKeyPin != features.HostKeyPinnedAlone,
		switchTo: switchTo,
		cleanup:  features.HostKeyCleanup(),
		pinned:   pinned,
		pin: func(key ssh.PublicKey) error {
			savingCredentials.Lock()
			defer savingCredentials.Unlock()
			return repo.AddHostKey(h.Name, key)
		},
		replace: func(key ssh.PublicKey) error {
			savingCredentials.Lock()
			defer savingCredentials.Unlock()
			return repo.ReplaceHostKeys(h.Name, key)
		},
	}, nil
}

// hostKeyPin is how pinned pins the managed key, an authorized_keys line.
func hostKeyPin(pinned []config.HostKey, managed string) features.HostKeyPin {
	key, err := parseHostKey(managed)
	if err != nil || !slices.ContainsFunc(pinned, sameKey(key)) {
		return features.HostKeyUnpinned
	}
	if len(pinned) == 1 {
		return features.HostKeyPinnedAlone
	}
	return features.HostKeyPinned
}

// knownHosts are the known_hosts lines for the pinned keys of the inventory's
// hosts, other than those in skip. Each host is listed under its address and
// DNS name, with the port of its address, which is the only one its pins are
// known to be good for.
func knownHosts(inv config.Inventory, skip []string) []string {
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(inv.Hosts)) {
		if slices.Contains(skip, name) {
			continue
		}
		entry := inv.Hosts[name]
		addr, port, err := net.SplitHostPort(entry.Address)
		if err != nil {
			addr, port = entry.Address, "22"
		}
		var names []string
		for _, n := range []string{addr, entry.DNSName} {
			if n == "" {
				continue
			}
			if port != "22" {
				n = "[" + n + "]:" + port
			}
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			continue
		}
		for _, k := range entry.HostKeys {
			lines = append(lines, strings.Join(names, ",")+" "+k.String())
		}
	}
	return lines
}

func parseHostKey(line string) (ssh.PublicKey, error) {
	if line == "" {
		return nil, errors.New("there's no such key")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, fmt.Errorf("%q isn't a public key", line)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, err
	}
	return ssh.ParsePublicKey(blob)
}

func sameKey(key ssh.PublicKey) func(config.HostKey) bool {
	return func(k config.HostKey) bool { return bytes.Equal(k.Marshal(), key.Marshal()) }
}

func describeKey(key ssh.PublicKey) string {
	return key.Type() + " " + ssh.FingerprintSHA256(key)
}

// move pins key, applies pre and switchTo over a so that sshd offers only
// key, and once a connection checked against key alone works, makes it the
// only one pinned and applies cleanup over that connection. reach is the
// transport that accepts only key. done reports each finished step.
func (m *hostKeyMove) move(
	ctx context.Context,
	a *agent,
	reach Transport,
	builds Builds,
	key ssh.PublicKey,
	pre host.ResourceList,
	done func(step string),
) error {
	if !slices.ContainsFunc(m.pinned, sameKey(key)) {
		if err := m.pin(key); err != nil {
			return err
		}
		m.pinned = append(m.pinned, config.HostKey{PublicKey: key})
		done("pinned host key " + describeKey(key) + " beside the old")
	}
	if err := applyAccess(a, append(slices.Clone(pre), m.switchTo...)); err != nil {
		return fmt.Errorf("switching sshd to host key %s: %w", describeKey(key), err)
	}
	done("switched sshd to host key " + describeKey(key))

	b, err := connectRetrying(ctx, reach, builds, func(err error) bool {
		// The listener may not have taken up the new key yet.
		return reloading(err) || errors.Is(err, errUnknownHostKey)
	})
	if err != nil {
		return fmt.Errorf("connecting with only host key %s, so the old stay pinned: %w", describeKey(key), err)
	}
	defer b.bye()
	if len(m.pinned) != 1 {
		if err := m.replace(key); err != nil {
			return err
		}
		m.pinned = []config.HostKey{
			{PublicKey: key},
		}
		done("unpinned the old host keys")
	}
	if err := applyAccess(b, m.cleanup); err != nil {
		return fmt.Errorf("removing the old host keys: %w", err)
	}
	return nil
}

// pinnedTo is t accepting only key, if it's an OpenSSH transport.
func pinnedTo(t Transport, key ssh.PublicKey) Transport {
	o, ok := t.(*OpenSSH)
	if !ok {
		return t
	}
	c := *o
	c.HostKey = checkHostKey(c.Name, []config.HostKey{
		{PublicKey: key},
	})
	c.HostKeyAlgorithms = keyAlgorithms(key.Type())
	return &c
}

// moveHostKey moves the host's pin to its managed key, which the apply
// before it may only just have generated.
func (h *hostRun) moveHostKey(ctx context.Context, out *renderer, builds Builds) {
	err := func() error {
		facts, err := h.agent.facts()
		if err != nil {
			return err
		}
		key, err := parseHostKey(facts.ManagedHostKey)
		if err != nil {
			return fmt.Errorf("reading the managed host key: %w", err)
		}
		err = h.hostKey.move(ctx,
			h.agent,
			pinnedTo(h.transport, key),
			builds,
			key,
			nil,
			func(step string) { out.applyStep(h, step) },
		)
		if err == nil {
			h.movedTo = key
		}
		return err
	}()
	if err != nil {
		h.failed = true
		out.applyError(h, err)
	}
}

// moving is whether the host's pin is to be moved after its resources are
// applied.
func (h *hostRun) moving() bool {
	return h.err == nil && h.hostKey != nil && h.hostKey.needed
}

// connectRetrying connects with t, trying again for a while after errors
// that retry accepts, such as those while sshd reloads.
func connectRetrying(ctx context.Context, t Transport, builds Builds, retry func(error) bool) (*agent, error) {
	deadline := time.Now().Add(verifyTimeout)
	for {
		a, _, err := connect(ctx, t, builds)
		if err == nil {
			return a, nil
		}
		if !retry(err) || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(verifyRetryInterval):
		}
	}
}

// RepinNewKey replaces each host's managed host key with a fresh one,
// moving its pin as turning sshd.manage_host_key on does.
func RepinNewKey(ctx context.Context, configDir string, hosts []string, out io.Writer) error {
	repo, err := openRepo(configDir, out)
	if err != nil {
		return err
	}
	names, err := selectHosts(repo.Inventory(), hosts)
	if err != nil {
		return err
	}
	r := newRenderer(out)
	r.section("Replacing host keys")
	builds := NewEmbeddedBuilds()
	failed := false
	for _, name := range names {
		result, err := newHostKey(ctx, repo, builds, name)
		if err != nil {
			failed = true
			r.item(r.p.failure(name + ": " + err.Error())...)
			continue
		}
		r.item(r.p.ok("✓") + " " + name + ": " + result)
	}
	return failedErr(failed)
}

// newHostKey generates a key to replace the host's managed one, unless an
// earlier run left one, and moves the host to it.
func newHostKey(ctx context.Context, repo *config.Repo, builds Builds, name string) (string, error) {
	h := &hostRun{target: newTarget(repo, name)}
	if h.err != nil {
		return "", h.err
	}
	h.connect(ctx, builds)
	if h.agent != nil {
		defer h.agent.bye()
	}
	if h.err != nil {
		return "", h.err
	}
	c, err := compiler(repo)(h.target, h.facts)
	if err != nil {
		return "", err
	}
	m := c.hostKey
	switch {
	case m == nil:
		return "", errors.New("doesn't set sshd.manage_host_key")
	case h.facts.NextHostKey == "" && m.needed:
		return "", errors.New("is still being moved to its managed host key; run `sensible apply` first")
	case h.facts.NextHostKey == "":
		if err := applyAccess(h.agent, host.ResourceList{features.NextHostKey()}); err != nil {
			return "", err
		}
		if h.facts, err = h.agent.facts(); err != nil {
			return "", err
		}
	}
	key, err := parseHostKey(h.facts.NextHostKey)
	if err != nil {
		return "", fmt.Errorf("reading the new host key: %w", err)
	}
	pre := host.ResourceList{features.InstallNextHostKey()}
	if err := m.move(ctx, h.agent, pinnedTo(h.transport, key), builds, key, pre, func(string) {}); err != nil {
		return "", err
	}
	return "pinned to " + describeKey(key), nil
}
