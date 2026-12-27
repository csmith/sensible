package run

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

// sshServer stands in for a host's sshd and the sensible account's forced
// sudo command, and takes on the credential changes the agent applies.
type sshServer struct {
	addr     string
	hostKey  ssh.Signer
	agent    *fakeAgent
	commands chan string

	mu       sync.Mutex
	cfg      *ssh.ServerConfig
	keys     []ssh.PublicKey
	password string
}

func newSSHServer(t *testing.T, client ssh.PublicKey, password string, agent *fakeAgent) *sshServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostKey, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)

	s := &sshServer{}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() == "sensible" && s.accepts(key) {
				return nil, nil
			}
			return nil, assert.AnError
		},
	}
	cfg.AddHostKey(hostKey)

	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	s.addr = l.Addr().String()
	s.cfg = cfg
	s.hostKey = hostKey
	s.password = password
	s.agent = agent
	s.keys = []ssh.PublicKey{client}
	s.commands = make(chan string, 10)
	agent.applied = s.applied
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	return s
}

func (s *sshServer) handle(conn net.Conn) {
	s.mu.Lock()
	cfg := *s.cfg
	s.mu.Unlock()
	_, chans, reqs, err := ssh.NewServerConn(conn, &cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range requests {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				var payload struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &payload)
				s.commands <- payload.Command
				go s.runAgent(ch)
			}
		}()
	}
}

func (s *sshServer) runAgent(ch ssh.Channel) {
	defer func() { _ = ch.Close() }()
	in := bufio.NewReader(ch)
	line, err := in.ReadString('\n')
	if err != nil || line != s.currentPassword()+"\n" {
		return
	}
	r, w := io.Pipe()
	go func() {
		_, _ = io.Copy(w, in)
		_ = w.Close()
	}()
	s.agent.serve(r, nopCloser{ch})
}

// addHostKey serves another host key, which must be done before any
// connection. The agent reports the server's keys in its facts.
func (s *sshServer) addHostKey(t *testing.T, key ssh.Signer) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.AddHostKey(key)
	if len(s.agent.facts.HostKeys) == 0 {
		s.agent.facts.HostKeys = []string{authorizedKey(s.hostKey.PublicKey(), "host")}
	}
	s.agent.facts.HostKeys = append(s.agent.facts.HostKeys, authorizedKey(key.PublicKey(), "host"))
}

func (s *sshServer) accepts(key ssh.PublicKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), key.Marshal()) })
}

func (s *sshServer) applied(r host.Resource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r := r.(type) {
	case host.Command:
		if p, ok := r.Env["SENSIBLE_PASSWORD"]; ok {
			s.password = p
		}
	case host.File:
		if r.Path != "/etc/ssh/authorized_keys/sensible" {
			return
		}
		s.keys = nil
		rest := []byte(r.Content)
		for {
			key, _, _, next, err := ssh.ParseAuthorizedKey(rest)
			if err != nil {
				return
			}
			s.keys = append(s.keys, key)
			rest = next
		}
	}
}

func (s *sshServer) acceptedKeys() []ssh.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

func (s *sshServer) currentPassword() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.password
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

type sshFixture struct {
	keyPEM    string
	server    *sshServer
	transport *OpenSSH
	builds    fakeBuilds
}

func newSSHFixture(t *testing.T, serverPassword string, hostKeys func(*sshServer) []config.HostKey) *sshFixture {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	builds := newFakeBuilds(t)
	server := newSSHServer(
		t,
		signer.PublicKey(),
		serverPassword,
		&fakeAgent{
			hash:  builds["amd64"].Hash,
			facts: host.Facts{OSFamily: "debian"},
		},
	)

	known := hostKeys(server)
	return &sshFixture{
		keyPEM: string(pem.EncodeToMemory(block)),
		server: server,
		builds: builds,
		transport: &OpenSSH{
			Name:              "acidburn",
			Address:           server.addr,
			Signer:            signer,
			Password:          "hunter2",
			HostKey:           checkHostKey("acidburn", known),
			HostKeyAlgorithms: hostKeyAlgorithms(known),
		},
	}
}

func serverKey(s *sshServer) []config.HostKey {
	return []config.HostKey{
		{PublicKey: s.hostKey.PublicKey()},
	}
}

func TestOpenSSH_connectsAndChecksHostKey(t *testing.T) {
	f := newSSHFixture(t, "hunter2", serverKey)

	a, upgraded, err := connect(t.Context(), f.transport, f.builds)
	require.NoError(t, err)
	facts, err := a.facts()
	require.NoError(t, err)
	a.bye()

	assert.False(t, upgraded)
	assert.Equal(t, "debian", facts.OSFamily)
	assert.Equal(t, "sensible-agent", <-f.server.commands)
}

func TestOpenSSH_wrongPasswordIsReportedAsRejectedCredentials(t *testing.T) {
	f := newSSHFixture(t, "something else", serverKey)

	_, _, err := connect(t.Context(), f.transport, f.builds)

	assert.ErrorIs(t, err, errCredentialsRejected)
}

func TestOpenSSH_refusedKeyIsReportedAsRejectedCredentials(t *testing.T) {
	f := newSSHFixture(t, "hunter2", serverKey)
	f.server.keys = []ssh.PublicKey{testKey(t)}

	_, _, err := connect(t.Context(), f.transport, f.builds)

	assert.ErrorIs(t, err, errCredentialsRejected)
}

func TestOpenSSH_rejectsHostWithNoKeys(t *testing.T) {
	f := newSSHFixture(t, "hunter2", func(*sshServer) []config.HostKey { return nil })

	_, _, err := connect(t.Context(), f.transport, f.builds)

	assert.ErrorContains(t, err, "no host_keys")
}

func TestOpenSSH_rejectsChangedHostKey(t *testing.T) {
	_, other, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherKey, err := ssh.NewSignerFromKey(other)
	require.NoError(t, err)
	f := newSSHFixture(
		t,
		"hunter2",
		func(*sshServer) []config.HostKey {
			return []config.HostKey{
				{PublicKey: otherKey.PublicKey()},
			}
		},
	)

	_, _, err = connect(t.Context(), f.transport, f.builds)

	assert.ErrorContains(t, err, ssh.FingerprintSHA256(f.server.hostKey.PublicKey()))
}

func TestHostAddress(t *testing.T) {
	hostname, err := os.Hostname()
	require.NoError(t, err)

	tests := []struct {
		name    string
		host    string
		address string
		want    string
	}{
		{"remote host", "not-" + hostname, "203.0.113.1:2222", "203.0.113.1:2222"},
		{"remote host with no address", "not-" + hostname, "", ""},
		{"this machine", hostname, "203.0.113.1", "127.0.0.1"},
		{"this machine with a port", hostname, "203.0.113.1:2222", "127.0.0.1:2222"},
		{"this machine with no address", hostname, "", "127.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				assert.Equal(t, tt.want, hostAddress(tt.host, config.HostEntry{Address: tt.address}))
			},
		)
	}
}
