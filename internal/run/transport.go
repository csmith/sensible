package run

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/features"
)

var errUnknownHostKey = errors.New("isn't in its host_keys")

var errCredentialsRejected = errors.New(
	"credentials rejected; bootstrap again with --rotate --user and another account",
)

// OpenSSH starts a host's agent through its sensible account, whose
// forced command runs the agent under sudo.
type OpenSSH struct {
	// Name is the inventory name, which host keys are checked under.
	Name     string
	Address  string
	Signer   ssh.Signer
	Password string
	HostKey  ssh.HostKeyCallback
	// HostKeyAlgorithms restricts the host key types offered, so a host
	// with a known key isn't asked for a different type. Empty allows any.
	HostKeyAlgorithms []string
}

func (o *OpenSSH) Start(ctx context.Context) (*AgentPipe, error) {
	client, err := dialSSH(ctx,
		o.Address,
		&ssh.ClientConfig{
			User:              features.SensibleUser,
			Auth:              []ssh.AuthMethod{ssh.PublicKeys(o.Signer)},
			HostKeyCallback:   o.HostKey,
			HostKeyAlgorithms: o.HostKeyAlgorithms,
		},
	)
	// x/crypto/ssh has no error type for a refused key.
	if err != nil && strings.Contains(err.Error(), "ssh: unable to authenticate") {
		return nil, fmt.Errorf("%w: %w", errCredentialsRejected, err)
	}
	if err != nil {
		return nil, err
	}
	session, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	closeAll := func() error {
		_ = session.Close()
		return client.Close()
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = closeAll()
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = closeAll()
		return nil, err
	}
	session.Stderr = &agentStderr{host: o.Name}
	// The forced command replaces whatever's asked for.
	if err := session.Start("sensible-agent"); err != nil {
		_ = closeAll()
		return nil, err
	}
	if _, err := io.WriteString(stdin, o.Password+"\n"); err != nil {
		_ = closeAll()
		return nil, err
	}
	return &AgentPipe{
		Reader:    stdout,
		Writer:    stdin,
		Close:     closeAll,
		EarlyExit: errCredentialsRejected,
	}, nil
}

// dialTimeout is how long to wait for a host to answer. One that's up
// answers in well under a second; one that's off never does, and the
// kernel would otherwise keep retrying for minutes.
const dialTimeout = 10 * time.Second

func dialSSH(ctx context.Context, address string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		address = net.JoinHostPort(address, "22")
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, address, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// checkHostKey accepts only the host's host_keys, whatever
// address was dialled.
func checkHostKey(name string, known []config.HostKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if len(known) == 0 {
			return fmt.Errorf("%s has no host_keys", name)
		}
		for _, k := range known {
			if bytes.Equal(k.Marshal(), key.Marshal()) {
				return nil
			}
		}
		return fmt.Errorf("%s host key %s %w", name, describeKey(key), errUnknownHostKey)
	}
}

// hostKeyAlgorithms lists the types of the known keys, so a host isn't asked
// for a type it has no known key of.
func hostKeyAlgorithms(known []config.HostKey) []string {
	algos := make([]string, 0, len(known))
	for _, k := range known {
		algos = append(algos, keyAlgorithms(k.Type())...)
	}
	if len(algos) == 0 {
		return preferredHostKeyAlgorithms
	}
	return algos
}

// preferredHostKeyAlgorithms is the order a host's keys are pinned in when
// it has none yet: keys off 256-bit curves first, which Ed25519 and P-256
// are on.
var preferredHostKeyAlgorithms = []string{
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
}

// minRSABits is the smallest RSA host key that's preferred to Ed25519.
const minRSABits = 3072

// hostKeyRank orders keys by preference, lowest first. RSA keys shorter
// than minRSABits come last.
func hostKeyRank(key ssh.PublicKey) int {
	if key.Type() == ssh.KeyAlgoRSA {
		if !strongRSA(key) {
			return len(preferredHostKeyAlgorithms) + 1
		}
		return slices.Index(preferredHostKeyAlgorithms, ssh.KeyAlgoRSASHA512)
	}
	if i := slices.Index(preferredHostKeyAlgorithms, key.Type()); i >= 0 {
		return i
	}
	return len(preferredHostKeyAlgorithms)
}

// strongHostKey reports whether key is off a 256-bit curve and, if RSA, at
// least minRSABits long.
func strongHostKey(key ssh.PublicKey) bool {
	switch key.Type() {
	case ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return true
	case ssh.KeyAlgoRSA:
		return strongRSA(key)
	default:
		return false
	}
}

func strongRSA(key ssh.PublicKey) bool {
	c, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	pub, ok := c.CryptoPublicKey().(*rsa.PublicKey)
	return ok && pub.N.BitLen() >= minRSABits
}

// sortHostKeys sorts keys by hostKeyRank, keeping the order of equals.
func sortHostKeys(keys []ssh.PublicKey) {
	slices.SortStableFunc(keys, func(a, b ssh.PublicKey) int { return hostKeyRank(a) - hostKeyRank(b) })
}

func keyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

// authorizedKey is the sensible account's authorized_keys line, without
// options.
func authorizedKey(key ssh.PublicKey, name string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + features.SensibleUser + "@" + name
}

type agentStderr struct {
	host string
}

func (w *agentStderr) Write(p []byte) (int, error) {
	for line := range strings.SplitSeq(strings.TrimRight(string(p), "\n"), "\n") {
		debugf("%s agent: %s", w.host, printable(line))
	}
	return len(p), nil
}
