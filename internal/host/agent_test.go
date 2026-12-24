package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scriptedResource can cross the protocol, unlike fakeResource.
type scriptedResource struct {
	Name   string       `json:"name"`
	Drift  bool         `json:"drift"`
	Fail   string       `json:"fail"`
	Notify ResourceList `json:"notify"`
}

var (
	scriptedMutex   sync.Mutex
	scriptedApplied []string
)

func init() {
	resourceTypes["scriptedResource"] = reflect.TypeFor[scriptedResource]()
}

func (r scriptedResource) ID() string             { return "scripted:" + r.Name }
func (r scriptedResource) Notifies() ResourceList { return r.Notify }

func (r scriptedResource) Check(context.Context, Sys) (Change, error) {
	return Change{InSync: !r.Drift, Diff: "+ " + r.Name}, nil
}

func (r scriptedResource) Apply(context.Context, Sys) error {
	scriptedMutex.Lock()
	defer scriptedMutex.Unlock()
	scriptedApplied = append(scriptedApplied, r.Name)
	if r.Fail != "" {
		return errors.New(r.Fail)
	}
	return nil
}

type testAgent struct {
	agent    *agent
	ctrl     *Conn
	fromCtrl *io.PipeWriter
	toCtrl   *io.PipeReader
	done     chan error
	execed   []string
}

func startAgent(t *testing.T, execErr error) *testAgent {
	t.Helper()
	scriptedApplied = nil
	sys := newTestSys(t)
	sys.write("/etc/os-release", "ID=debian\nVERSION_CODENAME=trixie\n")
	sys.write("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA root@host\n")
	sys.write("/etc/ssh/ssh_host_ed25519_key", "private")
	sys.write("/etc/ssh/ssh_host_sensible_key.next.pub", "ecdsa-sha2-nistp384 BBBB\n")
	sys.on("uname -m", "aarch64\n", 0)
	sys.on("ip -j -4 route get 1.1.1.1", `[{"dst":"1.1.1.1","gateway":"192.0.2.1","prefsrc":"192.0.2.10"}]`, 0)
	sys.on("ip -j -6 route get 2606:4700:4700::1111", "", 2)

	exe := filepath.Join(t.TempDir(), "sensible-agent")
	require.NoError(t, os.WriteFile(exe, []byte("old binary"), 0o755))

	ta := &testAgent{done: make(chan error, 1)}
	ta.agent = &agent{
		sys:        sys,
		log:        io.Discard,
		executable: exe,
		exec: func(argv0 string, _ []string, _ []string) error {
			ta.execed = append(ta.execed, argv0)
			return execErr
		},
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ta.fromCtrl, ta.toCtrl = inW, outR
	ta.ctrl = NewConn(outR, inW)
	go func() {
		err := ta.agent.serve(context.Background(), inR, outW)
		_ = outW.Close()
		ta.done <- err
	}()
	t.Cleanup(
		func() {
			_ = inW.Close()
			_ = outR.Close()
		},
	)
	return ta
}

func (ta *testAgent) receive(t *testing.T) any {
	t.Helper()
	msg, err := ta.ctrl.Receive()
	require.NoError(t, err)
	return msg
}

func TestServe_HelloFactsCheckApplyBye(t *testing.T) {
	ta := startAgent(t, nil)

	sum := sha256.Sum256([]byte("old binary"))
	assert.Equal(
		t,
		Hello{Proto: ProtocolVersion, Hash: hex.EncodeToString(sum[:]), Arch: runtime.GOARCH},
		ta.receive(t),
	)

	require.NoError(t, ta.ctrl.Send(FactsRequest{}))
	facts := ta.receive(t).(FactsReply).Facts
	assert.Equal(t, "debian", facts.OSFamily)
	assert.Equal(t, "trixie", facts.Release)
	assert.Equal(t, "aarch64", facts.Arch)
	assert.Equal(t, "192.0.2.10", facts.DefaultIPv4)
	assert.Empty(t, facts.DefaultIPv6)
	assert.Equal(t, []string{"ssh-ed25519 AAAA root@host"}, facts.HostKeys)
	assert.Empty(t, facts.ManagedHostKey)
	assert.Equal(t, "ecdsa-sha2-nistp384 BBBB", facts.NextHostKey)

	list := ResourceList{
		scriptedResource{
			Name:  "a",
			Drift: true,
			Notify: ResourceList{
				scriptedResource{Name: "h"},
			},
		},
		scriptedResource{
			Name: "b",
		},
	}
	require.NoError(t, ta.ctrl.Send(Check{Resources: list}))
	assert.Equal(t, Checked{ID: "scripted:a", Status: StatusDrifted, Diff: "+ a"}, ta.receive(t))
	assert.Equal(t, Checked{ID: "scripted:b", Status: StatusInSync}, ta.receive(t))
	assert.Equal(t, Done{}, ta.receive(t))

	require.NoError(t, ta.ctrl.Send(Apply{}))
	assert.Equal(t, Applying{ID: "scripted:a"}, ta.receive(t))
	assert.Equal(t, Applied{ID: "scripted:a", Status: StatusChanged, Diff: "+ a"}, ta.receive(t))
	assert.Equal(t, Applied{ID: "scripted:b", Status: StatusInSync}, ta.receive(t))
	assert.Equal(t, Applying{ID: "scripted:h", Handler: true}, ta.receive(t))
	assert.Equal(t, Applied{ID: "scripted:h", Status: StatusChanged, Handler: true}, ta.receive(t))
	assert.Equal(t, Done{}, ta.receive(t))

	require.NoError(t, ta.ctrl.Send(Bye{}))
	assert.NoError(t, <-ta.done)
	assert.Equal(t, []string{"a", "h"}, scriptedApplied)
}

func TestServe_TriggerReachesAWatcherInALaterRound(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)
	sys := ta.agent.sys.(*testSys)
	sys.on("systemctl restart app", "", 0)
	cert := File{Path: "/srv/certs/web/tls.crt", Content: "renewed\n"}
	sys.write(cert.Path, "expiring\n")
	first := ResourceList{cert}
	full := ResourceList{
		cert,
		Command{
			Name:      "restart app",
			Watch:     []string{cert.ID()},
			ApplyArgv: []string{"systemctl", "restart", "app"},
		},
	}
	check := func(list ResourceList) []string {
		require.NoError(t, ta.ctrl.Send(Check{Resources: list}))
		var got []Checked
		for {
			msg := ta.receive(t)
			if c, ok := msg.(Checked); ok {
				got = append(got, c)
				continue
			}
			require.Equal(t, Done{}, msg)
			return statuses(got)
		}
	}
	apply := func() {
		require.NoError(t, ta.ctrl.Send(Apply{}))
		for {
			if msg, ok := ta.receive(t).(Done); ok {
				require.False(t, msg.Failed)
				return
			}
		}
	}

	check(full)
	check(first)
	apply()
	assert.NotContains(t, sys.ran, "systemctl restart app")

	assert.Equal(t, []string{"file:/srv/certs/web/tls.crt in-sync", "command:restart app drifted"}, check(full))
	apply()
	assert.Contains(t, sys.ran, "systemctl restart app")

	assert.Equal(
		t,
		[]string{"file:/srv/certs/web/tls.crt in-sync", "command:restart app in-sync"},
		check(full),
		"it's no longer owed once it's applied",
	)
}

func TestServe_UnreadableOwedJournalIsAnError(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)
	ta.agent.sys.(*testSys).write(OwedPath, "not json")

	require.NoError(t, ta.ctrl.Send(Check{
		Resources: ResourceList{
			scriptedResource{Name: "a", Drift: true},
		},
	}))
	msg := ta.receive(t)
	require.IsType(t, Error{}, msg)
	assert.Contains(t, msg.(Error).Message, OwedPath)
}

func TestServe_ApplyWithoutCheckIsAnError(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Apply{}))
	assert.IsType(t, Error{}, ta.receive(t))

	require.NoError(t, ta.fromCtrl.Close())
	assert.NoError(t, <-ta.done, "EOF ends the session cleanly")
}

func TestServe_PingIsIgnored(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Ping{}))
	require.NoError(t, ta.ctrl.Send(FactsRequest{}))
	assert.IsType(t, FactsReply{}, ta.receive(t), "nothing answers the Ping")
}

func TestServe_UpgradeReplacesAndExecs(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Upgrade{Binary: []byte("new binary")}))
	require.NoError(t, ta.ctrl.Send(Bye{}))
	require.NoError(t, <-ta.done)

	assert.Equal(t, []string{ta.agent.executable}, ta.execed)
	data, err := os.ReadFile(ta.agent.executable)
	require.NoError(t, err)
	assert.Equal(t, "new binary", string(data))
	entries, err := os.ReadDir(filepath.Dir(ta.agent.executable))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary file is left beside the executable")
}

func TestServe_FailedUpgradeKeepsServing(t *testing.T) {
	ta := startAgent(t, errors.New("exec format error"))
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Upgrade{Binary: []byte("new binary")}))
	msg := ta.receive(t)
	require.IsType(t, Error{}, msg)
	assert.Contains(t, msg.(Error).Message, "exec format error")

	require.NoError(t, ta.ctrl.Send(FactsRequest{}))
	assert.IsType(t, FactsReply{}, ta.receive(t))
}

func TestServe_LostConnectionFinishesWithHandlers(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)
	list := ResourceList{
		scriptedResource{
			Name:  "a",
			Drift: true,
			Notify: ResourceList{
				scriptedResource{Name: "h"},
			},
		},
		scriptedResource{
			Name:  "b",
			Drift: true,
		},
	}
	require.NoError(t, ta.ctrl.Send(Check{Resources: list}))
	for range 3 {
		ta.receive(t)
	}

	require.NoError(t, ta.ctrl.Send(Apply{}))
	require.NoError(t, ta.toCtrl.Close())

	require.Error(t, <-ta.done)
	assert.Equal(t, []string{"a", "h"}, scriptedApplied)
}

func TestServe_PruneListsAndRemovesLeftovers(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)
	sys := ta.agent.sys.(*testSys)
	sys.write("/srv/volumes/old/data/file", "")
	sys.write("/srv/volumes/older/data/file", "")

	require.NoError(t, ta.ctrl.Send(Check{
		Resources: ResourceList{
			Volumes{Path: "/srv/volumes"},
		},
	}))
	ta.receive(t)
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Prune{}))
	assert.Equal(
		t,
		Leftovers{
			ID:    "volumes:/srv/volumes",
			Items: []string{"/srv/volumes/old", "/srv/volumes/older"},
		},
		ta.receive(t),
	)
	assert.Equal(t, Done{}, ta.receive(t))

	require.NoError(t, ta.ctrl.Send(Remove{ID: "volumes:/srv/volumes", Item: "/srv/volumes/old"}))
	assert.Equal(t, Removed{ID: "volumes:/srv/volumes", Item: "/srv/volumes/old"}, ta.receive(t))
	assert.False(t, sys.exists("/srv/volumes/old"))
	assert.True(t, sys.exists("/srv/volumes/older/data/file"))

	require.NoError(t, ta.ctrl.Send(Remove{ID: "volumes:/srv/volumes", Item: "/etc"}))
	removed := ta.receive(t).(Removed)
	assert.Contains(t, removed.Error, "no longer a leftover")
	assert.True(t, sys.exists("/etc/os-release"))
}

func TestServe_ForgetsRecordedLeftovers(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)
	sys := ta.agent.sys.(*testSys)
	const dir = WrittenDir + "/files"
	f := File{Path: "/etc/zram.conf", Content: "[zram0]\n"}
	record := WrittenRecordIn(dir, f)
	sys.write(f.Path, f.Content)
	sys.write(record.Path, record.Content)
	sys.write("/srv/volumes/old/data", "")
	resources := ResourceList{
		Volumes{Path: "/srv/volumes"},
		Disowned{Name: "files", Records: dir},
	}
	require.NoError(t, ta.ctrl.Send(Check{Resources: resources}))
	for range len(resources) + 1 {
		ta.receive(t)
	}

	require.NoError(t, ta.ctrl.Send(Prune{}))
	assert.Equal(
		t,
		Leftovers{
			ID:    "volumes:/srv/volumes",
			Items: []string{"/srv/volumes/old"},
		},
		ta.receive(t),
	)
	assert.Equal(
		t,
		Leftovers{
			ID:          "disowned:files",
			Items:       []string{f.Path},
			Forgettable: []string{f.Path},
		},
		ta.receive(t),
	)
	assert.Equal(t, Done{}, ta.receive(t))

	require.NoError(t, ta.ctrl.Send(Remove{ID: "volumes:/srv/volumes", Item: "/srv/volumes/old", Forget: true}))
	assert.Contains(t, ta.receive(t).(Removed).Error, "can't be forgotten")
	assert.True(t, sys.exists("/srv/volumes/old/data"))

	require.NoError(t, ta.ctrl.Send(Remove{ID: "disowned:files", Item: f.Path, Forget: true}))
	assert.Equal(t, Removed{ID: "disowned:files", Item: f.Path}, ta.receive(t))
	assert.True(t, sys.exists(f.Path))
	assert.False(t, sys.exists(record.Path))
}

func TestServe_PreviewsOnlyListedLeftovers(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)
	ta.agent.sys.(*testSys).write("/srv/volumes/old/data", "")
	require.NoError(t, ta.ctrl.Send(Check{
		Resources: ResourceList{
			Volumes{Path: "/srv/volumes"},
		},
	}))
	ta.receive(t)
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Preview{ID: "volumes:/srv/volumes", Item: "/srv/volumes/old"}))
	assert.Equal(
		t,
		Previewed{
			ID:    "volumes:/srv/volumes",
			Item:  "/srv/volumes/old",
			Lines: []string{"data"},
		},
		ta.receive(t),
	)

	require.NoError(t, ta.ctrl.Send(Preview{ID: "volumes:/srv/volumes", Item: "/etc/shadow"}))
	previewed := ta.receive(t).(Previewed)
	assert.Contains(t, previewed.Error, "no longer a leftover")
	assert.Empty(t, previewed.Lines)

	require.NoError(t, ta.ctrl.Send(Preview{ID: "volumes:/srv/volumes", Item: "user alice"}))
	previewed = ta.receive(t).(Previewed)
	assert.Contains(t, previewed.Error, "isn't a path")
}

func TestServe_PruneWithoutCheckIsAnError(t *testing.T) {
	ta := startAgent(t, nil)
	ta.receive(t)

	require.NoError(t, ta.ctrl.Send(Prune{}))
	assert.IsType(t, Error{}, ta.receive(t))
}
