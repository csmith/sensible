package host

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const colorScheme = "/org/gnome/desktop/interface/color-scheme"

func darkMode() DconfKey {
	return DconfKey{User: "alice", Key: colorScheme, Value: `"prefer-dark"`}
}

// fakeDconf scripts dconf over db, alice's database, requiring changes to go
// through her session bus if session is set, and through a bus started for
// them otherwise.
func fakeDconf(t *testing.T, sys *testSys, db map[string]string, session bool) {
	sys.commands["dconf *"] = func(cmd Cmd) Result {
		assert.Equal(t, "alice", cmd.User)
		if cmd.Argv[1] == "read" {
			return Result{Stdout: db[cmd.Argv[2]] + "\n"}
		}
		assert.True(t, session, "changed %s without a bus", cmd.Argv[2])
		assert.Equal(t, fmt.Sprintf("unix:path=/run/user/%d/bus", os.Getuid()), cmd.Env["DBUS_SESSION_BUS_ADDRESS"])
		return dconfChange(db, cmd.Argv[1:])
	}
	sys.commands["dbus-run-session -- dconf *"] = func(cmd Cmd) Result {
		assert.Equal(t, "alice", cmd.User)
		assert.False(t, session, "started a bus while alice has one")
		return dconfChange(db, cmd.Argv[3:])
	}
}

func dconfChange(db map[string]string, args []string) Result {
	switch args[0] {
	case "write":
		db[args[1]] = args[2]
	case "reset":
		delete(db, args[1])
	default:
		return Result{Code: 1}
	}
	return Result{}
}

func TestDconfKey_WritesDatabaseWithoutSession(t *testing.T) {
	sys := newTestSys(t)
	db := map[string]string{}
	fakeDconf(t, sys, db, false)

	change := checkApply(t, sys, darkMode())

	assert.Equal(t, colorScheme+": unset → \"prefer-dark\"\n", change.Diff)
	assert.Equal(t, `"prefer-dark"`, db[colorScheme])
}

func TestDconfKey_SetsThroughSession(t *testing.T) {
	sys := newTestSys(t)
	sys.write(fmt.Sprintf("/run/user/%d/bus", os.Getuid()), "")
	db := map[string]string{colorScheme: "'default'", "/org/gnome/desktop/interface/clock-format": "'24h'"}
	fakeDconf(t, sys, db, true)

	change := checkApply(t, sys, darkMode())

	assert.Equal(t, colorScheme+": 'default' → \"prefer-dark\"\n", change.Diff)
	assert.Equal(t, "'24h'", db["/org/gnome/desktop/interface/clock-format"])
}

func TestDconfKey_ComparesValues(t *testing.T) {
	sys := newTestSys(t)
	// As dconf prints them.
	fakeDconf(
		t,
		sys,
		map[string]string{
			colorScheme:                        "'prefer-dark'",
			"/org/gnome/desktop/a11y/zoom":     "0.10000000000000001",
			"/org/gnome/desktop/input-sources": "[('xkb', 'gb'), ('xkb', \"it's\")]",
		},
		false,
	)
	ctx := withRunState(context.Background(), newRunState())

	for _, r := range []DconfKey{
		darkMode(),
		{User: "alice", Key: "/org/gnome/desktop/a11y/zoom", Value: "0.1"},
		{User: "alice", Key: "/org/gnome/desktop/input-sources", Value: `[("xkb","gb"),("xkb","it's")]`},
	} {
		change, err := r.Check(ctx, sys)
		require.NoError(t, err)
		assert.True(t, change.InSync, change.Diff)
	}

	change := checkApply(t, sys, DconfKey{User: "alice", Key: "/org/gnome/desktop/a11y/zoom", Value: "0.2"})
	assert.Equal(t, "/org/gnome/desktop/a11y/zoom: 0.10000000000000001 → 0.2\n", change.Diff)
}

func TestDconfKey_WaitsForUserAndDconf(t *testing.T) {
	r := darkMode()
	r.User = "carol"
	_, err := r.Check(context.Background(), newTestSys(t))
	require.ErrorIs(t, err, ErrNotYetCheckable)

	_, err = darkMode().Check(context.Background(), newTestSys(t))
	assert.ErrorIs(t, err, ErrNotYetCheckable)
}

func TestDconfEqual(t *testing.T) {
	for _, tt := range [][2]string{
		{"'prefer-dark'", `"prefer-dark"`},
		{`'it\'s'`, `"it's"`},
		{`'aé\n'`, `"aé\n"`},
		{"uint32 5", "uint32  05"},
		{"{'k': <byte 0x05>}", `{"k":<byte 5>}`},
		{"int64 16", "int64 0x10"},
		{"@as []", "@as[]"},
		{"b'abc'", `b"abc"`},
		{"(1, true, objectpath '/a')", `(1,true,objectpath "/a")`},
	} {
		assert.True(t, DconfEqual(tt[0], tt[1]), tt)
	}
	for _, tt := range [][2]string{
		{"'1'", "1"},
		{"1", "1.0"},
		{"uint32 5", "5"},
		{"'a'", "b'a'"},
		{"['a', 'b']", "['b', 'a']"},
		{"'a", "'a"},
	} {
		assert.False(t, DconfEqual(tt[0], tt[1]), tt)
	}
}

func TestCheckDconfValue(t *testing.T) {
	for _, v := range []string{"'a'", "[('xkb', 'us')]", "@a{sv} {}", "<(1, 'x')>"} {
		require.NoError(t, CheckDconfValue(v), v)
	}
	for _, v := range []string{"", " ", "'a", `'a\`, "[1, 2", "(1]", "1)", `'\u00'`} {
		assert.Error(t, CheckDconfValue(v), v)
	}
}

func TestDisownedDconf_ReportsAndPrunes(t *testing.T) {
	sys := newTestSys(t)
	db := map[string]string{colorScheme: "'prefer-dark'", "/org/gnome/desktop/interface/clock-format": "'24h'"}
	fakeDconf(t, sys, db, false)
	sys.write(DconfRecord("alice", colorScheme).Path, "")
	sys.write(DconfRecord("alice", "/org/gnome/desktop/interface/clock-format").Path, "")
	st := newRunState()
	st.declare(DconfRecord("alice", "/org/gnome/desktop/interface/clock-format"))
	ctx := withRunState(context.Background(), st)
	r := DisownedDconf{}

	leftovers, err := r.Leftovers(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, []string{"dconf key alice:" + colorScheme}, leftovers)
	change, err := r.Check(ctx, sys)
	require.NoError(t, err)
	assert.True(t, change.InSync)
	assert.Contains(t, change.Warning, leftovers[0]+"\n")

	require.NoError(t, r.Prune(ctx, sys, leftovers[0]))

	assert.Equal(t, map[string]string{"/org/gnome/desktop/interface/clock-format": "'24h'"}, db)
	assert.False(t, sys.exists(DconfRecord("alice", colorScheme).Path))
	assert.Error(t, r.Prune(ctx, sys, "dconf key alice:/org/gnome/"))
}

func TestDisownedDconf_PruneForgetsMissingUser(t *testing.T) {
	sys := newTestSys(t)
	record := DconfRecord("carol", colorScheme).Path
	sys.write(record, "")

	require.NoError(t, DisownedDconf{}.Prune(context.Background(), sys, "dconf key carol:"+colorScheme))

	assert.False(t, sys.exists(record))
	assert.Empty(t, sys.ran)
}

func TestDisownedDconf_ForgetLeavesTheKey(t *testing.T) {
	sys := newTestSys(t)
	db := map[string]string{colorScheme: "'prefer-dark'"}
	fakeDconf(t, sys, db, false)
	record := DconfRecord("alice", colorScheme).Path
	sys.write(record, "")
	ctx := withRunState(context.Background(), newRunState())

	require.NoError(t, DisownedDconf{}.Forget(ctx, sys, "dconf key alice:"+colorScheme))

	assert.False(t, sys.exists(record))
	assert.Equal(t, map[string]string{colorScheme: "'prefer-dark'"}, db)
	leftovers, err := DisownedDconf{}.Leftovers(ctx, sys)
	require.NoError(t, err)
	assert.Empty(t, leftovers)
}
