package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const aliceShortcuts = "/home/alice/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-keyboard-shortcuts.xml"

func shortcut() XfconfProperty {
	return XfconfProperty{
		User:     "alice",
		Channel:  "xfce4-keyboard-shortcuts",
		Property: "/commands/custom/Super_L",
		Type:     "string",
		Value:    "/usr/bin/glauncher",
	}
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "xfconf", name))
	require.NoError(t, err)
	return string(data)
}

func TestXfconfProperty_WritesNewFile(t *testing.T) {
	sys := newTestSys(t)
	require.NoError(t, os.MkdirAll(sys.path("/home/alice"), 0o755))

	change := checkApply(t, sys, shortcut())

	assert.Equal(
		t,
		"xfce4-keyboard-shortcuts/commands/custom/Super_L: unset → string /usr/bin/glauncher\n",
		change.Diff,
	)
	assert.Equal(t, fixture(t, "new-file.golden.xml"), sys.read(aliceShortcuts))
	info, err := os.Stat(sys.path("/home/alice/.config/xfce4"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestXfconfProperty_KeepsOtherProperties(t *testing.T) {
	sys := newTestSys(t)
	sys.write(aliceShortcuts, fixture(t, "shortcuts.xml"))

	change := checkApply(t, sys, shortcut())

	assert.Equal(
		t,
		"xfce4-keyboard-shortcuts/commands/custom/Super_L: xfce4-popup-whiskermenu → /usr/bin/glauncher\n",
		change.Diff,
	)
	got := sys.read(aliceShortcuts)
	assert.Contains(t, got, `<property name="&lt;Alt&gt;F2" type="string" value="xfce4-appfinder --collapsed">`)
	assert.Contains(t, got, `<property name="Super_L" type="string" value="/usr/bin/glauncher">`)
	assert.Contains(t, got, `<property name="override" type="bool" value="true">`)
	assert.Contains(t, got, `<value type="int" value="1"></value>`)
	info, err := os.Stat(sys.path(aliceShortcuts))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestXfconfProperty_ComparesTypedValues(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/home/alice/.config/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml", fixture(t, "xfwm4.xml"))
	prop := func(name, typ, value string) XfconfProperty {
		return XfconfProperty{User: "alice", Channel: "xfwm4", Property: "/general/" + name, Type: typ, Value: value}
	}
	ctx := withRunState(context.Background(), newRunState())

	for _, r := range []XfconfProperty{prop("workspace_count", "int", "4"), prop("zoom", "double", "1.5")} {
		change, err := r.Check(ctx, sys)
		require.NoError(t, err)
		assert.True(t, change.InSync, change.Diff)
	}

	change := checkApply(t, sys, prop("workspace_count", "uint", "4"))
	assert.Equal(t, "xfwm4/general/workspace_count: int 4 → uint 4\n", change.Diff)
}

const alicePanel = "/home/alice/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml"

func panelProp(property, typ string, items ...string) XfconfProperty {
	return XfconfProperty{
		User:     "alice",
		Channel:  "xfce4-panel",
		Property: property,
		Type:     typ,
		Array:    true,
		Items:    items,
	}
}

func TestXfconfProperty_ComparesArrays(t *testing.T) {
	sys := newTestSys(t)
	sys.write(alicePanel, fixture(t, "panel.xml"))
	ctx := withRunState(context.Background(), newRunState())

	for _, r := range []XfconfProperty{
		panelProp("/panels", "int", "1"),
		panelProp("/panels/panel-1/plugin-ids", "int", "23", "25", "2"),
	} {
		change, err := r.Check(ctx, sys)
		require.NoError(t, err)
		assert.True(t, change.InSync, change.Diff)
	}

	tests := []struct {
		r    XfconfProperty
		diff string
	}{
		{
			panelProp("/panels/panel-1/plugin-ids", "int", "23", "2", "25"),
			"[int 23, int 25, int 2] → [int 23, int 2, int 25]",
		},
		{
			panelProp("/panels/panel-1/plugin-ids", "uint", "23", "25", "2"),
			"[int 23, int 25, int 2] → [uint 23, uint 25, uint 2]",
		},
		{
			panelProp("/panels/panel-1/plugin-ids", "int", "23", "25"),
			"[int 23, int 25, int 2] → [int 23, int 25]",
		},
		{
			XfconfProperty{User: "alice", Channel: "xfce4-panel", Property: "/panels", Type: "int", Value: "1"},
			"[int 1] → int 1",
		},
		{
			panelProp("/panels/panel-1/size", "int", "28"),
			"uint 28 → [int 28]",
		},
	}
	for _, tt := range tests {
		change, err := tt.r.Check(ctx, sys)
		require.NoError(t, err)
		assert.Equal(t, "xfce4-panel"+tt.r.Property+": "+tt.diff+"\n", change.Diff)
	}
}

func TestXfconfProperty_WritesArrays(t *testing.T) {
	sys := newTestSys(t)
	sys.write(alicePanel, fixture(t, "panel.xml"))

	checkApply(t, sys, panelProp("/panels", "int", "1", "2"))
	checkApply(t, sys, panelProp("/panels/panel-1/size", "int", "28"))
	checkApply(t, sys, panelProp("/panels/panel-2/plugin-ids", "int"))
	checkApply(
		t,
		sys,
		XfconfProperty{
			User:     "alice",
			Channel:  "xfce4-panel",
			Property: "/panels/panel-1/plugin-ids",
			Type:     "int",
			Value:    "4",
		},
	)

	assert.Equal(t, fixture(t, "panel.golden.xml"), sys.read(alicePanel))
}

func TestXfconfProperty_SetsThroughRunningSession(t *testing.T) {
	sys := newTestSys(t)
	uid := os.Getuid()
	sys.write(fmt.Sprintf("/run/user/%d/bus", uid), "")
	const busctl = "busctl --user --json=short call "
	const xfconf = busctl + "org.xfce.Xfconf /org/xfce/Xfconf org.xfce.Xfconf "
	sys.on(
		busctl+"org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s org.xfce.Xfconf",
		`{"type":"b","data":[true]}`,
		0,
	)
	sys.on(
		xfconf+"PropertyExists ss xfce4-keyboard-shortcuts /commands/custom/Super_L",
		`{"type":"b","data":[true]}`,
		0,
	)
	value := "xfce4-popup-whiskermenu"
	sys.commands[xfconf+"GetProperty ss xfce4-keyboard-shortcuts /commands/custom/Super_L"] = func(cmd Cmd) Result {
		assert.Equal(t, "alice", cmd.User)
		assert.Equal(t, fmt.Sprintf("unix:path=/run/user/%d/bus", uid), cmd.Env["DBUS_SESSION_BUS_ADDRESS"])
		return Result{Stdout: fmt.Sprintf(`{"type":"v","data":[{"type":"s","data":%q}]}`, value)}
	}
	sys.commands[xfconf+"SetProperty ssv xfce4-keyboard-shortcuts /commands/custom/Super_L s /usr/bin/glauncher"] =
		func(Cmd) Result {
			value = "/usr/bin/glauncher"
			return Result{}
		}

	change := checkApply(t, sys, shortcut())

	assert.Equal(
		t,
		"xfce4-keyboard-shortcuts/commands/custom/Super_L: xfce4-popup-whiskermenu → /usr/bin/glauncher\n",
		change.Diff,
	)
	assert.False(t, sys.exists(aliceShortcuts))
}

func TestXfconfProperty_SetsArrayThroughRunningSession(t *testing.T) {
	sys := newTestSys(t)
	sys.write(fmt.Sprintf("/run/user/%d/bus", os.Getuid()), "")
	const xfconf = "busctl --user --json=short call org.xfce.Xfconf /org/xfce/Xfconf org.xfce.Xfconf "
	sys.on("busctl --user --json=short call org.freedesktop.DBus *", `{"type":"b","data":[true]}`, 0)
	sys.on(xfconf+"PropertyExists *", `{"type":"b","data":[true]}`, 0)
	value := `{"type":"v","data":[{"type":"av","data":[{"type":"i","data":23},{"type":"i","data":2}]}]}`
	sys.commands[xfconf+"GetProperty ss xfce4-panel /panels/panel-1/plugin-ids"] = func(Cmd) Result {
		return Result{Stdout: value}
	}
	sys.commands[xfconf+
		"SetProperty ssv xfce4-panel /panels/panel-1/plugin-ids av 3 i 23 i 25 i 2"] = func(Cmd) Result {
		value = `{"type":"v","data":[{"type":"av","data":[` +
			`{"type":"i","data":23},{"type":"i","data":25},{"type":"i","data":2}]}]}`
		return Result{}
	}

	change := checkApply(t, sys, panelProp("/panels/panel-1/plugin-ids", "int", "23", "25", "2"))

	assert.Equal(t, "xfce4-panel/panels/panel-1/plugin-ids: [int 23, int 2] → [int 23, int 25, int 2]\n", change.Diff)
}

func TestXfconfProperty_WritesFileWithoutXfconfd(t *testing.T) {
	sys := newTestSys(t)
	sys.write(fmt.Sprintf("/run/user/%d/bus", os.Getuid()), "")
	sys.on("busctl --user --json=short call org.freedesktop.DBus *", `{"type":"b","data":[false]}`, 0)

	checkApply(t, sys, shortcut())

	assert.Contains(t, sys.read(aliceShortcuts), `value="/usr/bin/glauncher"`)
}

func TestXfconfProperty_WaitsForUser(t *testing.T) {
	r := shortcut()
	r.User = "carol"
	_, err := r.Check(context.Background(), newTestSys(t))
	assert.ErrorIs(t, err, ErrNotYetCheckable)
}

func TestBusctlValue(t *testing.T) {
	tests := []struct {
		out  string
		want xfconfValue
	}{
		{
			`{"type":"v","data":[{"type":"u","data":5}]}`,
			xfconfValue{typ: "uint", value: "5"},
		},
		{
			`{"type":"v","data":[{"type":"d","data":1.5}]}`,
			xfconfValue{typ: "double", value: "1.5"},
		},
		{
			`{"type":"v","data":[{"type":"b","data":false}]}`,
			xfconfValue{typ: "bool", value: "false"},
		},
		{
			`{"type":"v","data":[{"type":"av","data":[]}]}`,
			xfconfValue{typ: "array"},
		},
		{
			`{"type":"v","data":[{"type":"av","data":[{"type":"i","data":23},{"type":"s","data":"a b"}]}]}`,
			xfconfValue{
				typ: "array",
				items: []xfconfValue{
					{typ: "int", value: "23"},
					{typ: "string", value: "a b"},
				},
			},
		},
		{
			`{"type":"v","data":[{"type":"as","data":["a"]}]}`,
			xfconfValue{typ: "as", value: `["a"]`},
		},
		{
			`{"type":"b","data":[true]}`,
			xfconfValue{typ: "bool", value: "true"},
		},
	}
	for _, tt := range tests {
		got, err := busctlValue(tt.out)
		require.NoError(t, err, tt.out)
		assert.Equal(t, tt.want, got, tt.out)
	}
}

func TestNormalizeXfconf(t *testing.T) {
	for _, tt := range [][3]string{
		{"bool", "TRUE", "true"},
		{"int", "-07", "-7"},
		{"uint64", "18446744073709551615", "18446744073709551615"},
		{"double", "2.50", "2.5"},
		{"string", " a ", " a "},
	} {
		got, err := NormalizeXfconf(tt[0], tt[1])
		require.NoError(t, err)
		assert.Equal(t, tt[2], got)
	}
	for _, tt := range [][2]string{
		{"uint", "-1"},
		{"int", "3000000000"},
		{"bool", "maybe"},
		{"array", ""},
	} {
		_, err := NormalizeXfconf(tt[0], tt[1])
		assert.Error(t, err, tt)
	}
}

func TestDisownedXfconf_ReportsAndPrunes(t *testing.T) {
	sys := newTestSys(t)
	sys.write(aliceShortcuts, fixture(t, "shortcuts-set.xml"))
	sys.write(XfconfRecord("alice", "xfce4-keyboard-shortcuts", "/commands/custom/Super_L").Path, "")
	sys.write(XfconfRecord("alice", "xfwm4", "/general/theme").Path, "")
	st := newRunState()
	st.declare(XfconfRecord("alice", "xfwm4", "/general/theme"))
	ctx := withRunState(context.Background(), st)
	r := DisownedXfconf{}

	leftovers, err := r.Leftovers(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, []string{"xfconf property alice:xfce4-keyboard-shortcuts/commands/custom/Super_L"}, leftovers)
	change, err := r.Check(ctx, sys)
	require.NoError(t, err)
	assert.True(t, change.InSync)
	assert.Contains(t, change.Warning, leftovers[0]+"\n")

	require.NoError(t, r.Prune(ctx, sys, leftovers[0]))

	got := sys.read(aliceShortcuts)
	assert.NotContains(t, got, "Super_L")
	assert.Contains(t, got, `name="override"`)
	assert.False(t, sys.exists(XfconfRecord("alice", "xfce4-keyboard-shortcuts", "/commands/custom/Super_L").Path))
	assert.Error(t, r.Prune(ctx, sys, "xfconf property alice:nochannel"))
}

func TestDisownedXfconf_PruneForgetsMissingUser(t *testing.T) {
	sys := newTestSys(t)
	record := XfconfRecord("carol", "xfwm4", "/general/theme").Path
	sys.write(record, "")

	require.NoError(t, DisownedXfconf{}.Prune(context.Background(), sys, "xfconf property carol:xfwm4/general/theme"))

	assert.False(t, sys.exists(record))
}
