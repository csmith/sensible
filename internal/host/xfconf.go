package host

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

func (r XfconfProperty) Check(ctx context.Context, sys Sys) (Change, error) {
	store, err := openXfconf(ctx, sys, r.User, r.Channel)
	if err != nil {
		return Change{}, err
	}
	want, err := r.value()
	if err != nil {
		return Change{}, err
	}
	got, err := store.get(ctx, r.Property)
	if err != nil {
		return Change{}, err
	}
	name := r.Channel + r.Property
	switch {
	case got == nil:
		return drift(fmt.Sprintf("%s: unset → %s\n", name, want)), nil
	case got.typ == want.typ && got.typ != "array" && got.value != want.value:
		return drift(fmt.Sprintf("%s: %s → %s\n", name, got.value, want.value)), nil
	case !got.equal(want):
		return drift(fmt.Sprintf("%s: %s → %s\n", name, got, want)), nil
	}
	return Change{InSync: true}, nil
}

func (r XfconfProperty) Apply(ctx context.Context, sys Sys) error {
	store, err := openXfconf(ctx, sys, r.User, r.Channel)
	if err != nil {
		return err
	}
	v, err := r.value()
	if err != nil {
		return err
	}
	return store.set(ctx, r.Property, v)
}

func (r XfconfProperty) value() (xfconfValue, error) {
	if !r.Array {
		value, err := NormalizeXfconf(r.Type, r.Value)
		return xfconfValue{typ: r.Type, value: value}, err
	}
	v := xfconfValue{typ: "array"}
	for _, item := range r.Items {
		value, err := NormalizeXfconf(r.Type, item)
		if err != nil {
			return xfconfValue{}, err
		}
		v.items = append(v.items, xfconfValue{typ: r.Type, value: value})
	}
	return v, nil
}

// XfconfRecords holds an XfconfRecord for each property sensible has set.
const XfconfRecords = "/var/lib/sensible/xfconf"

// XfconfRecord records that the property is set, so DisownedXfconf can find
// it once nothing declares it.
func XfconfRecord(user, channel, property string) File {
	return File{
		Path:   recordPath(XfconfRecords, xfconfKey(user, channel, property)),
		Owner:  "root",
		Group:  "root",
		Mode:   0o600,
		Hidden: true,
	}
}

// xfconfKey identifies a property as "user:channel/property". Neither user nor
// channel names contain ":", and properties start with "/".
func xfconfKey(user, channel, property string) string {
	return user + ":" + channel + property
}

const xfconfItem = "xfconf property "

func (r DisownedXfconf) Check(ctx context.Context, sys Sys) (Change, error) {
	extra, err := r.Leftovers(ctx, sys)
	return leftoverWarning(ctx, r.ID(), extra, "no longer in xfconf, so left as they are"), err
}

func (r DisownedXfconf) Apply(context.Context, Sys) error {
	return nil
}

// Leftovers lists each undeclared property as "xfconf property
// user:channel/property".
func (r DisownedXfconf) Leftovers(ctx context.Context, sys Sys) ([]string, error) {
	names, err := sys.ReadDir(XfconfRecords)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	declared := state(ctx).declared
	var extra []string
	for _, file := range names {
		key, err := url.QueryUnescape(file)
		if err != nil || declared[recordPath(XfconfRecords, key)] {
			continue
		}
		extra = append(extra, xfconfItem+key)
	}
	return extra, nil
}

func (r DisownedXfconf) Recorded(context.Context, Sys, string) (bool, error) {
	return true, nil
}

func (r DisownedXfconf) Forget(_ context.Context, sys Sys, item string) error {
	key, ok := strings.CutPrefix(item, xfconfItem)
	if !ok || key == "" {
		return fmt.Errorf("%q isn't one of these leftovers", item)
	}
	return sys.RemoveAll(recordPath(XfconfRecords, key))
}

// Prune resets the property, so the channel's system default applies again,
// and forgets it. A user who no longer exists has nothing to reset.
func (r DisownedXfconf) Prune(ctx context.Context, sys Sys, item string) error {
	key, ok := strings.CutPrefix(item, xfconfItem)
	user, rest, ok2 := strings.Cut(key, ":")
	slash := strings.Index(rest, "/")
	if !ok || !ok2 || user == "" || slash <= 0 {
		return fmt.Errorf("%q isn't an xfconf property", item)
	}
	channel, property := rest[:slash], rest[slash:]
	store, err := openXfconf(ctx, sys, user, channel)
	switch {
	case errors.Is(err, ErrNotYetCheckable):
	case err != nil:
		return err
	default:
		if err := store.reset(ctx, property); err != nil {
			return err
		}
	}
	return sys.RemoveAll(recordPath(XfconfRecords, key))
}

// NormalizeXfconf returns value as xfconf holds a property of the type, so
// values can be compared, failing if the type isn't one sensible sets or the
// value isn't one of it.
func NormalizeXfconf(typ, value string) (string, error) {
	var err error
	switch typ {
	case "string":
		return value, nil
	case "bool":
		var b bool
		if b, err = strconv.ParseBool(value); err == nil {
			return strconv.FormatBool(b), nil
		}
	case "int", "int64":
		var n int64
		if n, err = strconv.ParseInt(value, 10, map[string]int{"int": 32, "int64": 64}[typ]); err == nil {
			return strconv.FormatInt(n, 10), nil
		}
	case "uint", "uint64":
		var n uint64
		if n, err = strconv.ParseUint(value, 10, map[string]int{"uint": 32, "uint64": 64}[typ]); err == nil {
			return strconv.FormatUint(n, 10), nil
		}
	case "double":
		var f float64
		if f, err = strconv.ParseFloat(value, 64); err == nil {
			return strconv.FormatFloat(f, 'g', -1, 64), nil
		}
	default:
		return "", fmt.Errorf("xfconf type %q isn't one of string, bool, int, uint, int64, uint64 and double", typ)
	}
	return "", fmt.Errorf("%q isn't a valid %s", value, typ)
}

// xfconfSignatures are the D-Bus signatures of the types NormalizeXfconf
// takes.
var xfconfSignatures = map[string]string{
	"string": "s",
	"bool":   "b",
	"int":    "i",
	"uint":   "u",
	"int64":  "x",
	"uint64": "t",
	"double": "d",
}

// xfconfValue is a property's value, or an array of them.
type xfconfValue struct {
	typ   string
	value string
	items []xfconfValue
}

func (v xfconfValue) String() string {
	if v.typ != "array" {
		return v.typ + " " + v.value
	}
	items := make([]string, len(v.items))
	for i, item := range v.items {
		items[i] = item.String()
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func (v xfconfValue) equal(o xfconfValue) bool {
	return v.typ == o.typ && v.value == o.value && slices.EqualFunc(v.items, o.items, xfconfValue.equal)
}

// xfconfStore is where a user's channel is read and changed: their
// session's xfconfd while they're logged in, as it doesn't read the
// channel's file again until it next starts, and otherwise that file.
type xfconfStore interface {
	// get returns nil for a property that isn't set.
	get(ctx context.Context, property string) (*xfconfValue, error)
	set(ctx context.Context, property string, v xfconfValue) error
	reset(ctx context.Context, property string) error
}

func openXfconf(ctx context.Context, sys Sys, user, channel string) (xfconfStore, error) {
	u, err := sys.LookupUser(user)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("user %s doesn't exist yet: %w", user, ErrNotYetCheckable)
	}
	if err != nil {
		return nil, err
	}
	bus := xfconfBus{sys: sys, user: u, channel: channel}
	running, err := bus.running(ctx)
	if err != nil {
		return nil, err
	}
	if running {
		return bus, nil
	}
	return xfconfFile{sys: sys, user: u, channel: channel}, nil
}

// xfconfBus reaches xfconfd on the user's session bus with busctl.
type xfconfBus struct {
	sys     Sys
	user    UserInfo
	channel string
}

func (b xfconfBus) running(ctx context.Context) (bool, error) {
	if ok, err := hasSessionBus(b.sys, b.user); !ok || err != nil {
		return false, err
	}
	// Calling xfconfd would start it if it isn't running, and one started
	// outside a session may not save what it's given before it exits.
	out, err := b.call(
		ctx,
		"org.freedesktop.DBus",
		"/org/freedesktop/DBus",
		"org.freedesktop.DBus",
		"NameHasOwner",
		"s",
		"org.xfce.Xfconf",
	)
	if err != nil {
		return false, err
	}
	v, err := busctlValue(out)
	return v.value == "true", err
}

func (b xfconfBus) get(ctx context.Context, property string) (*xfconfValue, error) {
	out, err := b.xfconf(ctx, "PropertyExists", "ss", b.channel, property)
	if err != nil {
		return nil, err
	}
	if exists, err := busctlValue(out); err != nil || exists.value != "true" {
		return nil, err
	}
	out, err = b.xfconf(ctx, "GetProperty", "ss", b.channel, property)
	if err != nil {
		return nil, err
	}
	v, err := busctlValue(out)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (b xfconfBus) set(ctx context.Context, property string, v xfconfValue) error {
	args := []string{"ssv", b.channel, property}
	if v.typ == "array" {
		args = append(args, "av", strconv.Itoa(len(v.items)))
		for _, item := range v.items {
			args = append(args, xfconfSignatures[item.typ], item.value)
		}
	} else {
		args = append(args, xfconfSignatures[v.typ], v.value)
	}
	_, err := b.xfconf(ctx, "SetProperty", args...)
	return err
}

func (b xfconfBus) reset(ctx context.Context, property string) error {
	if v, err := b.get(ctx, property); err != nil || v == nil {
		return err
	}
	_, err := b.xfconf(ctx, "ResetProperty", "ssb", b.channel, property, "false")
	return err
}

func (b xfconfBus) xfconf(ctx context.Context, method string, args ...string) (string, error) {
	return b.call(ctx, "org.xfce.Xfconf", "/org/xfce/Xfconf", "org.xfce.Xfconf", method, args...)
}

func (b xfconfBus) call(ctx context.Context, dest, object, iface, method string, args ...string) (string, error) {
	res, err := runOK(
		ctx,
		b.sys,
		Cmd{
			Argv: append([]string{"busctl", "--user", "--json=short", "call", dest, object, iface, method}, args...),
			User: b.user.Name,
			Env:  sessionBusEnv(b.user),
		},
	)
	return res.Stdout, err
}

// hasSessionBus reports whether the user's session bus is listening, as it is
// while they're logged in.
func hasSessionBus(sys Sys, u UserInfo) (bool, error) {
	_, err := sys.Lstat(runtimeDir(u) + "/bus")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// sessionBusEnv points D-Bus clients run as the user at their session bus.
func sessionBusEnv(u UserInfo) map[string]string {
	return map[string]string{
		"XDG_RUNTIME_DIR":          runtimeDir(u),
		"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtimeDir(u) + "/bus",
	}
}

func runtimeDir(u UserInfo) string {
	return "/run/user/" + strconv.Itoa(u.UID)
}

// busctlValue reads the single value busctl's JSON output holds, unwrapping
// a variant.
func busctlValue(out string) (xfconfValue, error) {
	var reply struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		return xfconfValue{}, fmt.Errorf("parsing busctl output %q: %w", out, err)
	}
	var data []json.RawMessage
	if err := json.Unmarshal(reply.Data, &data); err != nil || len(data) != 1 {
		return xfconfValue{}, fmt.Errorf("busctl output %q doesn't hold one value", out)
	}
	v, err := busctlData(reply.Type, data[0])
	if err != nil {
		return xfconfValue{}, fmt.Errorf("parsing busctl output %q: %w", out, err)
	}
	return v, nil
}

// busctlData reads a value of the D-Bus signature from busctl's JSON. Its
// type is xfconf's name for it, "array" for an array of variants, or the
// signature of one sensible doesn't set.
func busctlData(sig string, data json.RawMessage) (xfconfValue, error) {
	type variant struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	switch sig {
	case "v":
		var v variant
		if err := json.Unmarshal(data, &v); err != nil {
			return xfconfValue{}, err
		}
		return busctlData(v.Type, v.Data)
	case "av":
		var items []variant
		if err := json.Unmarshal(data, &items); err != nil {
			return xfconfValue{}, err
		}
		v := xfconfValue{typ: "array"}
		for _, item := range items {
			iv, err := busctlData(item.Type, item.Data)
			if err != nil {
				return xfconfValue{}, err
			}
			v.items = append(v.items, iv)
		}
		return v, nil
	}
	typ := sig
	for name, s := range xfconfSignatures {
		if s == sig {
			typ = name
		}
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		// Numbers and booleans are as they're written.
		s = string(data)
	}
	if normal, err := NormalizeXfconf(typ, s); err == nil {
		s = normal
	}
	return xfconfValue{typ: typ, value: s}, nil
}

// xfconfFile edits the channel's file in the user's home, leaving every
// other property in it as it is. xfconfd reads it, over the system's
// defaults, when it next starts.
type xfconfFile struct {
	sys     Sys
	user    UserInfo
	channel string
}

// xfconfDir is where xfconfd keeps channels, under a user's home.
const xfconfDir = ".config/xfce4/xfconf/xfce-perchannel-xml"

func (f xfconfFile) path() string {
	return path.Join(f.user.Home, xfconfDir, f.channel+".xml")
}

func (f xfconfFile) get(_ context.Context, property string) (*xfconfValue, error) {
	root, err := f.read()
	if err != nil || root == nil {
		return nil, err
	}
	node := root.find(property, false)
	if node == nil {
		return nil, nil
	}
	if typ := node.attr("type"); typ == "" || typ == "empty" {
		return nil, nil
	}
	v := node.value()
	return &v, nil
}

func (f xfconfFile) set(_ context.Context, property string, v xfconfValue) error {
	root, err := f.read()
	if err != nil {
		return err
	}
	if root == nil {
		root = &xfconfNode{
			XMLName: xml.Name{Local: "channel"},
			Attrs: []xml.Attr{
				{
					Name:  xml.Name{Local: "name"},
					Value: f.channel,
				},
				{
					Name:  xml.Name{Local: "version"},
					Value: "1.0",
				},
			},
		}
	}
	node := root.find(property, true)
	node.setAttr("type", v.typ)
	// An array's items come before any properties below it, as xfconfd
	// writes them.
	node.Nodes = slices.DeleteFunc(node.Nodes, func(c xfconfNode) bool { return c.XMLName.Local == "value" })
	if v.typ == "array" {
		node.Attrs = slices.DeleteFunc(node.Attrs, func(a xml.Attr) bool { return a.Name.Local == "value" })
		nodes := make([]xfconfNode, len(v.items), len(v.items)+len(node.Nodes))
		for i, item := range v.items {
			nodes[i] = xfconfNode{
				XMLName: xml.Name{Local: "value"},
			}
			nodes[i].setAttr("type", item.typ)
			nodes[i].setAttr("value", item.value)
		}
		node.Nodes = append(nodes, node.Nodes...)
	} else {
		node.setAttr("value", v.value)
	}
	return f.write(root)
}

func (f xfconfFile) reset(_ context.Context, property string) error {
	root, err := f.read()
	if err != nil || root == nil {
		return err
	}
	node := root.find(property, false)
	if node == nil {
		return nil
	}
	if slices.ContainsFunc(node.Nodes, func(c xfconfNode) bool { return c.XMLName.Local == "property" }) {
		// Its children are other properties, which stay.
		node.setAttr("type", "empty")
		node.Attrs = slices.DeleteFunc(node.Attrs, func(a xml.Attr) bool { return a.Name.Local == "value" })
		node.Nodes = slices.DeleteFunc(node.Nodes, func(c xfconfNode) bool { return c.XMLName.Local == "value" })
	} else {
		root.find(path.Dir(property), false).remove(path.Base(property))
	}
	return f.write(root)
}

// read returns nil if the channel has no file.
func (f xfconfFile) read() (*xfconfNode, error) {
	data, err := f.sys.ReadFile(f.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// xfconfd declares XML 1.1, which encoding/xml refuses, though channels
	// are otherwise read the same.
	if rest, ok := bytes.CutPrefix(bytes.TrimSpace(data), []byte("<?xml")); ok {
		if _, after, ok := bytes.Cut(rest, []byte("?>")); ok {
			data = after
		}
	}
	var root xfconfNode
	if err := xml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", f.path(), err)
	}
	if root.XMLName.Local != "channel" {
		return nil, fmt.Errorf("%s isn't an xfconf channel", f.path())
	}
	return &root, nil
}

// xfconfHeader starts channel files as xfconfd writes them.
const xfconfHeader = `<?xml version="1.1" encoding="UTF-8"?>` + "\n\n"

func (f xfconfFile) write(root *xfconfNode) error {
	body, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	data := append([]byte(xfconfHeader), body...)
	data = append(data, '\n')

	opts := WriteOptions{UID: f.user.UID, GID: f.user.GID, Mode: 0o644}
	if info, err := f.sys.Stat(f.path()); err == nil {
		opts = WriteOptions{UID: info.UID, GID: info.GID, Mode: info.Mode.Perm()}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := f.mkdirs(); err != nil {
		return err
	}
	if old, err := f.sys.ReadFile(f.path()); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return f.sys.WriteFile(f.path(), data, opts)
}

// mkdirs makes the missing directories between the user's home and the
// channel's file, owned by the user, as xfconfd would.
func (f xfconfFile) mkdirs() error {
	dir := f.user.Home
	for name := range strings.SplitSeq(xfconfDir, "/") {
		dir = path.Join(dir, name)
		if _, err := f.sys.Lstat(dir); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := f.sys.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := f.sys.Chown(dir, f.user.UID, f.user.GID); err != nil {
			return err
		}
	}
	return nil
}

// xfconfNode is an element of a channel's file, kept whole so that writing
// the file back leaves what sensible doesn't change as it was.
type xfconfNode struct {
	XMLName xml.Name     `xml:""`
	Attrs   []xml.Attr   `xml:",any,attr"`
	Nodes   []xfconfNode `xml:",any"`
}

// find returns the property at the path below n, or nil if it isn't there.
// With create, missing properties on the way are added.
func (n *xfconfNode) find(property string, create bool) *xfconfNode {
	node := n
	for name := range strings.SplitSeq(strings.Trim(property, "/"), "/") {
		if name == "" {
			continue
		}
		var next *xfconfNode
		for i := range node.Nodes {
			if node.Nodes[i].XMLName.Local == "property" && node.Nodes[i].attr("name") == name {
				next = &node.Nodes[i]
			}
		}
		if next == nil {
			if !create {
				return nil
			}
			node.Nodes = append(
				node.Nodes,
				xfconfNode{
					XMLName: xml.Name{Local: "property"},
					Attrs: []xml.Attr{
						{
							Name:  xml.Name{Local: "name"},
							Value: name,
						},
						{
							Name:  xml.Name{Local: "type"},
							Value: "empty",
						},
					},
				},
			)
			next = &node.Nodes[len(node.Nodes)-1]
		}
		node = next
	}
	return node
}

// value reads the property's value, or an array's item.
func (n *xfconfNode) value() xfconfValue {
	v := xfconfValue{typ: n.attr("type"), value: n.attr("value")}
	if v.typ == "array" {
		v.value = ""
		for _, c := range n.Nodes {
			if c.XMLName.Local == "value" {
				v.items = append(v.items, c.value())
			}
		}
	} else if normal, err := NormalizeXfconf(v.typ, v.value); err == nil {
		v.value = normal
	}
	return v
}

func (n *xfconfNode) remove(name string) {
	var kept []xfconfNode
	for _, c := range n.Nodes {
		if c.XMLName.Local != "property" || c.attr("name") != name {
			kept = append(kept, c)
		}
	}
	n.Nodes = kept
}

func (n *xfconfNode) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (n *xfconfNode) setAttr(name, value string) {
	for i := range n.Attrs {
		if n.Attrs[i].Name.Local == name {
			n.Attrs[i].Value = value
			return
		}
	}
	n.Attrs = append(n.Attrs, xml.Attr{
		Name:  xml.Name{Local: name},
		Value: value,
	})
}
