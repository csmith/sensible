package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func (r DconfKey) Check(ctx context.Context, sys Sys) (Change, error) {
	d, err := openDconf(sys, r.User)
	if err != nil {
		return Change{}, err
	}
	got, err := d.read(ctx, r.Key)
	if err != nil {
		return Change{}, notYetIfMissing(err)
	}
	switch {
	case got == "":
		return drift(fmt.Sprintf("%s: unset → %s\n", r.Key, r.Value)), nil
	case !DconfEqual(got, r.Value):
		return drift(fmt.Sprintf("%s: %s → %s\n", r.Key, got, r.Value)), nil
	}
	return Change{InSync: true}, nil
}

func (r DconfKey) Apply(ctx context.Context, sys Sys) error {
	d, err := openDconf(sys, r.User)
	if err != nil {
		return err
	}
	return d.change(ctx, "write", r.Key, r.Value)
}

// DconfRecords holds a DconfRecord for each key sensible has set.
const DconfRecords = "/var/lib/sensible/dconf"

// DconfRecord records that the key is set, so DisownedDconf can find it once
// nothing declares it.
func DconfRecord(user, key string) File {
	return File{
		Path:   recordPath(DconfRecords, dconfKey(user, key)),
		Owner:  "root",
		Group:  "root",
		Mode:   0o600,
		Hidden: true,
	}
}

// dconfKey identifies a key as "user:/key". User names don't contain ":".
func dconfKey(user, key string) string {
	return user + ":" + key
}

const dconfItem = "dconf key "

func (r DisownedDconf) Check(ctx context.Context, sys Sys) (Change, error) {
	extra, err := r.Leftovers(ctx, sys)
	return leftoverWarning(ctx, r.ID(), extra, "no longer in dconf, so left as they are"), err
}

func (r DisownedDconf) Apply(context.Context, Sys) error {
	return nil
}

// Leftovers lists each undeclared key as "dconf key user:/key".
func (r DisownedDconf) Leftovers(ctx context.Context, sys Sys) ([]string, error) {
	names, err := sys.ReadDir(DconfRecords)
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
		if err != nil || declared[recordPath(DconfRecords, key)] {
			continue
		}
		extra = append(extra, dconfItem+key)
	}
	return extra, nil
}

func (r DisownedDconf) Recorded(context.Context, Sys, string) (bool, error) {
	return true, nil
}

func (r DisownedDconf) Forget(_ context.Context, sys Sys, item string) error {
	key, ok := strings.CutPrefix(item, dconfItem)
	if !ok || key == "" {
		return fmt.Errorf("%q isn't one of these leftovers", item)
	}
	return sys.RemoveAll(recordPath(DconfRecords, key))
}

// Prune resets the key, so its default applies again, and forgets it. A user
// who no longer exists has nothing to reset.
func (r DisownedDconf) Prune(ctx context.Context, sys Sys, item string) error {
	key, ok := strings.CutPrefix(item, dconfItem)
	user, path, ok2 := strings.Cut(key, ":")
	if !ok || !ok2 || user == "" || !ValidDconfKey(path) {
		return fmt.Errorf("%q isn't a dconf key", item)
	}
	d, err := openDconf(sys, user)
	switch {
	case errors.Is(err, ErrNotYetCheckable):
	case err != nil:
		return err
	default:
		if err := d.change(ctx, "reset", path); err != nil {
			return err
		}
	}
	return sys.RemoveAll(recordPath(DconfRecords, key))
}

// ValidDconfKey reports whether key is a path dconf takes as a key, such as
// /org/gnome/desktop/interface/color-scheme.
func ValidDconfKey(key string) bool {
	return strings.HasPrefix(key, "/") && !strings.HasSuffix(key, "/") && !strings.Contains(key, "//")
}

// dconfUser runs dconf as the user. Reading needs no bus, but changes go
// through dconf's service: on the user's session bus while they're logged in,
// so their session sees them at once, and otherwise on one started for the
// command, which writes them to the user's database.
type dconfUser struct {
	sys  Sys
	user UserInfo
	bus  bool
}

func openDconf(sys Sys, user string) (dconfUser, error) {
	u, err := sys.LookupUser(user)
	if errors.Is(err, fs.ErrNotExist) {
		return dconfUser{}, fmt.Errorf("user %s doesn't exist yet: %w", user, ErrNotYetCheckable)
	}
	if err != nil {
		return dconfUser{}, err
	}
	bus, err := hasSessionBus(sys, u)
	return dconfUser{sys: sys, user: u, bus: bus}, err
}

// read returns the key's value as dconf prints it, or "" if it isn't set.
func (d dconfUser) read(ctx context.Context, key string) (string, error) {
	res, err := runOK(ctx, d.sys, d.cmd("dconf", "read", key))
	return strings.TrimSpace(res.Stdout), err
}

// change runs a dconf command that changes the database, such as write.
func (d dconfUser) change(ctx context.Context, args ...string) error {
	argv := append([]string{"dconf"}, args...)
	if !d.bus {
		argv = append([]string{"dbus-run-session", "--"}, argv...)
	}
	_, err := runOK(ctx, d.sys, d.cmd(argv...))
	return err
}

func (d dconfUser) cmd(argv ...string) Cmd {
	cmd := Cmd{Argv: argv, User: d.user.Name}
	if d.bus {
		cmd.Env = sessionBusEnv(d.user)
	}
	return cmd
}

// DconfEqual reports whether two GVariants in text form are the same value,
// however strings, numbers and spacing are written. Type annotations must
// match as written.
func DconfEqual(a, b string) bool {
	at, err := dconfTokens(a)
	if err != nil {
		return false
	}
	bt, err := dconfTokens(b)
	return err == nil && slices.Equal(at, bt)
}

// CheckDconfValue fails if value has an unterminated string or unbalanced
// brackets, leaving the rest for dconf to judge.
func CheckDconfValue(value string) error {
	_, err := dconfTokens(value)
	return err
}

// dconfTokens splits a GVariant in text form into tokens that compare equal
// when they mean the same: strings by their content, numbers by their value,
// and everything else as it's written.
func dconfTokens(s string) ([]string, error) {
	var tokens, open []string
	closers := map[byte]string{'(': ")", '[': "]", '{': "}", '<': ">"}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '\'' || c == '"' || (c == 'b' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"')):
			prefix := "s"
			if c == 'b' {
				prefix = "b"
				i++
			}
			text, n, err := dconfString(s[i:])
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, prefix+text)
			i += n
		case strings.IndexByte("([{<", c) >= 0:
			open = append(open, closers[c])
			tokens = append(tokens, string(c))
			i++
		case strings.IndexByte(")]}>", c) >= 0:
			if len(open) == 0 || open[len(open)-1] != string(c) {
				return nil, fmt.Errorf("unexpected %q in GVariant %q", c, s)
			}
			open = open[:len(open)-1]
			tokens = append(tokens, string(c))
			i++
		case c == ',' || c == ':' || c == '@':
			tokens = append(tokens, string(c))
			i++
		default:
			end := i + 1
			for end < len(s) && !strings.ContainsRune(" \t\n\r'\"()[]{}<>,:@", rune(s[end])) {
				end++
			}
			tokens = append(tokens, dconfWord(s[i:end]))
			i = end
		}
	}
	if len(open) > 0 {
		return nil, fmt.Errorf("GVariant %q is missing %q", s, open[len(open)-1])
	}
	if len(tokens) == 0 {
		return nil, errors.New("empty GVariant")
	}
	return tokens, nil
}

// dconfWord normalizes a number, so 0x05 and 5, or 0.1 and
// 0.10000000000000001, are the same. Other words, such as keywords and type
// names, are kept as written.
func dconfWord(w string) string {
	if n, ok := new(big.Int).SetString(w, 0); ok {
		return "n" + n.String()
	}
	if strings.ContainsAny(w, ".eE") && !strings.ContainsAny(w, "xX") {
		if f, err := strconv.ParseFloat(w, 64); err == nil {
			return "f" + strconv.FormatFloat(f, 'g', -1, 64)
		}
	}
	return "w" + w
}

// dconfString decodes the quoted string s starts with, returning its content
// and the length of the quoted string.
func dconfString(s string) (string, int, error) {
	quote := s[0]
	var b strings.Builder
	for i := 1; i < len(s); {
		c := s[i]
		switch c {
		case quote:
			return b.String(), i + 1, nil
		case '\\':
			if i+1 >= len(s) {
				return "", 0, fmt.Errorf("unterminated string in GVariant %s", s)
			}
			e := s[i+1]
			i += 2
			if e == 'u' || e == 'U' {
				n := map[byte]int{'u': 4, 'U': 8}[e]
				if i+n > len(s) {
					return "", 0, fmt.Errorf("short \\%c escape in GVariant string %s", e, s)
				}
				r, err := strconv.ParseUint(s[i:i+n], 16, 32)
				if err != nil || !utf8.ValidRune(rune(r)) {
					return "", 0, fmt.Errorf("invalid \\%c escape in GVariant string %s", e, s)
				}
				b.WriteRune(rune(r))
				i += n
				continue
			}
			if r, ok := map[byte]byte{
				'a': '\a',
				'b': '\b',
				'f': '\f',
				'n': '\n',
				'r': '\r',
				't': '\t',
				'v': '\v',
			}[e]; ok {
				b.WriteByte(r)
			} else {
				b.WriteByte(e)
			}
			continue
		default:
			b.WriteByte(c)
		}
		i++
	}
	return "", 0, fmt.Errorf("unterminated string in GVariant %s", s)
}
