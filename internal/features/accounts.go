package features

import (
	"fmt"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

func users(h Host) ([]host.Resource, error) {
	rs := make([]host.Resource, 0, len(h.Config.Users))
	for _, name := range slices.Sorted(maps.Keys(h.Config.Users)) {
		u := h.Config.Users[name]
		for _, p := range [][2]string{
			{"home", u.Home},
			{"shell", u.Shell},
		} {
			if p[1] != "" && (!path.IsAbs(p[1]) || path.Clean(p[1]) != p[1]) {
				return nil, fmt.Errorf("users.%s.%s must be an absolute path, not %q", name, p[0], p[1])
			}
		}
		rs = append(rs, host.User{Name: name, Groups: u.Groups, Home: u.Home, Shell: u.Shell, Managed: true})
	}
	return rs, nil
}

func usersCleanUp(Host) ([]host.Resource, error) {
	// The AUR build account, so it and its home are left for prune once
	// nothing builds AUR packages.
	return []host.Resource{
		host.Users{
			System: []string{aurUser},
		},
	}, nil
}

func home(h Host, name string) string {
	if d := h.Config.Users[name].Home; d != "" {
		return d
	}
	if name == "root" {
		return "/root"
	}
	return "/home/" + name
}

var shellSafe = regexp.MustCompile(`^[\w@%+=:,./-]+$`)

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func sudoers(h Host) ([]host.Resource, error) {
	if len(h.Config.Sudoers) == 0 {
		return nil, nil
	}
	rs := installPackages("sudo")
	for _, name := range slices.Sorted(maps.Keys(h.Config.Sudoers)) {
		rs = append(rs, sudoersFile(name, h.Config.Sudoers[name]))
	}
	return rs, nil
}

func loginMessages(h Host) ([]host.Resource, error) {
	if h.Config.QuietLogin == nil {
		return nil, nil
	}
	// pam_motd shows /etc/motd, and on Debian the output of /etc/update-motd.d,
	// and pam_lastlog shows when the account last logged in. Commenting them
	// out stops the messages without fighting the packages that provide them.
	return []host.Resource{
		host.CommentOut{Glob: "/etc/pam.d/*", Regexp: `^\s*session\s+.*pam_(motd|lastlog2?)\.so`},
	}, nil
}

// sshdValidate checks an sshd config file on its own. sshd -t needs a host
// key, and a host whose sshd has only its managed key lacks the default
// ones it would look for, so it's given that one when there is one.
var sshdValidate = []string{
	"sh",
	"-c",
	`if [ -e "$2" ]; then exec sshd -t -f "$1" -o HostKey="$2"; fi; exec sshd -t -f "$1"`,
	"sh",
	"%s",
	host.ManagedHostKeyPath,
}

func sshdService(h Host) string {
	if h.Facts.OSFamily == debian {
		return "ssh"
	}
	return "sshd"
}

func sshdPackage(h Host) string {
	if h.Facts.OSFamily == debian {
		return "openssh-server"
	}
	return "openssh"
}

const (
	sshdConfig       = "/etc/ssh/sshd_config"
	sshdDropIn       = "/etc/ssh/sshd_config.d/10-sensible.conf"
	sshdListenDropIn = "/etc/ssh/sshd_config.d/10-sensible-listen.conf"
)

// sshdListenSettings say where sshd listens, lowercased. They have their own
// file, as changing them means restarting the socket that starts sshd.
var sshdListenSettings = []string{"addressfamily", "listenaddress", "port"}

// sshdRepeatableSettings are those sshd takes from every line that gives
// them, lowercased, so they may be given a list. sshd uses only the first
// line of any other.
var sshdRepeatableSettings = []string{
	"acceptenv",
	"allowgroups",
	"allowusers",
	"denygroups",
	"denyusers",
	"hostcertificate",
	"hostkey",
	"listenaddress",
	"port",
	"subsystem",
}

func sshd(h Host) ([]host.Resource, error) {
	if h.Config.SSHD == nil {
		if h.HostKeyPin == HostKeyUnpinned {
			return nil, nil
		}
		// The drop-in may name the only host key sshd has, so it stays
		// declared for prune to leave alone.
		h.Config.SSHD = &config.SSHDConfig{}
	}
	c := h.Config.SSHD
	svc := sshdService(h)
	reload := host.ServiceAction{Name: svc, Action: "reload"}
	lines, listen, err := sshdLines(h)
	if err != nil {
		return nil, err
	}

	rs := []host.Resource{
		host.Package{Name: sshdPackage(h)},
	}
	if c.ManageHostKey {
		// Before the drop-in, which sshd -t can only check once the key exists.
		rs = append(rs, generateHostKey(host.ManagedHostKeyPath, "generate sshd's host key"))
	}
	rs = append(
		rs,
		// sshd uses the first value it finds for each setting, and the
		// distributions' sshd_config includes sshd_config.d before setting
		// anything itself.
		sshdDropInFile(lines, host.ResourceList{reload}),
		host.File{
			Path:     sshdListenDropIn,
			Content:  managedLines(listen),
			Owner:    "root",
			Group:    "root",
			Mode:     0o644,
			Validate: sshdValidate,
			Notify:   host.ResourceList{reload, sshdSocketRestart(h)},
		},
	)
	if h.Facts.OSFamily == archLinux {
		// pacman leaves the package's sshd_config as a .pacnew when the
		// installed one has been changed, and only the package's includes
		// sshd_config.d. Command has no Notify, so it reloads sshd itself.
		rs = append(
			rs,
			host.Command{
				Name: "use the package's sshd_config",
				CheckArgv: []string{
					"test",
					"!",
					"-e",
					sshdConfig + ".pacnew",
				},
				ApplyArgv: []string{
					"sh",
					"-c",
					"set -eu\n" +
						"sshd -t -f " + sshdConfig + ".pacnew\n" +
						"install -o root -g root -m 0644 " + sshdConfig + ".pacnew " + sshdConfig + "\n" +
						"rm " + sshdConfig + ".pacnew\n" +
						"systemctl reload " + svc + "\n",
				},
			},
		)
	}
	if c.ManageHostKey {
		// Only once a connection has been checked against the managed key
		// alone, which is when it's the only one pinned.
		if h.HostKeyPin == HostKeyPinnedAlone {
			rs = append(rs, removeOtherHostKeys())
		}
		// Arch's unit makes the default keys at boot whenever one is missing.
		// Debian's packages make only those sshd's config names.
		if h.Facts.OSFamily == archLinux {
			rs = append(rs, host.Service{Name: "sshdgenkeys", Masked: true})
		}
	}
	rs = append(rs, host.Service{Name: svc, Enabled: true})

	for _, name := range slices.Sorted(maps.Keys(c.AuthorizedKeys)) {
		rs = append(
			rs,
			host.Dir{Path: home(h, name) + "/.ssh", Owner: name, Mode: 0o700},
			host.File{
				Path:    home(h, name) + "/.ssh/authorized_keys",
				Content: managedLines(c.AuthorizedKeys[name]),
				Owner:   name,
				Mode:    0o600,
			},
		)
	}
	return rs, nil
}

const sshKnownHostsFile = "/etc/ssh/ssh_known_hosts"

// sshKnownHosts writes the file that OpenSSH clients read alongside each
// user's known_hosts.
func sshKnownHosts(h Host) ([]host.Resource, error) {
	if !h.Config.SSHKnownHosts {
		return nil, nil
	}
	return []host.Resource{KnownHostsFile(h.KnownHosts)}, nil
}

// KnownHostsFile is the system-wide known_hosts that ssh_known_hosts writes,
// with these lines.
func KnownHostsFile(lines []string) host.File {
	return host.File{
		Path:    sshKnownHostsFile,
		Content: managedLines(lines),
		Owner:   "root",
		Group:   "root",
		Mode:    0o644,
	}
}

// sshdLines are the lines of the sshd drop-ins: lines for the main one, and
// listen for the one that says where sshd listens.
func sshdLines(h Host) (lines, listen []string, err error) {
	c := h.Config.SSHD
	for _, k := range slices.Sorted(maps.Keys(c.Settings)) {
		values := c.Settings[k]
		if len(values) > 1 && !slices.Contains(sshdRepeatableSettings, strings.ToLower(k)) {
			return nil, nil, fmt.Errorf("sshd.settings.%s takes one value, as sshd ignores all but the first", k)
		}
		if c.ManageHostKey && strings.EqualFold(k, "hostkey") {
			return nil, nil, fmt.Errorf(
				"sshd.settings.%s can't be set with sshd.manage_host_key, which chooses the host key",
				k,
			)
		}
		if err := sshdAdmitsSensible(k, values); err != nil {
			return nil, nil, err
		}
		for _, v := range values {
			if slices.Contains(sshdListenSettings, strings.ToLower(k)) {
				listen = append(listen, k+" "+v)
			} else {
				lines = append(lines, k+" "+v)
			}
		}
	}
	// sshd offers the defaults only when no HostKey is given, so the managed
	// key is given once it's pinned, and then it's the only one offered.
	// That stays so when the setting is turned off, as the defaults are gone.
	if h.HostKeyPin != HostKeyUnpinned {
		lines = append(lines, "HostKey "+host.ManagedHostKeyPath)
	}
	return lines, listen, nil
}

func sshdDropInFile(lines []string, notify host.ResourceList) host.File {
	return host.File{
		Path:     sshdDropIn,
		Content:  managedLines(lines),
		Owner:    "root",
		Group:    "root",
		Mode:     0o644,
		Validate: sshdValidate,
		Notify:   notify,
	}
}

// HostKeyPin is how a host's host_keys pin its managed host key.
type HostKeyPin int

const (
	// HostKeyUnpinned is a host whose managed key, if it has one yet, isn't
	// pinned.
	HostKeyUnpinned HostKeyPin = iota
	// HostKeyPinned is a host whose managed key is pinned alongside others.
	HostKeyPinned
	// HostKeyPinnedAlone is a host whose managed key is the only one pinned.
	HostKeyPinnedAlone
)

// HostKeySwitch makes sshd offer only the host's managed key, which must be
// pinned first. It's the sshd drop-in that HostKeyPinned gives, and a reload.
func HostKeySwitch(h Host) (host.ResourceList, error) {
	if h.Config.SSHD == nil || !h.Config.SSHD.ManageHostKey {
		return nil, fmt.Errorf("host %s doesn't set sshd.manage_host_key", h.Name)
	}
	h.HostKeyPin = HostKeyPinned
	lines, _, err := sshdLines(h)
	if err != nil {
		return nil, err
	}
	return host.ResourceList{
		sshdDropInFile(lines, nil),
		host.ServiceAction{Name: sshdService(h), Action: "reload"},
	}, nil
}

// HostKeyCleanup removes the host keys other than the managed one, once
// it's the only one pinned.
func HostKeyCleanup() host.ResourceList {
	return host.ResourceList{removeOtherHostKeys()}
}

// NextHostKey generates the key that replaces the managed one.
func NextHostKey() host.Resource {
	return generateHostKey(host.NextHostKeyPath, "generate sshd's next host key")
}

// InstallNextHostKey puts the next key in the managed one's place, once it's
// pinned. sshd takes it up when it's next reloaded.
func InstallNextHostKey() host.Resource {
	return host.Command{
		Name: "install sshd's next host key",
		CheckArgv: []string{
			"test",
			"!",
			"-e",
			host.NextHostKeyPath + ".pub",
		},
		ApplyArgv: []string{
			"sh",
			"-c",
			`set -eu; if [ -e "$1" ]; then mv -f "$1" "$2"; fi; mv -f "$1.pub" "$2.pub"`,
			"sh",
			host.NextHostKeyPath,
			host.ManagedHostKeyPath,
		},
	}
}

// generateHostKey makes an sshd host key at path, ECDSA P-384 like
// sensible's other SSH keys, unless there's one already.
func generateHostKey(path, name string) host.Command {
	return host.Command{
		Name: name,
		CheckArgv: []string{
			"sh",
			"-c",
			`test -s "$1" && test -s "$1.pub"`,
			"sh",
			path,
		},
		ApplyArgv: []string{
			"sh",
			"-c",
			`set -eu; rm -f "$1" "$1.pub"; ssh-keygen -q -t ecdsa -b 384 -N '' -C '' -f "$1"`,
			"sh",
			path,
		},
	}
}

// removeOtherHostKeys removes every key in /etc/ssh where sshd's defaults
// go, other than the managed one.
func removeOtherHostKeys() host.Command {
	script := func(action string) []string {
		return []string{
			"sh",
			"-c",
			`for f in /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; do
	case "$f" in
	"$1" | "$1.pub") ;;
	*) if [ -e "$f" ]; then ` + action + `; fi ;;
	esac
done`,
			"sh",
			host.ManagedHostKeyPath,
		}
	}
	return host.Command{
		Name:      "remove sshd's other host keys",
		CheckArgv: script("exit 1"),
		ApplyArgv: script(`rm -f "$f"`),
	}
}

// sshdAdmitsSensible rejects an access list that would shut the sensible
// account out, which the access drop-in's Match block can't undo. sshd
// combines the patterns of every line that gives the list.
func sshdAdmitsSensible(key string, values []string) error {
	var allow, users bool
	switch strings.ToLower(key) {
	case "allowusers":
		allow, users = true, true
	case "allowgroups":
		allow = true
	case "denyusers":
		users = true
	case "denygroups":
	default:
		return nil
	}
	// The account's primary group shares its name.
	matched := slices.ContainsFunc(
		strings.Fields(strings.Join(values, " ")),
		func(p string) bool {
			if users {
				p, _, _ = strings.Cut(p, "@")
			}
			return sshdPatternMatches(p, SensibleUser)
		},
	)
	switch {
	case allow && !matched:
		return fmt.Errorf("sshd.settings.%s must admit %s, or sensible can't reach the host", key, SensibleUser)
	case !allow && matched:
		return fmt.Errorf("sshd.settings.%s must not match %s, or sensible can't reach the host", key, SensibleUser)
	}
	return nil
}

// sshdPatternMatches matches s against an sshd pattern, where * matches any
// run of characters and ? any one.
func sshdPatternMatches(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	switch pattern[0] {
	case '*':
		for i := range len(s) + 1 {
			if sshdPatternMatches(pattern[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && sshdPatternMatches(pattern[1:], s[1:])
	default:
		return s != "" && s[0] == pattern[0] && sshdPatternMatches(pattern[1:], s[1:])
	}
}

// sshdSocketRestart is a handler for changes to where sshd listens. Where a
// socket starts sshd, as on Ubuntu, the socket holds the addresses, which a
// generator reads from sshd_config when systemd reloads.
func sshdSocketRestart(h Host) host.Command {
	socket := sshdService(h) + ".socket"
	return host.Command{
		Name: "restart " + socket + " if active",
		CheckArgv: []string{
			"false",
		},
		ApplyArgv: []string{
			"sh",
			"-c",
			"set -eu\n" +
				"if systemctl is-active --quiet " + socket + "; then\n" +
				"\tsystemctl daemon-reload\n" +
				"\tsystemctl restart " + socket + "\n" +
				"fi\n",
		},
	}
}

var xfconfChannel = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// xfconf sets the users' Xfce settings roles give, recording each so prune
// finds those nothing declares any more.
func xfconf(h Host) ([]host.Resource, error) {
	if len(h.Config.Xfconf) == 0 {
		return nil, nil
	}
	rs := []host.Resource{
		host.Dir{Path: host.XfconfRecords, Owner: "root", Group: "root", Mode: 0o700},
	}
	set := map[string]host.XfconfProperty{}
	for i, c := range h.Config.Xfconf {
		switch {
		case c.User == "" || c.Channel == "" || c.Property == "" || c.Type == "":
			return nil, fmt.Errorf("host %s: xfconf[%d] needs a user, channel, property and type", h.Name, i)
		case !xfconfChannel.MatchString(c.Channel):
			return nil, fmt.Errorf("host %s: xfconf[%d]: invalid channel %q", h.Name, i, c.Channel)
		case !strings.HasPrefix(c.Property, "/") || slices.Contains(strings.Split(c.Property[1:], "/"), ""):
			return nil, fmt.Errorf(
				"host %s: xfconf[%d]: property %q must be a path such as /general/theme",
				h.Name,
				i,
				c.Property,
			)
		}
		r := host.XfconfProperty{
			User:     c.User,
			Channel:  c.Channel,
			Property: c.Property,
			Type:     c.Type,
			Array:    c.Value.Array,
		}
		var err error
		if r.Array {
			r.Items = make([]string, len(c.Value.Items))
			for j, item := range c.Value.Items {
				if r.Items[j], err = host.NormalizeXfconf(c.Type, item); err != nil {
					break
				}
			}
		} else {
			r.Value, err = host.NormalizeXfconf(c.Type, c.Value.Value)
		}
		if err != nil {
			return nil, fmt.Errorf("host %s: xfconf[%d]: %w", h.Name, i, err)
		}
		if prev, ok := set[r.ID()]; ok {
			if !reflect.DeepEqual(prev, r) {
				return nil, fmt.Errorf(
					"host %s: xfconf property %s%s is set twice for %s",
					h.Name,
					c.Channel,
					c.Property,
					c.User,
				)
			}
			continue
		}
		set[r.ID()] = r
		rs = append(rs, r, host.XfconfRecord(c.User, c.Channel, c.Property))
	}
	return rs, nil
}

// dconf sets the users' dconf keys roles give, recording each so prune finds
// those nothing declares any more.
func dconf(h Host) ([]host.Resource, error) {
	if len(h.Config.Dconf) == 0 {
		return nil, nil
	}
	// dconf changes keys through its service, which on a host without a
	// session runs on a bus dbus-run-session starts.
	rs := []host.Resource{
		host.Package{Name: "dconf"},
		host.Package{Name: "dbus"},
	}
	if h.Facts.OSFamily == debian {
		rs = []host.Resource{
			host.Package{Name: "dconf-cli"},
			host.Package{Name: "dconf-service"},
		}
	}
	rs = append(rs, host.Dir{Path: host.DconfRecords, Owner: "root", Group: "root", Mode: 0o700})
	set := map[string]host.DconfKey{}
	for i, c := range h.Config.Dconf {
		switch {
		case c.User == "" || c.Key == "" || c.Value == "":
			return nil, fmt.Errorf("host %s: dconf[%d] needs a user, key and value", h.Name, i)
		case !host.ValidDconfKey(c.Key):
			return nil, fmt.Errorf(
				"host %s: dconf[%d]: key %q must be a path such as /org/gnome/desktop/interface/color-scheme",
				h.Name,
				i,
				c.Key,
			)
		}
		if err := host.CheckDconfValue(c.Value); err != nil {
			return nil, fmt.Errorf("host %s: dconf[%d]: %w", h.Name, i, err)
		}
		r := host.DconfKey{User: c.User, Key: c.Key, Value: c.Value}
		if prev, ok := set[r.ID()]; ok {
			if !host.DconfEqual(prev.Value, r.Value) {
				return nil, fmt.Errorf("host %s: dconf key %s is set twice for %s", h.Name, c.Key, c.User)
			}
			continue
		}
		set[r.ID()] = r
		rs = append(rs, r, host.DconfRecord(c.User, c.Key))
	}
	return rs, nil
}
