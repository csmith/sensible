package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type testRepo struct {
	dir      string
	identity *age.X25519Identity
	fetches  int
}

func newTestRepo(t *testing.T, files map[string]string) *testRepo {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	tr := &testRepo{dir: t.TempDir(), identity: id}

	if _, ok := files["hosts.d/hosts.yml"]; !ok {
		files["hosts.d/hosts.yml"] = "alpha:\n  address: alpha.example.com\nbeta: {}\n"
	}
	if _, ok := files["sensible.yml"]; !ok {
		files["sensible.yml"] = "secrets:\n  recipients: [" + id.Recipient().String() + "]\n"
	}
	for name, content := range files {
		p := filepath.Join(tr.dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	return tr
}

func (tr *testRepo) open(t *testing.T) *Repo {
	t.Helper()
	r, err := tr.tryOpen()
	require.NoError(t, err)
	return r
}

func (tr *testRepo) tryOpen() (*Repo, error) {
	return Open(tr.dir, tr.source)
}

func (tr *testRepo) source() (age.Identity, error) {
	tr.fetches++
	return tr.identity, nil
}

func TestHostConfig_mergesRoles(t *testing.T) {
	r := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": `
alpha:
  roles:
    base:
    shell: {users: [chris], settings: {Banner: /etc/issue.net}}
    tailscale: {relay_port: 40000}
beta:
  roles:
    shell:
    tailscale:
`,
			"roles/base/role.yml": `
packages:
  install: [vim, kitty-terminfo]
users:
  chris: {groups: [wheel]}
`,
			"roles/shell/role.yml": `
params:
  users: [chris, root]
  settings: {Banner: none, MaxSessions: "4"}
docker:
  users: !param users
sshd:
  settings: !param settings
`,
			"roles/shell/role.arch.yml": `
packages:
  install: [vim]
  remove: [autojump-rs]
aur:
  packages: [autojump-rs-bin]
`,
			"roles/shell/role.debian.yml": "packages:\n  install: [autojump]\n",
			"roles/tailscale/role.yml": `
params:
  relay_port: ~
tailscale:
  settings:
    ssh: true
    relay-server-port: !param relay_port
`,
		},
	).open(t)

	c, err := r.HostConfig("alpha", "arch")
	require.NoError(t, err)
	assert.Equal(t, Set{"vim", "kitty-terminfo"}, c.Packages.Install)
	assert.Equal(t, Set{"autojump-rs"}, c.Packages.Remove)
	assert.Equal(t, Set{"autojump-rs-bin"}, c.AUR.Packages)
	assert.Equal(
		t,
		map[string]UserConfig{
			"chris": {
				Groups: []string{"wheel"},
			},
		},
		c.Users,
	)
	assert.Equal(t, Set{"chris"}, c.Docker.Users)
	assert.Equal(
		t,
		map[string]SSHDSetting{
			"Banner":      {"/etc/issue.net"},
			"MaxSessions": {"4"},
		},
		c.SSHD.Settings,
	)
	assert.Equal(t, map[string]string{"ssh": "true", "relay-server-port": "40000"}, c.Tailscale.Settings)
	assert.Nil(t, c.Firewall)
	assert.Nil(t, c.Vim)

	c, err = r.HostConfig("beta", "debian")
	require.NoError(t, err)
	assert.Equal(t, Set{"autojump"}, c.Packages.Install)
	assert.Nil(t, c.AUR)
	assert.Equal(t, Set{"chris", "root"}, c.Docker.Users)
	assert.Equal(t, map[string]string{"ssh": "true"}, c.Tailscale.Settings)
}

func TestHostConfig_traitVariants(t *testing.T) {
	r := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": `
amd: {traits: {gpu: amd}, roles: {dev: }}
intel: {traits: {gpu: intel, form: laptop}, roles: {dev: }}
none: {traits: {gpu: none}, roles: {dev: }}
`,
			"roles/dev/role.yml":                  "packages:\n  install: [git]\n",
			"roles/dev/role.amd-gpu.yml":          "packages:\n  install: [ollama-rocm]\n",
			"roles/dev/role.other-gpu.yml":        "packages:\n  install: [ollama]\n",
			"roles/dev/role.none-gpu.yml":         "timezone: {zone: UTC}\n",
			"roles/dev/role.arch.amd-gpu.yml":     "aur:\n  packages: [rocm-tool]\n",
			"roles/dev/role.debian.yml":           "packages:\n  install: [build-essential]\n",
			"roles/dev/role.debian.other-gpu.yml": "packages:\n  install: [debian-other]\n",
		},
	).open(t)

	install := func(name, os string) ([]string, *AURConfig) {
		c, err := r.HostConfig(name, os)
		require.NoError(t, err)
		return c.Packages.Install, c.AUR
	}
	packages, aur := install("amd", "arch")
	assert.Equal(t, []string{"git", "ollama-rocm"}, packages)
	assert.Equal(t, []string{"rocm-tool"}, []string(aur.Packages))

	packages, aur = install("amd", "debian")
	assert.Equal(t, []string{"git", "ollama-rocm", "build-essential"}, packages)
	assert.Nil(t, aur)

	packages, _ = install("intel", "debian")
	assert.Equal(t, []string{"git", "build-essential", "ollama", "debian-other"}, packages)

	c, err := r.HostConfig("none", "arch")
	require.NoError(t, err)
	assert.Equal(t, []string{"git"}, []string(c.Packages.Install))
	assert.Equal(t, "UTC", c.Timezone.Zone)
}

func TestHostConfig_traitErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"undeclared trait",
			map[string]string{
				"hosts.d/hosts.yml":          "alpha: {roles: {dev: }}\n",
				"roles/dev/role.yml":         "",
				"roles/dev/role.amd-gpu.yml": "",
			},
			"role.amd-gpu.yml: the host doesn't declare the gpu trait",
		},
		{
			"variants setting a value differently",
			map[string]string{
				"hosts.d/hosts.yml":              "alpha: {traits: {gpu: amd, form: laptop}, roles: {dev: }}\n",
				"roles/dev/role.yml":             "",
				"roles/dev/role.amd-gpu.yml":     "timezone: {zone: UTC}\n",
				"roles/dev/role.laptop-form.yml": "timezone: {zone: Europe/London}\n",
			},
			"set timezone.zone differently",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				_, err := newTestRepo(t, tt.files).open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestOpen_traitErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"trait named other",
			map[string]string{"hosts.d/hosts.yml": "alpha: {traits: {gpu: other}}\n"},
			`gpu: "other" stands for`,
		},
		{
			"invalid trait name",
			map[string]string{"hosts.d/hosts.yml": "alpha: {traits: {GPU: amd}}\n"},
			`"GPU" isn't a valid name`,
		},
		{
			"invalid trait value",
			map[string]string{"hosts.d/hosts.yml": "alpha: {traits: {gpu: a.b}}\n"},
			`"a.b" isn't a valid value`,
		},
		{
			"unknown OS",
			map[string]string{"roles/dev/role.yml": "", "roles/dev/role.bsd.yml": ""},
			`role.bsd.yml: unknown OS "bsd"`,
		},
		{
			"invalid trait qualifier",
			map[string]string{"roles/dev/role.yml": "", "roles/dev/role.amd-.yml": ""},
			`"amd-" isn't a trait qualifier`,
		},
		{
			"trait qualified twice",
			map[string]string{"roles/dev/role.yml": "", "roles/dev/role.amd-gpu.intel-gpu.yml": ""},
			"qualifies the gpu trait more than once",
		},
		{
			"OS qualified twice",
			map[string]string{"roles/dev/role.yml": "", "roles/dev/role.arch.debian.yml": ""},
			"qualifies the OS more than once",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				_, err := newTestRepo(t, tt.files).tryOpen()
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestHostConfig_roleGroups(t *testing.T) {
	r := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": `
alpha:
  roles:
    stacks: {users: [chris]}
beta:
  roles:
    stacks/one:
    bare:
`,
			"roles/stacks/role.yml":          "children: [one, two]\nparams:\n  users: []\ndocker:\n  users: !param users\n",
			"roles/stacks/one/role.yml":      "packages:\n  install: [a]\n",
			"roles/stacks/two/role.yml":      "packages:\n  install: [b]\n",
			"roles/stacks/two/role.arch.yml": "aur:\n  packages: [c]\n",
			"roles/bare/role.yml":            "children: [child]\n",
			"roles/bare/child/role.yml":      "vim:\n",
		},
	).open(t)

	c, err := r.HostConfig("alpha", "arch")
	require.NoError(t, err)
	assert.Equal(t, Set{"chris"}, c.Docker.Users)
	assert.ElementsMatch(t, []string{"a", "b"}, c.Packages.Install)
	assert.Equal(t, Set{"c"}, c.AUR.Packages)
	assert.Nil(t, c.Vim)

	c, err = r.HostConfig("beta", "arch")
	require.NoError(t, err)
	assert.Equal(t, Set{"a"}, c.Packages.Install)
	assert.Nil(t, c.Docker)
	assert.Nil(t, c.AUR)
	assert.NotNil(t, c.Vim)
}

func TestHostConfig_parentParamsDontReachChildren(t *testing.T) {
	_, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml":         "alpha:\n  roles:\n    stacks: {users: [chris]}\n",
			"roles/stacks/role.yml":     "children: [one]\n",
			"roles/stacks/one/role.yml": "params:\n  users: []\ndocker:\n  users: !param users\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.ErrorContains(t, err, "role stacks:")
	assert.ErrorContains(t, err, `unknown parameter "users"`)
}

func TestHostConfig_bareModuleIsOn(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml":     "alpha:\n  roles:\n    base:\n    docker:\n",
			"roles/base/role.yml":   "users:\n  chris:\nvim:\ndocker:\n",
			"roles/docker/role.yml": "docker:\n  users: [chris]\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]UserConfig{
			"chris": {},
		},
		c.Users,
	)
	assert.Equal(t, &VimConfig{}, c.Vim)
	assert.Equal(t, Set{"chris"}, c.Docker.Users)
	assert.Nil(t, c.SSHD)
}

func TestHostConfig_noRoles(t *testing.T) {
	c, err := newTestRepo(t, map[string]string{}).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(t, Config{}, c)
}

func TestHostConfig_replaceTag(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles:\n    base: {colours: !replace {chris: green}}\n",
			"roles/base/role.yml": `
params:
  colours: {chris: white, root: red}
packages:
  install: [zsh, vim]
users:
  chris: {groups: [wheel]}
  root: {}
sshd:
  settings: !param colours
`,
			"roles/base/role.debian.yml": `
packages:
  install: !replace [nano]
users: !replace
  chris: {groups: [docker]}
`,
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(t, Set{"nano"}, c.Packages.Install)
	assert.Equal(
		t,
		map[string]UserConfig{
			"chris": {
				Groups: []string{"docker"},
			},
		},
		c.Users,
	)
	assert.Equal(
		t,
		map[string]SSHDSetting{
			"chris": {"green"},
		},
		c.SSHD.Settings,
	)
}

func TestHostConfig_dockerDaemon(t *testing.T) {
	role := `
params:
  daemon:
    log-driver: local
    log-opts: {max-size: 10m, max-file: "3"}
    dns: [192.0.2.1, 192.0.2.2]
    live-restore: true
docker:
  daemon: !param daemon
`
	tests := []struct {
		name  string
		roles string
		want  map[string]any
	}{
		{
			name:  "defaults",
			roles: "docker:",
			want: map[string]any{
				"log-driver":   "local",
				"log-opts":     map[string]any{"max-size": "10m", "max-file": "3"},
				"dns":          []any{"192.0.2.1", "192.0.2.2"},
				"live-restore": true,
			},
		},
		{
			name:  "host overrides single settings and replaces lists",
			roles: "docker: {daemon: {log-opts: {max-size: 50m}, dns: [192.0.2.9], debug: true}}",
			want: map[string]any{
				"log-driver":   "local",
				"log-opts":     map[string]any{"max-size": "50m", "max-file": "3"},
				"dns":          []any{"192.0.2.9"},
				"live-restore": true,
				"debug":        true,
			},
		},
		{
			name:  "host replaces everything",
			roles: "docker: {daemon: !replace {debug: true}}",
			want:  map[string]any{"debug": true},
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				c, err := newTestRepo(
					t,
					map[string]string{
						"hosts.d/hosts.yml":     "alpha:\n  roles: {" + tt.roles + "}\n",
						"roles/docker/role.yml": role,
					},
				).open(t).HostConfig("alpha", "debian")
				require.NoError(t, err)
				require.NotNil(t, c.Docker)
				assert.Equal(t, tt.want, c.Docker.Daemon)
			},
		)
	}
}

func TestHostConfig_dockerDaemonConflict(t *testing.T) {
	_, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a:, b:}\n",
			"roles/a/role.yml":  "docker: {daemon: {log-driver: local}}\n",
			"roles/b/role.yml":  "docker: {daemon: {log-driver: journald}}\n",
		},
	).open(t).HostConfig("alpha", "debian")
	assert.ErrorContains(t, err, "docker.daemon.log-driver")
}

func TestHostConfig_conflictingRoles(t *testing.T) {
	files := func(second string) map[string]string {
		return map[string]string{
			"hosts.d/hosts.yml":  "alpha:\n  roles: {one: , two: }\n",
			"roles/one/role.yml": "sshd:\n  settings: {MaxAuthTries: 4}\n  authorized_keys: {chris: [k1]}\n",
			"roles/two/role.yml": second,
		}
	}

	c, err := newTestRepo(
		t,
		files("sshd:\n  settings: {MaxAuthTries: \"4\", LogLevel: VERBOSE}\n  authorized_keys: {chris: [k2]}\n"),
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]SSHDSetting{
			"MaxAuthTries": {"4"},
			"LogLevel":     {"VERBOSE"},
		},
		c.SSHD.Settings,
	)
	assert.Equal(t, Set{"k1", "k2"}, c.SSHD.AuthorizedKeys["chris"])

	_, err = newTestRepo(t, files("sshd:\n  settings: {MaxAuthTries: 6}\n")).open(t).HostConfig("alpha", "debian")
	assert.ErrorContains(t, err, "role one and role two set sshd.settings.MaxAuthTries differently")
}

func TestHostConfig_sshdSettingLists(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml":  "alpha:\n  roles: {one: , two: }\n",
			"roles/one/role.yml": "sshd:\n  settings: {Port: [22, 2222], MaxAuthTries: 4}\n",
			"roles/two/role.yml": "sshd:\n  settings: {Port: [2222, 2200]}\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]SSHDSetting{
			"Port":         {"22", "2222", "2200"},
			"MaxAuthTries": {"4"},
		},
		c.SSHD.Settings,
	)
}

func TestHostConfig_errors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name:  "unknown key",
			files: map[string]string{"roles/base/role.debian.yml": "packages:\n  install: [a]\n  instal: [b]\n"},
			want:  []string{"roles/base/role.debian.yml", "[3:3]", "instal"},
		},
		{
			name:  "unknown key under replace",
			files: map[string]string{"roles/base/role.debian.yml": "sshd: !replace\n  setting: {}\n"},
			want:  []string{"roles/base/role.debian.yml", "setting"},
		},
		{
			name:  "unknown module",
			files: map[string]string{"roles/base/role.yml": "sshd:\n  settings: {}\nfoo: bar\n"},
			want:  []string{"roles/base/role.yml", "foo"},
		},
		{
			name:  "unknown parameter",
			files: map[string]string{"hosts.d/hosts.yml": "alpha:\n  roles:\n    base: {colour: red}\n"},
			want:  []string{"hosts.d/hosts.yml", "[3:12]", `unknown parameter "colour"`},
		},
		{
			name:  "undeclared parameter",
			files: map[string]string{"roles/base/role.yml": "zsh:\n  plugins: !param plugins\n"},
			want:  []string{"roles/base/role.yml", "[2:12]", `unknown parameter "plugins"`},
		},
		{
			name:  "params not a mapping",
			files: map[string]string{"roles/base/role.yml": "params: [a]\n"},
			want:  []string{"roles/base/role.yml", "params must be a mapping"},
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				if _, ok := tt.files["hosts.d/hosts.yml"]; !ok {
					tt.files["hosts.d/hosts.yml"] = "alpha:\n  roles: {base: }\n"
				}
				if _, ok := tt.files["roles/base/role.yml"]; !ok {
					tt.files["roles/base/role.yml"] = ""
				}
				_, err := newTestRepo(t, tt.files).open(t).HostConfig("alpha", "debian")
				require.Error(t, err)
				for _, w := range tt.want {
					assert.Contains(t, err.Error(), w)
				}
				assert.Contains(t, err.Error(), "role base")
			},
		)
	}
}

func TestHostConfig_unknownHost(t *testing.T) {
	_, err := newTestRepo(t, map[string]string{}).open(t).HostConfig("gamma", "debian")
	assert.ErrorContains(t, err, "gamma")
}

func TestOpen(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"wrong extension",
			map[string]string{"hosts.d/alpha.yaml": ""},
			"alpha.yaml",
		},
		{
			"directory in hosts.d",
			map[string]string{"hosts.d/old/alpha.yml": ""},
			"old",
		},
		{
			"unknown inventory key",
			map[string]string{"hosts.d/hosts.yml": "a: {addr: x}\n"},
			"addr",
		},
		{
			"error names its file",
			map[string]string{"hosts.d/extra.yml": "alpha: {addr: x}\n"},
			"hosts.d/extra.yml",
		},
		{
			"not a mapping",
			map[string]string{"hosts.d/extra.yml": "- alpha\n"},
			"hosts.d/extra.yml",
		},
		{
			"invalid host key",
			map[string]string{"hosts.d/hosts.yml": "a: {host_keys: [ssh-ed25519 nope]}\n"},
			"host key",
		},
		{
			"plain credential",
			map[string]string{"hosts.d/hosts.yml": "a: {ssh_key: hunter2}\n"},
			"encrypt",
		},
		{
			"role parameters not a mapping",
			map[string]string{"hosts.d/hosts.yml": "a: {roles: {base: [x]}}\n"},
			"mapping",
		},
		{
			"unknown role",
			map[string]string{"hosts.d/hosts.yml": "a: {roles: {base: }}\n"},
			`role "base"`,
		},
		{
			"file in roles",
			map[string]string{"roles/base.yml": ""},
			"base.yml",
		},
		{
			"missing role.yml",
			map[string]string{"roles/base/role.arch.yml": ""},
			"missing role.yml",
		},
		{
			"unknown OS",
			map[string]string{"roles/base/role.yml": "", "roles/base/role.archlinux.yml": ""},
			`"archlinux"`,
		},
		{
			"unexpected role file",
			map[string]string{"roles/base/role.yml": "", "roles/base/notes.txt": ""},
			"notes.txt",
		},
		{
			"syntax error",
			map[string]string{"roles/base/role.yml": "users: [\n"},
			"roles/base/role.yml",
		},
		{
			"role not a mapping",
			map[string]string{"roles/base/role.yml": "- a\n- b\n"},
			"mapping",
		},
		{
			"child role missing role.yml",
			map[string]string{"roles/base/role.yml": "children: [child]\n", "roles/base/child/role.arch.yml": ""},
			"roles/base/child: missing role.yml",
		},
		{
			"empty child role",
			map[string]string{"roles/base/role.yml": "children: [child]\n", "roles/base/child/.keep": ""},
			"roles/base/child: missing role.yml",
		},
		{
			"grandchild role",
			map[string]string{
				"roles/base/role.yml":              "children: [child]\n",
				"roles/base/child/role.yml":        "children: [deeper]\n",
				"roles/base/child/deeper/role.yml": "",
			},
			"roles nest one level deep",
		},
		{
			"undeclared child",
			map[string]string{"roles/base/role.yml": "", "roles/base/child/role.yml": ""},
			"roles/base/child: unexpected directory",
		},
		{
			"child isn't a directory",
			map[string]string{"roles/base/role.yml": "children: [child]\n"},
			`"child" isn't a directory`,
		},
		{
			"parent without role.yml",
			map[string]string{"roles/base/child/role.yml": ""},
			"roles/base/child: unexpected directory",
		},
		{
			"unknown child role",
			map[string]string{
				"hosts.d/hosts.yml":       "a: {roles: {base/two: }}\n",
				"roles/base/role.yml":     "children: [one]\n",
				"roles/base/one/role.yml": "",
			},
			`role "base/two"`,
		},
		{
			"role and its parent",
			map[string]string{
				"hosts.d/hosts.yml":       "a: {roles: {base: , base/one: }}\n",
				"roles/base/role.yml":     "children: [one]\n",
				"roles/base/one/role.yml": "",
			},
			`a has role "base/one" and its parent "base"`,
		},
		{
			"compose settings without a compose file",
			map[string]string{"roles/web/role.yml": "compose:\n  files: [a]\n", "roles/web/a": ""},
			"compose.files needs a docker-compose.yml",
		},
		{
			"unlisted stack file",
			map[string]string{"roles/web/docker-compose.yml": "", "roles/web/nginx.conf": ""},
			"roles/web/nginx.conf: unexpected file",
		},
		{
			"unlisted stack directory",
			map[string]string{"roles/web/docker-compose.yml": "", "roles/web/conf/a": ""},
			"roles/web/conf: unexpected directory",
		},
		{
			"missing stack file",
			map[string]string{"roles/web/docker-compose.yml": "", "roles/web/role.yml": "compose:\n  files: [a]\n"},
			"compose.files",
		},
		{
			"stack file outside the role",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  files: [../other/role.yml]\n",
				"roles/other/role.yml":         "",
			},
			"isn't a path inside the role",
		},
		{
			"stack copies its role file",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  files: [role.yml]\n",
			},
			"read by sensible",
		},
		{
			"stack file and its encrypted copy",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  files: [.env, .env.age]\n",
				"roles/web/.env":               "",
				"roles/web/.env.age":           "",
			},
			"would both be written as .env",
		},
		{
			"stack file listed with different modes",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  files: [conf, {path: conf/a, mode: 0o600}]\n",
				"roles/web/conf/a":             "",
			},
			"conf/a is listed more than once",
		},
		{
			"stack file listed as a template and not",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  files: [conf, {path: conf/a, template: true}]\n",
				"roles/web/conf/a":             "",
			},
			"conf/a is listed more than once, as a template and not",
		},
		{
			"stack file without a path",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  files: [{mode: 0o600}]\n",
			},
			"a file needs a path",
		},
		{
			"invalid project name",
			map[string]string{"roles/Web/docker-compose.yml": ""},
			"can't be a Docker Compose project name",
		},
		{
			"stacks with the same project name",
			map[string]string{
				"roles/a-b/role.yml":           "compose:\n  volumes: {data: }\n",
				"roles/a/role.yml":             "children: [b]\n",
				"roles/a/b/docker-compose.yml": "",
			},
			`would both use the stack name "a-b"`,
		},
		{
			"invalid volume name",
			map[string]string{
				"roles/web/docker-compose.yml": "",
				"roles/web/role.yml":           "compose:\n  volumes:\n    a/b: {}\n",
			},
			`invalid volume name "a/b"`,
		},
		{
			"stack OS variant without base",
			map[string]string{"roles/web/docker-compose.yml": "", "roles/web/role.arch.yml": ""},
			"roles/web: missing role.yml",
		},
		{
			"bad recipient",
			map[string]string{"sensible.yml": "secrets:\n  recipients: [nope]\n"},
			"recipients",
		},
		{
			"unknown settings key",
			map[string]string{"sensible.yml": "identity: op://x\n"},
			"identity",
		},
		{
			"plain DNS secret",
			map[string]string{"sensible.yml": "dns:\n  provider: mydnshost\n  mydnshost:\n    auth_key: hunter2\n"},
			"encrypt",
		},
		{
			"DNS without a provider",
			map[string]string{"sensible.yml": "dns:\n  vhosts:\n    - {type: CNAME, content: '{host}'}\n"},
			"sensible.yml: dns.provider isn't set",
		},
		{
			"SSHFP without a provider",
			map[string]string{"sensible.yml": "dns:\n  sshfp: true\n"},
			"sensible.yml: dns.provider isn't set",
		},
		{
			"unknown DNS provider",
			map[string]string{"sensible.yml": "dns:\n  provider: nope\n"},
			`unknown provider "nope"`,
		},
		{
			"MyDNSHost without credentials",
			map[string]string{"sensible.yml": "dns:\n  provider: mydnshost\n"},
			"dns.mydnshost: needs an auth_user and auth_key",
		},
		{
			"OIDC without a provider",
			map[string]string{"sensible.yml": "oidc:\n  pocketid:\n    url: https://id.example.com\n"},
			"sensible.yml: oidc.provider isn't set",
		},
		{
			"OIDC metadata document URLs without a provider",
			map[string]string{"sensible.yml": "oidc:\n  pocketid:\n    metadata_document_urls: []\n"},
			"sensible.yml: oidc.provider isn't set",
		},
		{
			"Pocket ID without an API key",
			map[string]string{
				"sensible.yml": "oidc:\n  provider: pocketid\n  pocketid:\n    url: https://id.example.com\n",
			},
			"oidc.pocketid: needs a url and api_key",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				_, err := newTestRepo(t, tt.files).tryOpen()
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}

	t.Run(
		"valid",
		func(t *testing.T) {
			assert.Equal(
				t,
				"alpha.example.com",
				newTestRepo(
					t,
					map[string]string{
						"roles/base/role.yml":       "",
						"roles/base/role.arch.yml":  "",
						"roles/base/.role.yml.swp":  "",
						"hosts.d/.alpha.yml.swp":    "",
						"hosts.d/empty.yml":         "",
						"hosts.d/alpha.address.yml": "alpha:\n  address: alpha.example.com\n",
					},
				).open(t).Inventory().Hosts["alpha"].Address,
			)
		},
	)

	t.Run(
		"missing hosts.d",
		func(t *testing.T) {
			_, err := Open(t.TempDir(), nil)
			assert.Error(t, err)
		},
	)
}

func TestOIDCSettings_pocketIDURLMustBeHTTPS(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://id.example.com", ""},
		{"http://127.0.0.1:1411", ""},
		{"http://[::1]:1411", ""},
		{"http://localhost:1411", ""},
		{"http://id.example.com", "isn't https"},
		{"http://192.0.2.1", "isn't https"},
		{"ftp://id.example.com", "isn't https"},
		{"id.example.com", "has no host"},
		{"https:///api", "has no host"},
	}
	for _, tt := range tests {
		t.Run(
			tt.url,
			func(t *testing.T) {
				s := OIDCSettings{
					Provider: "pocketid",
					PocketID: PocketIDSettings{
						URL:    tt.url,
						APIKey: Secret{armored: "key"},
					},
				}
				err := s.check()
				if tt.want == "" {
					assert.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "oidc.pocketid.url: ")
					assert.ErrorContains(t, err, tt.want)
				}
			},
		)
	}
}

func TestOpen_mergesFragments(t *testing.T) {
	k1, k2 := testHostKey(t), testHostKey(t)
	inv := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  address: a\n  host_keys: [" + k1.String() +
				"]\n  roles: {base: }\nbeta:\n",
			"hosts.d/alpha.zsh.yml":     "alpha:\n  roles:\n    zsh: {colours: !replace {chris: green}}\n",
			"hosts.d/alpha.state.yml":   "alpha:\n  host_keys: [" + k1.String() + ", " + k2.String() + "]\n",
			"hosts.d/everything.yml":    "alpha:\n  address: a\ngamma:\n  address: g\n",
			"roles/base/role.yml":       "",
			"roles/zsh/role.yml":        "params:\n  colours: {}\nsshd:\n  settings: !param colours\n",
			"roles/zsh/role.debian.yml": "",
		},
	).open(t).Inventory()

	assert.ElementsMatch(t, []string{"alpha", "beta", "gamma"}, slices.Collect(maps.Keys(inv.Hosts)))
	alpha := inv.Hosts["alpha"]
	assert.Equal(t, "a", alpha.Address)
	assert.ElementsMatch(t, []string{"base", "zsh"}, slices.Collect(maps.Keys(alpha.Roles)))
	require.Len(t, alpha.HostKeys, 2)
	assert.Equal(t, k1.Marshal(), alpha.HostKeys[0].Marshal())
	assert.Equal(t, k2.Marshal(), alpha.HostKeys[1].Marshal())
	assert.Equal(t, "g", inv.Hosts["gamma"].Address)
}

func TestOpen_conflictingFragments(t *testing.T) {
	_, err := newTestRepo(t, map[string]string{"hosts.d/extra.yml": "alpha:\n  address: elsewhere\n"}).tryOpen()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hosts.d/extra.yml")
	assert.Contains(t, err.Error(), "hosts.d/hosts.yml")
	assert.Contains(t, err.Error(), "alpha.address")
}

func TestHostConfig_paramErrorNamesFragment(t *testing.T) {
	_, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml":   "alpha:\n  roles: {base: }\n",
			"hosts.d/alpha.yml":   "alpha:\n  roles:\n    base: {colour: red}\n",
			"roles/base/role.yml": "",
		},
	).open(t).HostConfig("alpha", "debian")
	assert.ErrorContains(t, err, "hosts.d/alpha.yml: [3:12] unknown parameter")
}

func TestCredentials(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	r := tr.open(t)
	assert.True(t, r.Inventory().Hosts["alpha"].SSHKey.IsZero())

	rotated := time.Date(2026, 10, 31, 12, 30, 0, 0, time.UTC)
	require.NoError(t, r.WriteCredentials("alpha", "old key", "old password", rotated.Add(-time.Hour)))
	require.NoError(t, r.WriteCredentials("alpha", "-----BEGIN KEY-----\nabc\n", "p@ss: word", rotated))

	path := filepath.Join(tr.dir, "hosts.d", "alpha.state.yml")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 2)

	for _, r := range []*Repo{r, tr.open(t)} {
		alpha := r.Inventory().Hosts["alpha"]
		assert.Equal(t, "alpha.example.com", alpha.Address)
		assert.True(t, rotated.Equal(alpha.Rotated))
		key, err := alpha.SSHKey.Reveal()
		require.NoError(t, err)
		assert.Equal(t, "-----BEGIN KEY-----\nabc\n", key)
		password, err := alpha.SudoPassword.Reveal()
		require.NoError(t, err)
		assert.Equal(t, "p@ss: word", password)
	}

	require.Error(t, r.WriteCredentials("gamma", "k", "p", rotated))
}

func TestStateFile_keepsWhatItDoesNotChange(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	r := tr.open(t)
	k1, k2 := testHostKey(t), testHostKey(t)
	rotated := time.Date(2026, 10, 31, 12, 30, 0, 0, time.UTC)

	require.NoError(t, r.AddHostKey("alpha", k1.PublicKey))
	require.NoError(t, r.WriteCredentials("alpha", "key", "password", rotated))
	require.NoError(t, r.AddHostKey("alpha", k2.PublicKey))

	alpha := tr.open(t).Inventory().Hosts["alpha"]
	require.Len(t, alpha.HostKeys, 2)
	assert.Equal(t, k1.Marshal(), alpha.HostKeys[0].Marshal())
	assert.Equal(t, k2.Marshal(), alpha.HostKeys[1].Marshal())
	key, err := alpha.SSHKey.Reveal()
	require.NoError(t, err)
	assert.Equal(t, "key", key)
	assert.Equal(t, alpha.HostKeys, r.Inventory().Hosts["alpha"].HostKeys)
}

func TestAddHostKey_addsToHandWrittenKeys(t *testing.T) {
	k1, k2 := testHostKey(t), testHostKey(t)
	tr := newTestRepo(t, map[string]string{"hosts.d/hosts.yml": "alpha:\n  host_keys: [" + k1.String() + "]\n"})

	require.NoError(t, tr.open(t).AddHostKey("alpha", k2.PublicKey))

	hostKeys := tr.open(t).Inventory().Hosts["alpha"].HostKeys
	keys := make([]string, 0, len(hostKeys))
	for _, k := range hostKeys {
		keys = append(keys, k.String())
	}
	assert.ElementsMatch(t, []string{k1.String(), k2.String()}, keys)
}

func TestReplaceHostKeys_leavesOnlyTheNewKey(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	r := tr.open(t)
	k1, k2, k3 := testHostKey(t), testHostKey(t), testHostKey(t)
	require.NoError(t, r.AddHostKey("alpha", k1.PublicKey))
	require.NoError(t, r.AddHostKey("alpha", k2.PublicKey))

	require.NoError(t, r.ReplaceHostKeys("alpha", k3.PublicKey))

	assert.Equal(t, HostKeys{k3}, tr.open(t).Inventory().Hosts["alpha"].HostKeys)
}

func TestReplaceHostKeys_reportsHandWrittenKeys(t *testing.T) {
	k1, k2 := testHostKey(t), testHostKey(t)
	tr := newTestRepo(t, map[string]string{"hosts.d/hosts.yml": "alpha:\n  host_keys: [" + k1.String() + "]\n"})

	err := tr.open(t).ReplaceHostKeys("alpha", k2.PublicKey)

	require.ErrorContains(t, err, k1.String())
	assert.Len(t, tr.open(t).Inventory().Hosts["alpha"].HostKeys, 2)
}

func TestAddHostKey_unreadableStateFile(t *testing.T) {
	key := testHostKey(t)
	state := "alpha:\n  address: alpha.example.com\n"
	tr := newTestRepo(t, map[string]string{"hosts.d/alpha.state.yml": state})

	err := tr.open(t).AddHostKey("alpha", key.PublicKey)

	require.ErrorContains(t, err, key.String())
	content, err := os.ReadFile(filepath.Join(tr.dir, "hosts.d", "alpha.state.yml"))
	require.NoError(t, err)
	assert.Equal(t, state, string(content))
}

func TestWriteCredentials_refusedWhenSetElsewhere(t *testing.T) {
	tr := newTestRepo(t, map[string]string{"hosts.d/hosts.yml": "alpha:\n  rotated: 2026-01-01T00:00:00Z\n"})

	err := tr.open(t).WriteCredentials("alpha", "k", "p", time.Now())

	require.ErrorContains(t, err, "hosts.d/hosts.yml")
	assert.NoFileExists(t, filepath.Join(tr.dir, "hosts.d", "alpha.state.yml"))
}

func TestSavePendingCredentials_keepsCurrentUntilWritten(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	r := tr.open(t)
	rotated := time.Date(2026, 10, 31, 12, 30, 0, 0, time.UTC)
	require.NoError(t, r.WriteCredentials("alpha", "old key", "old password", rotated))

	require.NoError(t, r.SavePendingCredentials("alpha", "new key", "new password"))

	alpha := tr.open(t).Inventory().Hosts["alpha"]
	for secret, want := range map[*Secret]string{
		&alpha.SSHKey:              "old key",
		&alpha.SudoPassword:        "old password",
		&alpha.PendingSSHKey:       "new key",
		&alpha.PendingSudoPassword: "new password",
	} {
		got, err := secret.Reveal()
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	assert.True(t, rotated.Equal(alpha.Rotated))

	require.NoError(t, r.WriteCredentials("alpha", "new key", "new password", rotated.Add(time.Hour)))

	alpha = tr.open(t).Inventory().Hosts["alpha"]
	key, err := alpha.SSHKey.Reveal()
	require.NoError(t, err)
	assert.Equal(t, "new key", key)
	assert.True(t, alpha.PendingSSHKey.IsZero())
	assert.True(t, alpha.PendingSudoPassword.IsZero())
}

func TestCheckCredentials(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		host  string
		want  string
	}{
		{
			"writable",
			map[string]string{},
			"alpha",
			"",
		},
		{
			"unknown host",
			map[string]string{},
			"gamma",
			`host "gamma" isn't in`,
		},
		{
			"set in another file",
			map[string]string{"hosts.d/hosts.yml": "alpha:\n  rotated: 2026-01-01T00:00:00Z\n"},
			"alpha",
			"hosts.d/hosts.yml sets alpha's rotated",
		},
		{
			"no recipients",
			map[string]string{"sensible.yml": "{}\n"},
			"alpha",
			"no secrets.recipients",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				r := newTestRepo(t, tt.files).open(t)
				err := r.CheckCredentials(tt.host)
				if tt.want == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tt.want)
				}
				if err != nil {
					assert.Error(t, r.SavePendingCredentials(tt.host, "k", "p"))
				}
			},
		)
	}
}

func TestIgnoreLeftover_recordsEachItemOnceAlongsideOtherState(t *testing.T) {
	key := testHostKey(t)
	tr := newTestRepo(t, map[string]string{})
	require.NoError(t, tr.open(t).AddHostKey("alpha", key.PublicKey))

	r := tr.open(t)
	require.NoError(t, r.IgnoreLeftover("alpha", "owned-dir:/etc/sudoers.d", "/etc/sudoers.d/README"))
	require.NoError(t, r.IgnoreLeftover("alpha", "owned-dir:/etc/sudoers.d", "/etc/sudoers.d/README"))
	require.NoError(t, r.IgnoreLeftover("alpha", "disowned-packages", "package odd: #name"))

	entry := tr.open(t).Inventory().Hosts["alpha"]
	assert.Equal(
		t,
		map[string][]string{
			"owned-dir:/etc/sudoers.d": {"/etc/sudoers.d/README"},
			"disowned-packages":        {"package odd: #name"},
		},
		entry.Ignored,
	)
	assert.Len(t, entry.HostKeys, 1)
	assert.Empty(t, tr.open(t).Inventory().Hosts["beta"].Ignored)
}

func testHostKey(t *testing.T) HostKey {
	t.Helper()
	return HostKey{testPublicKey(t)}
}

func testPublicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return key
}

func TestSecrets_encryptAndReveal(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	r := tr.open(t)

	user, err := r.Encrypt("alice")
	require.NoError(t, err)
	key, err := r.Encrypt("hunter2\nwith newline\n")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(user, "!age |\n  -----BEGIN AGE ENCRYPTED FILE-----\n"))

	settings, err := os.ReadFile(filepath.Join(tr.dir, "sensible.yml"))
	require.NoError(t, err)
	writeFile(t, tr.dir, "sensible.yml", string(settings)+myDNSHostSettings(user, key))
	r = tr.open(t)
	assert.Equal(t, 0, tr.fetches)

	got, err := r.DNS().MyDNSHost.AuthUser.Reveal()
	require.NoError(t, err)
	assert.Equal(t, "alice", got)
	got, err = r.DNS().MyDNSHost.AuthKey.Reveal()
	require.NoError(t, err)
	assert.Equal(t, "hunter2\nwith newline\n", got)
	assert.Equal(t, 1, tr.fetches)
}

func TestSecrets_identityErrorIsCached(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	enc, err := tr.open(t).Encrypt("x")
	require.NoError(t, err)
	writeFile(t, tr.dir, "sensible.yml", myDNSHostSettings(enc, enc))

	calls := 0
	r, err := Open(
		tr.dir,
		func() (age.Identity, error) {
			calls++
			return nil, errors.New("locked")
		},
	)
	require.NoError(t, err)
	_, err = r.DNS().MyDNSHost.AuthKey.Reveal()
	require.ErrorContains(t, err, "locked")
	_, err = r.DNS().MyDNSHost.AuthUser.Reveal()
	require.ErrorContains(t, err, "locked")
	assert.Equal(t, 1, calls)
}

func TestSecrets_wrongIdentity(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	enc, err := tr.open(t).Encrypt("x")
	require.NoError(t, err)
	writeFile(t, tr.dir, "sensible.yml", myDNSHostSettings(enc, enc))

	tr.identity, err = age.GenerateX25519Identity()
	require.NoError(t, err)
	_, err = tr.open(t).DNS().MyDNSHost.AuthKey.Reveal()
	assert.Error(t, err)
}

func TestPreview_secretsWithoutIdentityArePlaceholders(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	user, err := tr.open(t).Encrypt("alice")
	require.NoError(t, err)
	key, err := tr.open(t).Encrypt("hunter2")
	require.NoError(t, err)
	writeFile(t, tr.dir, "sensible.yml", myDNSHostSettings(user, key))

	r, err := Open(tr.dir, func() (age.Identity, error) { return nil, errors.New("locked") })
	require.NoError(t, err)
	var warnings []string
	r.Preview(func(msg string) { warnings = append(warnings, msg) })

	gotUser, err := r.DNS().MyDNSHost.AuthUser.Reveal()
	require.NoError(t, err)
	gotKey, err := r.DNS().MyDNSHost.AuthKey.Reveal()
	require.NoError(t, err)
	assert.Regexp(t, `^<age:[0-9a-f]{8}>$`, gotUser)
	assert.Equal(t, r.DNS().MyDNSHost.AuthUser.Placeholder(), gotUser)
	assert.NotEqual(t, gotUser, gotKey)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "locked")

	// The same ciphertext written elsewhere, differently indented, has the
	// same placeholder.
	writeFile(
		t,
		tr.dir,
		"sensible.yml",
		"dns:\n    provider: mydnshost\n    mydnshost:\n        auth_user: "+indent(user, "          ")+
			"\n        auth_key: "+indent(key, "          ")+"\n",
	)
	again, err := Open(tr.dir, func() (age.Identity, error) { return nil, errors.New("locked") })
	require.NoError(t, err)
	assert.Equal(t, gotUser, again.DNS().MyDNSHost.AuthUser.Placeholder())
}

func TestPreview_secretsForAnotherIdentityArePlaceholders(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	other, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	r := tr.open(t)
	r.recipients = []age.Recipient{other.Recipient()}
	foreign, err := r.Encrypt("theirs")
	require.NoError(t, err)
	mine, err := tr.open(t).Encrypt("mine")
	require.NoError(t, err)
	writeFile(t, tr.dir, "sensible.yml", myDNSHostSettings(foreign, mine))

	r = tr.open(t)
	var warnings []string
	r.Preview(func(msg string) { warnings = append(warnings, msg) })

	got, err := r.DNS().MyDNSHost.AuthUser.Reveal()
	require.NoError(t, err)
	assert.Equal(t, r.DNS().MyDNSHost.AuthUser.Placeholder(), got)
	got, err = r.DNS().MyDNSHost.AuthKey.Reveal()
	require.NoError(t, err)
	assert.Equal(t, "mine", got)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], r.DNS().MyDNSHost.AuthUser.Placeholder())
}

func TestSecret_zeroReveal(t *testing.T) {
	_, err := Secret{}.Reveal()
	assert.Error(t, err)
}

func TestEncrypt_noRecipients(t *testing.T) {
	_, err := newTestRepo(t, map[string]string{"sensible.yml": ""}).open(t).Encrypt("x")
	assert.Error(t, err)
}

func TestCommandIdentity(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	got, err := newTestRepo(
		t,
		map[string]string{"sensible.yml": "secrets:\n  identity_command: [echo, \"" + id.String() + "\"]\n"},
	).open(t).CommandIdentity()()
	require.NoError(t, err)
	assert.Equal(t, id.String(), got.(*age.X25519Identity).String())

	_, err = newTestRepo(t, map[string]string{"sensible.yml": ""}).open(t).CommandIdentity()()
	require.ErrorContains(t, err, "identity_command")

	got, err = commandIdentity("echo", "# comment\n"+id.String())()
	require.NoError(t, err)
	assert.Equal(t, id.String(), got.(*age.X25519Identity).String())

	_, err = commandIdentity("false")()
	require.Error(t, err)
	_, err = commandIdentity("sh", "-c", "echo 'account locked' >&2; exit 1")()
	require.ErrorContains(t, err, "account locked")
	_, err = commandIdentity("echo", "not an identity")()
	assert.Error(t, err)
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
}

func nest(yaml string) string {
	return strings.ReplaceAll(yaml, "\n", "\n  ")
}

func myDNSHostSettings(user, key string) string {
	return "dns:\n  provider: mydnshost\n  mydnshost:\n    auth_user: " + indent(user, "    ") +
		"\n    auth_key: " + indent(key, "    ") + "\n"
}

func TestHostConfig_dockerNetworks(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles:\n    a:\n    b:\n",
			"roles/a/role.yml":  "docker:\n  networks:\n    web:\n",
			"roles/b/role.yml":  "docker:\n  networks:\n    six: {ipv6: true, subnets: ['fd00:dead:beef::/48']}\n",
		},
	).open(t).HostConfig("alpha", "debian")

	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]DockerNetworkConfig{
			"web": {},
			"six": {
				IPv6:    true,
				Subnets: []string{"fd00:dead:beef::/48"},
			},
		},
		c.Docker.Networks,
	)
}

func TestHostConfig_commands(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
			"roles/a/role.yml": `
params:
  copy: [cp, x, x]
jobs:
  copy: {command: !param copy, schedule: daily}
  sync: {command: [rsync, -a, src, dst], schedule: daily}
packages:
  install: [git, vim, git]
`,
			"roles/a/role.arch.yml": "jobs:\n  sync:\n    command: [rsync, -a, src, other]\n",
			"roles/b/role.yml": `
jobs:
  copy: {command: [cp, x, x]}
packages:
  install: [vim, curl]
`,
		},
	).open(t).HostConfig("alpha", "arch")
	require.NoError(t, err)
	assert.Equal(t, Command{"cp", "x", "x"}, c.Jobs["copy"].Command)
	assert.Equal(t, Command{"rsync", "-a", "src", "other"}, c.Jobs["sync"].Command)
	assert.Equal(t, Set{"git", "vim", "curl"}, c.Packages.Install)
}

func TestHostConfig_conflictingCommands(t *testing.T) {
	_, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
			"roles/a/role.yml":  "jobs:\n  copy: {command: [cp, x, y], schedule: daily}\n",
			"roles/b/role.yml":  "jobs:\n  copy: {command: [cp, x]}\n",
		},
	).open(t).HostConfig("alpha", "debian")
	assert.ErrorContains(t, err, "role a and role b set jobs.copy.command differently")
}

func newBackupsRepo(t *testing.T) *testRepo {
	t.Helper()
	return newTestRepo(
		t,
		map[string]string{"hosts.d/hosts.yml": "alpha:\n  roles: {backups: }\n", "roles/backups/role.yml": ""},
	)
}

func TestHostConfig_resticEnv(t *testing.T) {
	tr := newBackupsRepo(t)
	password, err := tr.open(t).Encrypt("hunter2")
	require.NoError(t, err)
	key, err := tr.open(t).Encrypt("b2key")
	require.NoError(t, err)
	account, err := tr.open(t).Encrypt("b2account")
	require.NoError(t, err)
	writeFile(
		t,
		tr.dir,
		"roles/backups/role.yml",
		"restic:\n  repository: rclone:b2:backups\n  password: "+nest(password)+"\n"+
			"  environment:\n"+
			"    RCLONE_CONFIG_B2_TYPE: b2\n"+
			"    RCLONE_CONFIG_B2_HARD_DELETE: false\n"+
			"    RCLONE_CONFIG_B2_KEY: "+nest(nest(key))+"\n"+
			"    RCLONE_CONFIG_B2_ACCOUNT: "+nest(nest(account))+"\n",
	)

	c, err := tr.open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]string{
			"RESTIC_REPOSITORY":            "rclone:b2:backups",
			"RESTIC_PASSWORD":              "hunter2",
			"RCLONE_CONFIG_B2_TYPE":        "b2",
			"RCLONE_CONFIG_B2_HARD_DELETE": "false",
			"RCLONE_CONFIG_B2_KEY":         "b2key",
			"RCLONE_CONFIG_B2_ACCOUNT":     "b2account",
		},
		c.Restic.Env,
	)
	assert.Equal(t, []string{"hunter2", "b2account", "b2key"}, c.Restic.Secrets)
}

func TestHostConfig_resticErrors(t *testing.T) {
	tests := []struct {
		name, restic, want string
	}{
		{
			"no repository",
			"restic:\n  password: PASSWORD\n",
			"restic needs a repository",
		},
		{
			"no password",
			"restic:\n  repository: r\n",
			"restic.password: secret is not set",
		},
		{
			"plain password",
			"restic:\n  repository: r\n  password: hunter2\n",
			"secrets must be encrypted",
		},
		{
			"environment overriding restic's",
			"restic:\n  repository: r\n  password: PASSWORD\n  environment: {RESTIC_REPOSITORY: other}\n",
			"RESTIC_REPOSITORY is set from restic's own settings",
		},
		{
			"environment that isn't a scalar",
			"restic:\n  repository: r\n  password: PASSWORD\n  environment: {A: [b]}\n",
			"expected a scalar or an !age secret",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				tr := newBackupsRepo(t)
				password, err := tr.open(t).Encrypt("hunter2")
				require.NoError(t, err)
				writeFile(
					t,
					tr.dir,
					"roles/backups/role.yml",
					strings.ReplaceAll(tt.restic, "PASSWORD", nest(password)),
				)
				_, err = tr.open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestSaveDNSState_isReadBackAndRemovedWhenEmpty(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	names := map[string][]string{
		"app.example.com":  {"A", "AAAA", "CNAME"},
		"web1.example.com": {"A"},
	}

	require.NoError(t, tr.open(t).SaveDNSState(names))
	repo := tr.open(t)
	assert.Equal(t, names, repo.DNSState())

	require.NoError(t, repo.SaveDNSState(nil))
	assert.NoFileExists(t, filepath.Join(tr.dir, dnsStateFile))
	assert.Empty(t, tr.open(t).DNSState())
}

func TestDNSVhostRecords(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	enc, err := tr.open(t).Encrypt("x")
	require.NoError(t, err)
	settings, err := os.ReadFile(filepath.Join(tr.dir, "sensible.yml"))
	require.NoError(t, err)
	dns := string(settings) + myDNSHostSettings(enc, enc)

	writeFile(t, tr.dir, "sensible.yml", dns+"  vhosts:\n    - {type: rrclone, content: '(A,AAAA) {host}'}\n")
	assert.Equal(
		t,
		[]VhostRecord{
			{Type: "RRCLONE", Content: "(A,AAAA) {host}"},
		},
		tr.open(t).DNS().Vhosts,
	)

	writeFile(t, tr.dir, "sensible.yml", dns+"  vhosts:\n    - {type: CNAME}\n")
	_, err = tr.tryOpen()
	assert.ErrorContains(t, err, "dns.vhosts[0]: needs a type and content")
}

func TestHostConfig_dockerRegistries(t *testing.T) {
	tr := newTestRepo(t, map[string]string{"hosts.d/hosts.yml": "alpha:\n  roles: {a: }\n", "roles/a/role.yml": ""})
	password, err := tr.open(t).Encrypt("hunter2")
	require.NoError(t, err)
	writeFile(
		t,
		tr.dir,
		"roles/a/role.yml",
		"docker:\n  registries:\n    registry.example.com:\n"+
			"      username: alice\n      password: "+nest(nest(nest(password)))+"\n",
	)

	c, err := tr.open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"registry.example.com": "YWxpY2U6aHVudGVyMg=="}, c.Docker.Auths)
}

func TestHostConfig_dockerRegistryErrors(t *testing.T) {
	tests := []struct {
		name, registry, want string
	}{
		{"no username", "password: PASSWORD\n", "docker.registries.r.example.com needs a username"},
		{"no password", "username: alice\n", "docker.registries.r.example.com.password: secret is not set"},
		{"plain password", "username: alice\npassword: hunter2\n", "secrets must be encrypted"},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				tr := newTestRepo(t, map[string]string{
					"hosts.d/hosts.yml": "alpha:\n  roles: {a: }\n",
					"roles/a/role.yml":  "",
				})
				password, err := tr.open(t).Encrypt("hunter2")
				require.NoError(t, err)
				writeFile(
					t,
					tr.dir,
					"roles/a/role.yml",
					"docker:\n  registries:\n    r.example.com:\n      "+
						nest(nest(nest(strings.ReplaceAll(tt.registry, "PASSWORD", nest(password))))),
				)
				_, err = tr.open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestHostConfig_leftoversMergeFromRolesAndHostParams(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles:\n    base:\n    tools: {external: [/opt/tool]}\n",
			"roles/base/role.yml": `
leftovers:
  ignore:
    paths: [/etc/sudoers.d/README]
`,
			"roles/base/role.debian.yml": "leftovers:\n  ignore:\n    paths: [/etc/apt/sources.list.d/*.sources]\n",
			"roles/tools/role.yml": `
params:
  external: []
leftovers:
  ignore:
    paths: [/etc/sudoers.d/README]
  external:
    paths: !param external
    packages: [tool-git]
`,
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		&LeftoversConfig{
			Ignore: KeptConfig{
				Paths: Set{"/etc/sudoers.d/README", "/etc/apt/sources.list.d/*.sources"},
			},
			External: KeptConfig{
				Paths:    Set{"/opt/tool"},
				Packages: Set{"tool-git"},
			},
		},
		c.Leftovers,
	)
}

func TestHostConfig_files(t *testing.T) {
	tr := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles:\n    zram:\n    tools: {name: tool}\n",
			"roles/zram/role.yml": `
files:
  - path: /etc/systemd/zram-generator.conf
    content: |
      [zram0]
      # {host}
`,
			"roles/tools/role.yml": `
params:
  name: ""
partials: [{partial: shared}]
files:
  - path: /usr/local/bin/tool
    source: !param name
    owner: chris
    mode: 0755
`,
			"roles/tools/files/tool": "\x7fELF\x00\xff",
			"partials/shared/partial.yml": "files:\n" +
				"  - {path: /etc/shared.conf, source: shared.conf, group: wheel, accept_remote: true}\n",
			"partials/shared/files/shared.conf": "shared\n",
		},
	)
	password, err := tr.open(t).Encrypt("hunter2")
	require.NoError(t, err)
	armored, err := tr.open(t).EncryptFile("secret file\n")
	require.NoError(t, err)
	writeFile(t, tr.dir, "roles/zram/files/key.age", armored)
	writeFile(
		t,
		tr.dir,
		"roles/zram/role.debian.yml",
		"files:\n  - path: /etc/password\n    content: "+nest(
			nest(password),
		)+"\n  - {path: /etc/key, source: key.age}\n",
	)

	c, err := tr.open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	byPath := map[string]FileConfig{}
	for _, f := range c.Files {
		byPath[f.Path] = f
	}
	assert.Len(t, byPath, len(c.Files))

	zram := byPath["/etc/systemd/zram-generator.conf"]
	assert.Equal(t, "[zram0]\n# alpha\n", zram.Data)
	assert.Equal(t, Perms{Owner: "root", Group: "root", Mode: 0o644}, zram.Perms)
	assert.False(t, zram.Hidden)

	tool := byPath["/usr/local/bin/tool"]
	assert.Equal(t, "\x7fELF\x00\xff", tool.Data)
	assert.Equal(t, Perms{Owner: "chris", Mode: 0o755}, tool.Perms)

	shared := byPath["/etc/shared.conf"]
	assert.Equal(t, "shared\n", shared.Data)
	assert.Equal(t, Perms{Owner: "root", Group: "wheel", Mode: 0o644}, shared.Perms)
	assert.True(t, shared.AcceptRemote)
	assert.Equal(t, filepath.Join(tr.dir, "partials/shared/files/shared.conf"), shared.Source)
	assert.False(t, tool.AcceptRemote)

	assert.Equal(t, "hunter2", byPath["/etc/password"].Data)
	assert.True(t, byPath["/etc/password"].Hidden)
	assert.Equal(t, Perms{Owner: "root", Group: "root", Mode: 0o640}, byPath["/etc/password"].Perms)
	assert.Equal(t, "secret file\n", byPath["/etc/key"].Data)
	assert.True(t, byPath["/etc/key"].Hidden)
	assert.Equal(t, Perms{Owner: "root", Group: "root", Mode: 0o640}, byPath["/etc/key"].Perms)
}

func TestHostConfig_templatedFiles(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": `
alpha:
  roles: {b: , a: , list: }
  traits: {gpu: amd}
  snippets:
    apps: [host-app]
`,
			"roles/a/role.yml": "snippets:\n  apps: [a-one, a-two]\n  other: [x]\n",
			"roles/b/role.yml": "snippets:\n  apps: [b-one]\n",
			"roles/list/role.yml": `
files:
  - path: /etc/apps.yml
    source: apps.yml.tmpl
    template: true
  - path: /etc/empty
    content: "{{range snippets \"missing\"}}{{.}}{{end}}"
    template: true
  - path: /etc/plain
    content: "{{.Host}}"
`,
			"roles/list/files/apps.yml.tmpl": "# {{.Host}} {{.Traits.gpu}}\n{{range snippets \"apps\"}}- {{.}}\n{{end}}",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	byPath := map[string]string{}
	for _, f := range c.Files {
		byPath[f.Path] = f.Data
	}
	assert.Equal(t, "# alpha amd\n- a-one\n- a-two\n- b-one\n- host-app\n", byPath["/etc/apps.yml"])
	assert.Empty(t, byPath["/etc/empty"])
	assert.Equal(t, "{{.Host}}", byPath["/etc/plain"])
}

func TestHostConfig_symlinkFiles(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml":  "alpha:\n  roles:\n    dns:\n",
			"roles/dns/role.yml": "files:\n  - {path: /etc/resolv.conf, symlink: /run/systemd/resolve/stub-resolv.conf}\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	require.Len(t, c.Files, 1)
	assert.Equal(t, FileConfig{Path: "/etc/resolv.conf", Symlink: "/run/systemd/resolve/stub-resolv.conf"}, c.Files[0])
}

func TestHostConfig_filesNameUnits(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles:\n    dns:\n",
			"roles/dns/role.yml": `
partials:
  - {partial: dropin, unit: systemd-resolved.service}
files:
  - path: /etc/resolv.conf
    symlink: /run/systemd/resolve/stub-resolv.conf
    restart: [tailscaled.service]
  - path: /etc/dns.conf
    source: dns.conf.tmpl
    template: true
    reload: [a.service, b.service, a.service]
`,
			"roles/dns/files/dns.conf.tmpl": "{{.Host}}\n",
			"partials/dropin/partial.yml": `
params:
  unit: ~
files:
  - {path: /etc/dropin.conf, content: x, restart: ["{unit}"]}
`,
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	byPath := map[string]FileConfig{}
	for _, f := range c.Files {
		byPath[f.Path] = f
	}
	assert.Equal(t, Set{"tailscaled.service"}, byPath["/etc/resolv.conf"].Restart)
	assert.Equal(t, Set{"a.service", "b.service"}, byPath["/etc/dns.conf"].Reload)
	assert.Equal(t, "alpha\n", byPath["/etc/dns.conf"].Data)
	assert.Equal(t, Set{"systemd-resolved.service"}, byPath["/etc/dropin.conf"].Restart)
}

func TestHostConfig_blockScalarFiles(t *testing.T) {
	tests := []struct {
		indicator string
		want      string
	}{
		{"|", "[zram0]\nsize = 4G\n"},
		{"|-", "[zram0]\nsize = 4G"},
		{"|+", "[zram0]\nsize = 4G\n\n"},
		{">", "[zram0] size = 4G\n"},
		{">-", "[zram0] size = 4G"},
	}
	for _, tt := range tests {
		t.Run(
			tt.indicator,
			func(t *testing.T) {
				c, err := newTestRepo(
					t,
					map[string]string{
						"hosts.d/hosts.yml": "alpha:\n  roles:\n    zram:\n",
						"roles/zram/role.yml": "files:\n  - path: /etc/zram.conf\n    content: " + tt.indicator +
							"\n      [zram0]\n      size = 4G\n\n  - {path: /etc/other, content: x}\n",
					},
				).open(t).HostConfig("alpha", "debian")
				require.NoError(t, err)
				i := slices.IndexFunc(c.Files, func(f FileConfig) bool { return f.Path == "/etc/zram.conf" })
				require.NotEqual(t, -1, i)
				assert.Equal(t, tt.want, c.Files[i].Data)
			},
		)
	}
}

func TestHostConfig_fileErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"two roles writing a path",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, content: a}]\n",
				"roles/b/role.yml": "files: [{path: /etc/x, content: a}]\n",
			},
			"roles a and b both write /etc/x",
		},
		{
			"a role and its variant writing a path",
			map[string]string{
				"roles/a/role.yml":        "files: [{path: /etc/x, content: a}]\n",
				"roles/a/role.debian.yml": "files: [{path: /etc/x, content: b}]\n",
				"roles/b/role.yml":        "",
			},
			"role a writes /etc/x more than once",
		},
		{
			"relative path",
			map[string]string{"roles/a/role.yml": "files: [{path: etc/x, content: a}]\n", "roles/b/role.yml": ""},
			`"etc/x" isn't a clean absolute path`,
		},
		{
			"content and source",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, content: a, source: x}]\n",
				"roles/a/files/x":  "",
				"roles/b/role.yml": "",
			},
			"set content or source, not both",
		},
		{
			"neither content nor source",
			map[string]string{"roles/a/role.yml": "files: [{path: /etc/x}]\n", "roles/b/role.yml": ""},
			"needs content, source or symlink",
		},
		{
			"symlink with a mode",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, symlink: /etc/y, mode: 0755}]\n",
				"roles/b/role.yml": "",
			},
			"a symlink can't have content, source, accept_remote, template, owner, group or mode",
		},
		{
			"source outside the files directory",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, source: ../role.yml}]\n",
				"roles/b/role.yml": "",
			},
			`source "../role.yml" isn't a path in files`,
		},
		{
			"accepting remote changes to content",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, content: a, accept_remote: true}]\n",
				"roles/b/role.yml": "",
			},
			"accept_remote needs a source that isn't encrypted",
		},
		{
			"accepting remote changes to an encrypted source",
			map[string]string{
				"roles/a/role.yml":    "files: [{path: /etc/x, source: x.age, accept_remote: true}]\n",
				"roles/a/files/x.age": "",
				"roles/b/role.yml":    "",
			},
			"accept_remote needs a source that isn't encrypted",
		},
		{
			"accepting remote changes to a template",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, source: x, template: true, accept_remote: true}]\n",
				"roles/a/files/x":  "",
				"roles/b/role.yml": "",
			},
			"accept_remote can't be used with template",
		},
		{
			"template that doesn't parse",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, content: \"{{range}}\", template: true}]\n",
				"roles/b/role.yml": "",
			},
			"template: /etc/x:1:",
		},
		{
			"template field that doesn't exist",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, content: \"{{.Nope}}\", template: true}]\n",
				"roles/b/role.yml": "",
			},
			"can't evaluate field Nope",
		},
		{
			"template using a trait the host doesn't declare",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /etc/x, content: \"{{.Traits.gpu}}\", template: true}]\n",
				"roles/b/role.yml": "",
			},
			`map has no entry for key "gpu"`,
		},
		{
			"missing source",
			map[string]string{"roles/a/role.yml": "files: [{path: /etc/x, source: x}]\n", "roles/b/role.yml": ""},
			"no such file",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				tt.files["hosts.d/hosts.yml"] = "alpha:\n  roles: {a: , b: }\n"
				_, err := newTestRepo(t, tt.files).open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestHostConfig_directories(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
			"roles/a/role.yml": "directories:\n" +
				"  - path: /srv/data\n" +
				"  - {path: /srv/app, owner: alice, mode: 0750}\n",
			// The same directory with the same settings, once defaults apply.
			"roles/b/role.yml": "directories: [{path: /srv/data, owner: root, group: root, mode: 0755}]\n",
		},
	).open(t).HostConfig("alpha", "debian")

	require.NoError(t, err)
	assert.ElementsMatch(
		t,
		[]DirectoryConfig{
			{Path: "/srv/data", Owner: "root", Group: "root", Mode: 0o755},
			{Path: "/srv/app", Owner: "alice", Mode: 0o750},
			{Path: "/srv/data", Owner: "root", Group: "root", Mode: 0o755},
		},
		c.Directories,
	)
}

func TestHostConfig_directoryErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"two roles giving a directory different modes",
			map[string]string{
				"roles/a/role.yml": "directories: [{path: /srv/x}]\n",
				"roles/b/role.yml": "directories: [{path: /srv/x, mode: 0700}]\n",
			},
			"roles a and b give /srv/x different ownership or modes",
		},
		{
			"a role declaring a directory twice",
			map[string]string{
				"roles/a/role.yml": "directories: [{path: /srv/x}, {path: /srv/x}]\n",
				"roles/b/role.yml": "",
			},
			"role a declares /srv/x more than once",
		},
		{
			"a directory that's also a file",
			map[string]string{
				"roles/a/role.yml": "directories: [{path: /srv/x}]\n",
				"roles/b/role.yml": "files: [{path: /srv/x, content: a}]\n",
			},
			"/srv/x is declared as both a directory and a file",
		},
		{
			"a file that's also a directory",
			map[string]string{
				"roles/a/role.yml": "files: [{path: /srv/x, content: a}]\n",
				"roles/b/role.yml": "directories: [{path: /srv/x}]\n",
			},
			"/srv/x is declared as both a directory and a file",
		},
		{
			"unclean path",
			map[string]string{"roles/a/role.yml": "directories: [{path: /srv/x/}]\n", "roles/b/role.yml": ""},
			`directories: "/srv/x/" isn't a clean absolute path`,
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				tt.files["hosts.d/hosts.yml"] = "alpha:\n  roles: {a: , b: }\n"
				_, err := newTestRepo(t, tt.files).open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

const testCommit = "17a2b4c3a5855524ad4772a17ada0dc474e2fdf3"

func TestHostConfig_checkouts(t *testing.T) {
	checkout := "checkouts: [{path: /usr/share/oh-my-zsh, repo: https://example.com/omz.git, commit: " +
		testCommit + "}]\n"
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
			"roles/a/role.yml":  checkout,
			// The same checkout from another role.
			"roles/b/role.yml": checkout,
		},
	).open(t).HostConfig("alpha", "debian")

	require.NoError(t, err)
	want := CheckoutConfig{Path: "/usr/share/oh-my-zsh", Repo: "https://example.com/omz.git", Commit: testCommit}
	assert.Equal(t, []CheckoutConfig{want, want}, c.Checkouts)
}

func TestHostConfig_checkoutErrors(t *testing.T) {
	entry := func(fields string) string {
		return "checkouts: [{path: /srv/x, repo: https://example.com/x.git, commit: " + testCommit + fields + "}]\n"
	}
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"two roles giving a checkout different owners",
			map[string]string{"roles/a/role.yml": entry(""), "roles/b/role.yml": entry(", owner: alice")},
			"roles a and b give /srv/x different checkouts",
		},
		{
			"a checkout that's also a file",
			map[string]string{
				"roles/a/role.yml": entry(""),
				"roles/b/role.yml": "files: [{path: /srv/x, content: a}]\n",
			},
			"/srv/x is declared as both a checkout and a file",
		},
		{
			"a directory that's also a checkout",
			map[string]string{
				"roles/a/role.yml": "directories: [{path: /srv/x}]\n",
				"roles/b/role.yml": entry(""),
			},
			"/srv/x is declared as both a checkout and a directory",
		},
		{
			"a checkout that's also a directory",
			map[string]string{
				"roles/a/role.yml": entry(""),
				"roles/b/role.yml": "directories: [{path: /srv/x}]\n",
			},
			"/srv/x is declared as both a directory and a checkout",
		},
		{
			"short commit",
			map[string]string{
				"roles/a/role.yml": "checkouts: [{path: /srv/x, repo: https://example.com/x.git, commit: 17a2b4c}]\n",
				"roles/b/role.yml": "",
			},
			`checkouts: /srv/x: commit must be a full hash, not "17a2b4c"`,
		},
		{
			"no repo",
			map[string]string{
				"roles/a/role.yml": "checkouts: [{path: /srv/x, commit: " + testCommit + "}]\n",
				"roles/b/role.yml": "",
			},
			"checkouts: /srv/x: needs a repo",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				tt.files["hosts.d/hosts.yml"] = "alpha:\n  roles: {a: , b: }\n"
				_, err := newTestRepo(t, tt.files).open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestHostConfig_removedZshModule(t *testing.T) {
	_, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml":    "alpha:\n  roles: {shell: }\n",
			"roles/shell/role.yml": "zsh:\n  users: [chris]\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.ErrorContains(t, err, "role shell: ")
	assert.ErrorContains(t, err, "the zsh module has been removed; install zsh with packages")
}

func TestOpen_filesDirectoryInComposeFiles(t *testing.T) {
	_, err := newTestRepo(
		t,
		map[string]string{
			"roles/web/role.yml":           "compose:\n  files: [files]\n",
			"roles/web/docker-compose.yml": "services: {}\n",
			"roles/web/files/x":            "",
		},
	).tryOpen()
	assert.ErrorContains(t, err, `"files" holds files' sources, so can't be in compose.files`)
}

func TestHostConfig_services(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
			"roles/a/role.yml":  "services:\n  bluetooth.service: enabled\n  smartd.service: masked\n",
			"roles/b/role.yml":  "services:\n  smartd.service: masked\n  fwupd-refresh.timer: disabled\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]ServiceState{
			"bluetooth.service":   ServiceEnabled,
			"smartd.service":      ServiceMasked,
			"fwupd-refresh.timer": ServiceDisabled,
		},
		c.Services,
	)
}

func TestHostConfig_userServices(t *testing.T) {
	files := map[string]string{
		"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
		"roles/a/role.yml":  "user_services:\n  chris:\n    bp-sync.service: enabled\n",
		"roles/b/role.yml": "user_services:\n  chris:\n    ratd-agent.service: enabled\n" +
			"  alice:\n    bp-sync.service: masked\n",
	}
	c, err := newTestRepo(t, files).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]map[string]ServiceState{
			"chris": {"bp-sync.service": ServiceEnabled, "ratd-agent.service": ServiceEnabled},
			"alice": {"bp-sync.service": ServiceMasked},
		},
		c.UserServices,
	)

	files["roles/b/role.yml"] = "user_services:\n  chris:\n    bp-sync.service: disabled\n"
	_, err = newTestRepo(t, files).open(t).HostConfig("alpha", "debian")
	assert.ErrorContains(t, err, "role a and role b set user_services.chris.bp-sync.service differently")
}

func TestHostConfig_serviceErrors(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want string
	}{
		{
			"roles disagreeing",
			"services: {smartd.service: masked}\n",
			"services: {smartd.service: enabled}\n",
			"role a and role b set services.smartd.service differently",
		},
		{
			"unknown state",
			"services: {smartd.service: running}\n",
			"",
			"a service must be enabled, disabled or masked",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				files := map[string]string{
					"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
					"roles/a/role.yml":  tt.a,
					"roles/b/role.yml":  tt.b,
				}
				_, err := newTestRepo(t, files).open(t).HostConfig("alpha", "debian")
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestHostConfig_xfconfValuesAreStrings(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a:, b:}\n",
			"roles/a/role.yml": "xfconf:\n" +
				"  - {user: chris, channel: xfwm4, property: /general/count, type: int, value: 4}\n",
			"roles/b/role.yml": "xfconf:\n" +
				"  - {user: chris, channel: xfwm4, property: /general/snap, type: bool, value: true}\n" +
				"  - {user: chris, channel: xfce4-panel, property: /panels, type: int, value: [1, 2]}\n" +
				"  - {user: chris, channel: xfce4-panel, property: /one, type: int, value: [3]}\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		[]XfconfConfig{
			{
				User:     "chris",
				Channel:  "xfwm4",
				Property: "/general/count",
				Type:     "int",
				Value:    XfconfValue{Value: "4"},
			},
			{
				User:     "chris",
				Channel:  "xfwm4",
				Property: "/general/snap",
				Type:     "bool",
				Value:    XfconfValue{Value: "true"},
			},
			{
				User:     "chris",
				Channel:  "xfce4-panel",
				Property: "/panels",
				Type:     "int",
				Value: XfconfValue{
					Array: true,
					Items: []string{"1", "2"},
				},
			},
			{
				User:     "chris",
				Channel:  "xfce4-panel",
				Property: "/one",
				Type:     "int",
				Value: XfconfValue{
					Array: true,
					Items: []string{"3"},
				},
			},
		},
		c.Xfconf,
	)
}

func TestHostConfig_dconfConcatenatesAcrossRoles(t *testing.T) {
	c, err := newTestRepo(
		t,
		map[string]string{
			"hosts.d/hosts.yml": "alpha:\n  roles: {a:, b:}\n",
			"roles/a/role.yml": "dconf:\n" +
				"  - {user: chris, key: /org/gnome/desktop/interface/color-scheme, value: \"'prefer-dark'\"}\n",
			"roles/b/role.yml": "dconf:\n" +
				"  - {user: chris, key: /org/gnome/desktop/peripherals/mouse/natural-scroll, value: true}\n",
		},
	).open(t).HostConfig("alpha", "debian")
	require.NoError(t, err)
	assert.Equal(
		t,
		[]DconfConfig{
			{User: "chris", Key: "/org/gnome/desktop/interface/color-scheme", Value: "'prefer-dark'"},
			{User: "chris", Key: "/org/gnome/desktop/peripherals/mouse/natural-scroll", Value: "true"},
		},
		c.Dconf,
	)
}

func TestTailnetDeclared_gathersEveryHostsRoles(t *testing.T) {
	tr := newTestRepo(t, readTestTree(t, "tailnet"))
	settings, err := os.ReadFile(filepath.Join(tr.dir, "sensible.yml"))
	require.NoError(t, err)
	secret, err := tr.open(t).Encrypt("secret")
	require.NoError(t, err)
	writeFile(
		t,
		tr.dir,
		"sensible.yml",
		string(settings)+"tailnet:\n  provider: tailscale\n  tailscale:\n    oauth_client_id: k\n"+
			"    oauth_client_secret: "+indent(secret, "    ")+"\n"+
			"  grants:\n    \"*\":\n      - ip: [\"*\"]\n        from: [ipset:personal]\n"+
			"  ipsets:\n    personal: [phone]\n    services: [192.0.2.0/24]\n",
	)

	declared, err := tr.open(t).TailnetDeclared()

	require.NoError(t, err)
	assert.Equal(
		t,
		map[string][]string{
			"app-alpha": {"services"},
			"app-beta":  {"services"},
			"db":        nil,
		},
		declared.Nodes,
	)
	assert.Equal(
		t,
		map[string][]string{
			"personal": {"phone"},
			"services": {"192.0.2.0/24", "app-alpha", "app-beta"},
		},
		declared.IPSets,
	)
	grants := make([]string, 0, len(declared.Grants))
	for _, g := range declared.Grants {
		grants = append(grants, g.Source+": "+strings.Join(g.From, ",")+" → "+g.Target+" "+strings.Join(g.IP, ","))
	}
	assert.Equal(
		t,
		[]string{
			"sensible.yml: ipset:personal → * *",
			"alpha: role app: ipset:personal → app-alpha tcp:443",
			"alpha: role app: app-alpha → db tcp:5432",
			"beta: role app: ipset:personal → app-beta tcp:8443",
			"beta: role app: app-beta → db tcp:5432",
		},
		grants,
	)
}

func TestTailnetDeclared_errors(t *testing.T) {
	tests := map[string]struct {
		files map[string]string
		want  string
	}{
		"OS variant": {
			files: map[string]string{
				"roles/app/role.yml":      "vim:\n",
				"roles/app/role.arch.yml": "tailnet_nodes:\n  app:\n",
			},
			want: "tailnet_nodes can't go in an OS variant",
		},
		"node name": {
			files: map[string]string{"roles/app/role.yml": "tailnet_nodes:\n  app.example.com:\n"},
			want:  `alpha: role app: tailnet_nodes: "app.example.com" isn't a machine name`,
		},
		"grant without sources": {
			files: map[string]string{"roles/app/role.yml": "tailnet_grants:\n  db:\n    - ip: [\"*\"]\n"},
			want:  "alpha: role app: tailnet_grants.db[0]: needs from",
		},
		"grant without ports": {
			files: map[string]string{"roles/app/role.yml": "tailnet_grants:\n  db:\n    - from: [app]\n"},
			want:  "tailnet_grants.db[0]: needs ip, app or both",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			tt.files["hosts.d/hosts.yml"] = "alpha:\n  roles:\n    app:\n"
			repo, err := newTestRepo(t, tt.files).tryOpen()
			if err == nil {
				_, err = repo.TailnetDeclared()
			}
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestTailnetSettings_check(t *testing.T) {
	secret := Secret{armored: "secret"}
	tests := map[string]struct {
		settings TailnetSettings
		want     string
	}{
		"none": {
			TailnetSettings{},
			"",
		},
		"no provider": {
			TailnetSettings{
				IPSets: map[string]Set{
					"a": {"b"},
				},
			},
			"tailnet.provider isn't set",
		},
		"unknown": {
			TailnetSettings{Provider: "headscale"},
			`unknown provider "headscale"`,
		},
		"no client": {
			TailnetSettings{Provider: "tailscale"},
			"tailnet.tailscale: needs an oauth_client_id and oauth_client_secret",
		},
		"bad ipset": {
			TailnetSettings{
				Provider:  "tailscale",
				Tailscale: TailscaleSettings{OAuthClientID: "k", OAuthClientSecret: secret},
				IPSets: map[string]Set{
					"ipset:a": {"b"},
				},
			},
			`tailnet.ipsets: "ipset:a" isn't a valid name`,
		},
		"bad grant": {
			TailnetSettings{
				Provider:  "tailscale",
				Tailscale: TailscaleSettings{OAuthClientID: "k", OAuthClientSecret: secret},
				Grants: map[string][]TailnetGrantConfig{
					"*": {
						{
							IP: Set{"*"},
						},
					},
				},
			},
			"tailnet.grants.*[0]: needs from",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := tt.settings.check()
			if tt.want == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.want)
			}
		})
	}
}

func TestSaveTailnetState_isReadBackAndRemovedWhenEmpty(t *testing.T) {
	tr := newTestRepo(t, map[string]string{})
	state := TailnetState{
		Nodes:   []string{"app", "db"},
		Ignored: []string{"phone"},
	}

	require.NoError(t, tr.open(t).SaveTailnetState(state))
	repo := tr.open(t)
	assert.Equal(t, state, repo.TailnetState())

	require.NoError(t, repo.SaveTailnetState(TailnetState{}))
	assert.NoFileExists(t, filepath.Join(tr.dir, tailnetStateFile))
	assert.Empty(t, tr.open(t).TailnetState())
}
