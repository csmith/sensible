package features

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

func testHost(osFamily string) Host {
	return Host{
		Name: "testhost",
		Config: config.Config{
			Packages: &config.PackagesConfig{
				Install: []string{"htop"},
				Remove:  []string{"nano"},
			},
			AUR: &config.AURConfig{
				Packages: []string{"widget-bin"},
			},
			Users: map[string]config.UserConfig{
				"alice": {
					Groups: []string{"wheel"},
				},
				"bob": {},
			},
			Sudoers: map[string]config.Set{
				"000-alice": {"alice ALL=(ALL:ALL) ALL"},
			},
			PamRSSH: &config.PamRSSHConfig{
				Keys: []string{"ssh-ed25519 AAAA sudo"},
			},
			SSHD: &config.SSHDConfig{
				Settings: map[string]config.SSHDSetting{
					"MaxAuthTries": {"3"},
				},
				AuthorizedKeys: map[string]config.Set{
					"alice": {"ssh-ed25519 AAAA alice"},
					"bob":   {"ssh-ed25519 AAAA bob"},
				},
			},
			Tailscale: &config.TailscaleConfig{
				Settings: map[string]string{"advertise-exit-node": "true"},
			},
			Checkouts: []config.CheckoutConfig{
				{
					Path:   ohMyZshPath,
					Repo:   "https://github.com/ohmyzsh/ohmyzsh.git",
					Commit: "17a2b4c3a5855524ad4772a17ada0dc474e2fdf3",
				},
			},
			Docker: &config.DockerConfig{
				Users: []string{"alice"},
				Networks: map[string]config.DockerNetworkConfig{
					"web": {},
				},
			},
			Vim:        &config.VimConfig{},
			QuietLogin: &config.QuietLoginConfig{},
			Hostname:   &config.HostnameConfig{},
			Timezone:   &config.TimezoneConfig{Zone: "Europe/London"},
			Locale: &config.LocaleConfig{
				Lang:     "en_GB.UTF-8",
				Generate: []string{"en_US.UTF-8"},
			},
			NTP: &config.NTPConfig{
				Servers: []string{"ntp.example.com"},
			},
			Stacks: []config.Stack{
				{
					Name: "web",
					Files: []config.StackFile{
						{Path: "docker-compose.yml"},
					},
				},
			},
			Jobs: map[string]config.JobConfig{
				"prune": {
					Command:  []string{"docker", "image", "prune"},
					Schedule: "daily",
				},
			},
		},
		Facts: host.Facts{
			OSFamily: osFamily,
			Distro:   osFamily,
			Release:  "trixie",
			Arch:     "x86_64",
		},
		SensibleKey: "ssh-ed25519 AAAA sensible@testhost",
	}
}

func ids(rs host.ResourceList) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.ID()
	}
	return out
}

func find[T host.Resource](rs host.ResourceList, id string) (T, bool) {
	for _, r := range rs {
		if t, ok := r.(T); ok && r.ID() == id {
			return t, true
		}
	}
	var zero T
	return zero, false
}

func TestResources_order(t *testing.T) {
	tests := []struct {
		osFamily string
		want     []string
	}{
		{
			osFamily: archLinux,
			want: []string{
				"pacman-repo:forgejo.example.com",
				"package:nano",
				"package:htop",
				"aur:widget-bin",
				"file:/etc/hostname",
				"symlink:/etc/localtime",
				"file:/etc/locale.gen",
				"command:generate locales",
				"file:/etc/locale.conf",
				"file:" + timesyncdConfDir + "/sensible.conf",
				"owned-dir:" + timesyncdConfDir,
				"service:systemd-timesyncd",
				"symlink:/usr/local/bin/vi",
				"user:alice",
				"file:/etc/sudoers.d/000-alice",
				"aur:pam_rssh",
				"file:/etc/sudoers.keys",
				"comment-out:/etc/pam.d/*:" + `^\s*session\s+.*pam_(motd|lastlog2?)\.so`,
				"file:/etc/ssh/sshd_config.d/10-sensible.conf",
				"file:/home/alice/.ssh/authorized_keys",
				"user:" + SensibleUser,
				"file:/etc/sudoers.d/" + SensibleUser,
				"service:tailscaled",
				"file:/etc/sysctl.d/99-tailscale.conf",
				"tailscale-set",
				"package:docker",
				"docker-network:web",
				"compose:/srv/compose/web",
				"compose-projects:/srv/compose",
				"docker-networks",
				"git:" + ohMyZshPath,
				"file:/etc/systemd/system/sensible-prune.service",
				"file:/etc/systemd/system/sensible-prune.timer",
				"command:reload systemd units",
				"service:sensible-prune.timer",
				"systemd-units:sensible-",
				"users",
				"owned-dir:/etc/sudoers.d",
				"disowned:sshd",
				"disowned:vim",
				"disowned-pacman-repos",
			},
		},
		{
			osFamily: debian,
			want: []string{
				"apt-repo:raspi",
				"package:nano",
				"package:htop",
				"line:/etc/hosts:" + `^127\.0\.1\.1\s`,
				"file:/etc/timezone",
				"package:locales",
				"file:/etc/default/locale",
				"package:systemd-timesyncd",
				"service:systemd-timesyncd",
				"package:vim",
				"user:alice",
				"file:/etc/sudoers.d/000-alice",
				"package:pam-rssh",
				"file:/etc/ssh/sshd_config.d/10-sensible.conf",
				"file:/etc/sudoers.d/" + SensibleUser,
				"apt-repo:tailscale",
				"tailscale-set",
				"apt-repo:docker",
				"package:docker-ce",
				"docker-network:web",
				"compose:/srv/compose/web",
				"compose-projects:/srv/compose",
				"docker-networks",
				"git:" + ohMyZshPath,
				"file:/etc/systemd/system/sensible-prune.service",
				"file:/etc/systemd/system/sensible-prune.timer",
				"command:reload systemd units",
				"service:sensible-prune.timer",
				"systemd-units:sensible-",
				"users",
				"owned-dir:/etc/sudoers.d",
				"disowned:sshd",
				"disowned:pam_rssh package",
				"disowned-apt-sources",
			},
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.osFamily,
			func(t *testing.T) {
				h := testHost(tt.osFamily)
				if tt.osFamily == debian {
					h.Config.AUR.Packages = nil
					h.Config.AptRepos = map[string]config.AptRepoConfig{"raspi": testAptRepo}
				} else {
					h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"forgejo.example.com": testPacmanRepo}
				}
				rs, err := Resources(h)
				require.NoError(t, err)
				got := ids(rs)
				last := -1
				for _, id := range tt.want {
					i := indexAfter(got, id, last)
					require.Greater(t, i, last, "%s should follow the previous resource", id)
					last = i
				}
				assert.Equal(t, tt.want[len(tt.want)-1], got[len(got)-1])
			},
		)
	}
}

var testAptRepo = config.AptRepoConfig{
	URIs:          []string{"http://archive.raspberrypi.com/debian/"},
	Suites:        []string{"trixie"},
	Components:    []string{"main"},
	SigningKeyURL: "https://archive.raspberrypi.com/debian/raspberrypi.gpg.key",
}

var testPacmanRepo = config.PacmanRepoConfig{
	Servers:       []string{"https://git.example.com/api/packages/chris/arch/forgejo/$arch"},
	SigningKeyURL: "https://git.example.com/api/packages/chris/arch/repository.key",
	SigningKeyID:  "chris@noreply.git.example.com",
}

func TestPacmanRepos(t *testing.T) {
	h := testHost(archLinux)
	h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{
		"chris.forgejo.git.example.com": testPacmanRepo,
		"unsigned": {
			Servers:  []string{"https://a.example.com/$arch"},
			SigLevel: "Never",
		},
	}

	rs, err := Resources(h)
	require.NoError(t, err)
	repo, ok := find[host.PacmanRepo](rs, "pacman-repo:chris.forgejo.git.example.com")
	require.True(t, ok)
	assert.Equal(t, "Required", repo.SigLevel)
	assert.Equal(t, testPacmanRepo.SigningKeyID, repo.SigningKeyID)
	other, ok := find[host.PacmanRepo](rs, "pacman-repo:unsigned")
	require.True(t, ok)
	assert.Equal(t, "Never", other.SigLevel)
}

func indexAfter(ids []string, id string, after int) int {
	for i := after + 1; i < len(ids); i++ {
		if ids[i] == id {
			return i
		}
	}
	return -1
}

func TestAptRepos_placeholders(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR.Packages = nil
	h.Config.PamRSSH = nil
	h.Facts.Distro = "ubuntu"
	h.Facts.Release = "noble"
	h.Config.AptRepos = map[string]config.AptRepoConfig{
		"example": {
			URIs:          []string{"https://pkgs.example.com/{distro}"},
			Suites:        []string{"{release}", "{release}-updates"},
			Components:    []string{"main"},
			SigningKeyURL: "https://pkgs.example.com/{distro}/{release}.gpg",
		},
		"security": {
			URIs:       []string{"https://security.example.com/{distro}"},
			Suites:     []string{"{release}-security"},
			SigningKey: "/usr/share/keyrings/{distro}-archive-keyring.gpg",
		},
	}

	rs, err := Resources(h)
	require.NoError(t, err)
	repo, ok := find[host.AptRepo](rs, "apt-repo:example")
	require.True(t, ok)
	assert.Equal(t, []string{"https://pkgs.example.com/ubuntu"}, repo.URIs)
	assert.Equal(t, []string{"noble", "noble-updates"}, repo.Suites)
	assert.Equal(t, "https://pkgs.example.com/ubuntu/noble.gpg", repo.SigningKeyURL)
	security, ok := find[host.AptRepo](rs, "apt-repo:security")
	require.True(t, ok)
	assert.Equal(t, []string{"noble-security"}, security.Suites)
	assert.Equal(t, "/usr/share/keyrings/ubuntu-archive-keyring.gpg", security.SigningKey)
	assert.Empty(t, security.SigningKeyURL)
}

func TestAptRepos_ownSourcesList(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR.Packages = nil

	// Docker and Tailscale's repos don't take over the distribution's.
	rs, err := Resources(h)
	require.NoError(t, err)
	disowned, ok := find[host.DisownedAptSources](rs, "disowned-apt-sources")
	require.True(t, ok)
	assert.False(t, disowned.SourcesList)

	h.Config.AptRepos = map[string]config.AptRepoConfig{"raspi": testAptRepo}
	rs, err = Resources(h)
	require.NoError(t, err)
	disowned, ok = find[host.DisownedAptSources](rs, "disowned-apt-sources")
	require.True(t, ok)
	assert.True(t, disowned.SourcesList)
}

func TestVendorRepos_ubuntu(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR.Packages = nil
	h.Config.PamRSSH = nil
	h.Facts.Distro = "ubuntu"
	h.Facts.Release = "noble"

	rs, err := Resources(h)
	require.NoError(t, err)
	docker, ok := find[host.AptRepo](rs, "apt-repo:docker")
	require.True(t, ok)
	assert.Equal(t, []string{"https://download.docker.com/linux/ubuntu"}, docker.URIs)
	assert.Equal(t, "https://download.docker.com/linux/ubuntu/gpg", docker.SigningKeyURL)
	tailscale, ok := find[host.AptRepo](rs, "apt-repo:tailscale")
	require.True(t, ok)
	assert.Equal(t, []string{"https://pkgs.tailscale.com/stable/ubuntu"}, tailscale.URIs)
	assert.Equal(t, "https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg", tailscale.SigningKeyURL)
}

func TestResources_errors(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*Host)
	}{
		{
			"unsupported OS",
			func(h *Host) { h.Facts.OSFamily = "redhat" },
		},
		{
			"Debian without release",
			func(h *Host) { h.Facts.Release = "" },
		},
		{
			"Docker on a Debian derivative",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				h.Config.Tailscale = nil
				h.Facts.Distro = "linuxmint"
			},
		},
		{
			"Tailscale on a Debian derivative",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				h.Config.Docker = nil
				h.Config.Stacks = nil
				h.Facts.Distro = "linuxmint"
			},
		},
		{
			"AUR on Debian",
			func(h *Host) {},
		},
		{
			"invalid hostname",
			func(h *Host) { h.Config.Hostname.Name = "bad_name" },
		},
		{
			"unknown timezone",
			func(h *Host) { h.Config.Timezone.Zone = "Europe/Nowhere" },
		},
		{
			"local timezone",
			func(h *Host) { h.Config.Timezone.Zone = "Local" },
		},
		{
			"locale without lang",
			func(h *Host) { h.Config.Locale.Lang = "" },
		},
		{
			"locale without charset",
			func(h *Host) { h.Config.Locale.Generate = []string{"en_US"} },
		},
		{
			"invalid job name",
			func(h *Host) { h.Config.Jobs["Prune"] = h.Config.Jobs["prune"] },
		},
		{
			"job without a command",
			func(h *Host) { h.Config.Jobs["prune"] = config.JobConfig{Schedule: "daily"} },
		},
		{
			"job without a schedule",
			func(h *Host) {
				h.Config.Jobs["prune"] = config.JobConfig{
					Command: []string{"true"},
				}
			},
		},
		{
			"apt repos on Arch",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				h.Config.AptRepos = map[string]config.AptRepoConfig{"raspi": testAptRepo}
			},
		},
		{
			"invalid apt repo name",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				h.Config.AptRepos = map[string]config.AptRepoConfig{"../raspi": testAptRepo}
			},
		},
		{
			"apt repo without a signing key",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				repo := testAptRepo
				repo.SigningKeyURL = ""
				h.Config.AptRepos = map[string]config.AptRepoConfig{"raspi": repo}
			},
		},
		{
			"apt repo with both signing keys",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				repo := testAptRepo
				repo.SigningKey = "/usr/share/keyrings/raspberrypi-archive-keyring.gpg"
				h.Config.AptRepos = map[string]config.AptRepoConfig{"raspi": repo}
			},
		},
		{
			"apt repo with a relative signing key",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				repo := testAptRepo
				repo.SigningKeyURL = ""
				repo.SigningKey = "raspberrypi-archive-keyring.gpg"
				h.Config.AptRepos = map[string]config.AptRepoConfig{"raspi": repo}
			},
		},
		{
			"apt repo clashing with docker's",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				h.Config.AptRepos = map[string]config.AptRepoConfig{"docker": testAptRepo}
			},
		},
		{
			"pacman repos on Debian",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"example": testPacmanRepo}
			},
		},
		{
			"invalid pacman repo name",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"../example": testPacmanRepo}
			},
		},
		{
			"pacman repo named options",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"options": testPacmanRepo}
			},
		},
		{
			"pacman repo without servers",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{
					"example": {},
				}
			},
		},
		{
			"pacman repo with a key URL but no ID",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				repo := testPacmanRepo
				repo.SigningKeyID = ""
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"example": repo}
			},
		},
		{
			"pacman repo with an option for a key ID",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				repo := testPacmanRepo
				repo.SigningKeyID = "--import"
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"example": repo}
			},
		},
		{
			"pacman repo with a multi-line server",
			func(h *Host) {
				h.Facts.OSFamily = archLinux
				repo := testPacmanRepo
				repo.Servers = []string{"https://a.example.com\n[evil]"}
				h.Config.PacmanRepos = map[string]config.PacmanRepoConfig{"example": repo}
			},
		},
		{
			"pam_rssh without a release",
			func(h *Host) {
				h.Config.AUR.Packages = nil
				h.Facts.Release = "buster"
			},
		},
		{
			"pam_rssh on a Debian derivative",
			func(h *Host) {
				h.Config.AUR.Packages, h.Config.Docker, h.Config.Tailscale = nil, nil, nil
				h.Facts.Distro = "linuxmint"
			},
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(debian)
				tt.modify(&h)
				_, err := Resources(h)
				assert.Error(t, err)
			},
		)
	}
}

func TestResources_featuresTurnOff(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*Host)
		absent  []string
		present []string
	}{
		{
			name:    "no AUR packages",
			modify:  func(h *Host) { h.Config.AUR.Packages = nil },
			absent:  []string{"aur:widget-bin"},
			present: []string{"aur:pam_rssh", "user:" + aurUser},
		},
		{
			name:   "no AUR packages or pam_rssh keys",
			modify: func(h *Host) { h.Config.AUR.Packages, h.Config.PamRSSH.Keys = nil, nil },
			absent: []string{"user:" + aurUser, "file:/etc/sudoers.d/" + aurUser, "file:/etc/sudoers.keys"},
		},
		{
			name:    "no sshd",
			modify:  func(h *Host) { h.Config.SSHD = nil },
			absent:  []string{"file:/home/alice/.ssh/authorized_keys", "file:/etc/ssh/sshd_config.d/10-sensible.conf"},
			present: []string{"user:alice", "file:/etc/ssh/sshd_config.d/05-sensible.conf"},
		},
		{
			name:    "no docker",
			modify:  func(h *Host) { h.Config.Docker = nil },
			absent:  []string{"package:docker", "command:start docker", "docker-network:web"},
			present: []string{"docker-networks"},
		},
		{
			name:    "no stacks",
			modify:  func(h *Host) { h.Config.Stacks = nil },
			absent:  []string{"dir:/srv/compose", "dir:/srv/volumes"},
			present: []string{"compose-projects:/srv/compose", "volumes:/srv/volumes"},
		},
		{
			name:   "no tailscale",
			modify: func(h *Host) { h.Config.Tailscale = nil },
			absent: []string{"package:tailscale", "tailscale-set"},
		},
		{
			name:    "no checkouts",
			modify:  func(h *Host) { h.Config.Checkouts = nil },
			absent:  []string{"git:" + ohMyZshPath, "file:" + checkoutsRecords + "/%2Fusr%2Fshare%2Foh-my-zsh"},
			present: []string{"disowned:checkouts"},
		},
		{
			name:   "no vim",
			modify: func(h *Host) { h.Config.Vim = nil },
			absent: []string{"package:vim", "symlink:/usr/local/bin/vi"},
		},
		{
			name: "no system settings",
			modify: func(h *Host) {
				h.Config.Hostname, h.Config.Timezone, h.Config.Locale, h.Config.NTP = nil, nil, nil, nil
			},
			absent: []string{
				"file:/etc/hostname",
				"symlink:/etc/localtime",
				"file:/etc/locale.gen",
				"file:" + timesyncdConfDir + "/sensible.conf",
				"service:systemd-timesyncd",
			},
			// So the servers go back to the distribution's.
			present: []string{
				"owned-dir:" + timesyncdConfDir,
			},
		},
		{
			name:    "no NTP servers",
			modify:  func(h *Host) { h.Config.NTP.Servers = nil },
			absent:  []string{"file:" + timesyncdConfDir + "/sensible.conf", "dir:" + timesyncdConfDir},
			present: []string{"owned-dir:" + timesyncdConfDir, "service:systemd-timesyncd"},
		},
		{
			name:   "no packages, AUR or pam_rssh",
			modify: func(h *Host) { h.Config.Packages, h.Config.AUR, h.Config.PamRSSH = nil, nil, nil },
			absent: []string{"package:htop", "package:nano", "user:" + aurUser},
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(archLinux)
				tt.modify(&h)
				rs, err := Resources(h)
				require.NoError(t, err)
				got := ids(rs)
				for _, id := range tt.absent {
					assert.NotContains(t, got, id)
				}
				for _, id := range tt.present {
					assert.Contains(t, got, id)
				}
			},
		)
	}
}

func TestResources_stack(t *testing.T) {
	h := testHost(archLinux)
	perms := config.Perms{Owner: "root", Group: "docker", Mode: 0o640}
	h.Config.Stacks = []config.Stack{
		{
			Name: "twowords-centralpark",
			Files: []config.StackFile{
				{
					Path:    "docker-compose.yml",
					Content: "services: {}\n",
					Perms:   perms,
					Secrets: []string{"pw"},
				},
				{
					Path:    ".env",
					Content: "A=b\n",
					Perms:   perms,
					Hidden:  true,
				},
				{
					Path:    "conf/sub/site.conf",
					Content: "s\n",
					Perms:   config.Perms{Owner: "1000", Mode: 0o644},
				},
				{
					Path:    "conf/other.conf",
					Content: "o\n",
					Perms:   perms,
				},
			},
			Dirs: map[string]config.Perms{
				"conf/sub": {Owner: "1000", Mode: 0o755},
			},
		},
	}
	h.Config.Volumes = []config.Volume{
		{Path: "/srv/volumes/twowords/blobs", Owner: "33"},
		{Path: "/srv/volumes/twowords-centralpark/database", Owner: "postgres", Group: "postgres", Mode: 0o700},
		{Path: "/srv/volumes/twowords-centralpark/uploads", Owner: "33", Mode: 0o750},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	dir := "/srv/compose/twowords-centralpark"
	compose, ok := find[host.ComposeStack](rs, "compose:"+dir)
	require.True(t, ok)
	assert.Equal(
		t,
		host.ComposeStack{
			Dir: dir,
			Watch: []string{
				"file:" + dir + "/docker-compose.yml",
				"file:" + dir + "/.env",
				"file:" + dir + "/conf/sub/site.conf",
				"file:" + dir + "/conf/other.conf",
				"owned-dir:" + dir,
			},
		},
		compose,
	)

	got := ids(rs)
	stack := []host.Resource(rs[slices.Index(got, "dir:/srv/volumes") : slices.Index(got, "docker-networks")+1])
	assert.Equal(
		t,
		[]host.Resource{
			host.Dir{
				Path:  "/srv/volumes",
				Owner: "root",
				Group: "root",
				Mode:  0o700,
			},
			host.Dir{
				Path:  "/srv/volumes/twowords",
				Owner: "root",
				Group: "root",
				Mode:  0o755,
			},
			host.Dir{
				Path:  "/srv/volumes/twowords/blobs",
				Owner: "33",
			},
			host.Dir{
				Path:  "/srv/volumes/twowords-centralpark",
				Owner: "root",
				Group: "root",
				Mode:  0o755,
			},
			host.Dir{
				Path:  "/srv/volumes/twowords-centralpark/database",
				Owner: "postgres",
				Group: "postgres",
				Mode:  0o700,
			},
			host.Dir{
				Path:  "/srv/volumes/twowords-centralpark/uploads",
				Owner: "33",
				Mode:  0o750,
			},
			host.Dir{
				Path:  "/srv/compose",
				Owner: "root",
				Group: "docker",
				Mode:  0o750,
			},
			host.Dir{
				Path:  dir,
				Owner: "root",
				Group: "docker",
				Mode:  0o750,
			},
			host.File{
				Path:    dir + "/docker-compose.yml",
				Content: "services: {}\n",
				Owner:   "root",
				Group:   "docker",
				Mode:    0o640,
				Secrets: []string{"pw"},
			},
			host.File{
				Path:    dir + "/.env",
				Content: "A=b\n",
				Owner:   "root",
				Group:   "docker",
				Mode:    0o640,
				Hidden:  true,
			},
			host.Dir{
				Path:  dir + "/conf",
				Owner: "root",
				Group: "docker",
				Mode:  0o750,
			},
			host.Dir{
				Path:  dir + "/conf/sub",
				Owner: "1000",
				Mode:  0o755,
			},
			host.File{
				Path:    dir + "/conf/sub/site.conf",
				Content: "s\n",
				Owner:   "1000",
				Mode:    0o644,
			},
			host.File{
				Path:    dir + "/conf/other.conf",
				Content: "o\n",
				Owner:   "root",
				Group:   "docker",
				Mode:    0o640,
			},
			host.OwnedDir{Path: dir, Recursive: true},
			compose,
			host.ComposeProjects{Path: "/srv/compose"},
			host.DockerNetworks{},
		},
		stack,
	)
}

func TestResources_stackMigrations(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Stacks = []config.Stack{
		{
			Name: "web",
			Files: []config.StackFile{
				{Path: "docker-compose.yml", Content: "services: {}\n"},
			},
			Migrations: []config.Migration{
				{
					Name:   "a",
					On:     "x",
					Before: config.Command{"dump"},
				},
				{
					Name:   "b",
					On:     "pw",
					Secret: true,
					After:  config.Command{"alter"},
				},
			},
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	got := ids(rs)
	assert.Equal(
		t,
		[]string{
			"migration-before:web/a",
			"migration-before:web/b",
			"dir:/srv/compose/web",
			"file:/srv/compose/web/docker-compose.yml",
			"owned-dir:/srv/compose/web",
			"compose:/srv/compose/web",
			"migration-after:web/a",
			"migration-after:web/b",
		},
		got[slices.Index(got, "migration-before:web/a"):slices.Index(got, "migration-after:web/b")+1],
	)
	assert.Equal(
		t,
		"migrations",
		got[slices.Index(got, "docker-networks")+1],
		"records are cleaned up after the stacks",
	)
	b, ok := find[host.Migration](rs, "migration-after:web/b")
	require.True(t, ok)
	assert.Equal(
		t,
		host.Migration{
			Stack:  "/srv/compose/web",
			Name:   "b",
			Phase:  "after",
			On:     "pw",
			Secret: true,
			After:  []string{"alter"},
		},
		b,
	)
}

func TestResources_stackFirstStart(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Stacks = []config.Stack{
		{
			Name: "web",
			Files: []config.StackFile{
				{Path: "docker-compose.yml", Content: "services: {app: {}}\n"},
			},
			Migrations: []config.Migration{
				{
					Name:  "m",
					On:    "x",
					After: config.Command{"alter"},
				},
			},
			FirstStart: []config.FirstStart{
				{
					Name:    "login",
					Service: "app",
					Run:     config.Command{"print-link"},
				},
			},
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	got := ids(rs)
	assert.Equal(
		t,
		[]string{"compose:/srv/compose/web", "migration-after:web/m", "first-start:web/login"},
		got[slices.Index(got, "compose:/srv/compose/web"):slices.Index(got, "first-start:web/login")+1],
		"actions run once the stack is up and migrated",
	)
	stack, ok := find[host.ComposeStack](rs, "compose:/srv/compose/web")
	require.True(t, ok)
	assert.Equal(t, map[string]string{"login": "app"}, stack.FirstStart)
	action, ok := find[host.FirstStart](rs, "first-start:web/login")
	require.True(t, ok)
	assert.Equal(
		t,
		host.FirstStart{
			Stack:   "/srv/compose/web",
			Service: "app",
			Name:    "login",
			Run:     []string{"print-link"},
		},
		action,
	)
}

func TestResources_parentMigrations(t *testing.T) {
	h := testHost(archLinux)
	compose := []config.StackFile{
		{Path: "docker-compose.yml", Content: "services: {}\n"},
	}
	h.Config.Volumes = []config.Volume{
		{Path: "/srv/volumes/group/data"},
	}
	h.Config.Stacks = []config.Stack{
		{Name: "group-a", Files: compose},
		{Name: "group-b", Files: compose},
	}
	h.Config.Parents = []config.Parent{
		{
			Name:     "group",
			Children: []string{"group-a", "group-b"},
			Migrations: []config.Migration{
				{
					Name:   "owner",
					On:     "33",
					Before: config.Command{"chown"},
				},
			},
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	got := ids(rs)
	before := slices.Index(got, "migration-before:group/owner")
	after := slices.Index(got, "migration-after:group/owner")
	assert.Greater(t, before, slices.Index(got, "dir:/srv/volumes/group/data"), "the volume is there to migrate")
	assert.Less(t, before, slices.Index(got, "compose:/srv/compose/group-a"))
	assert.Greater(t, after, slices.Index(got, "compose:/srv/compose/group-b"))
	m, ok := find[host.Migration](rs, "migration-after:group/owner")
	require.True(t, ok)
	assert.Equal(
		t,
		host.Migration{
			Parent:   "group",
			Children: []string{"/srv/compose/group-a", "/srv/compose/group-b"},
			Name:     "owner",
			Phase:    "after",
			On:       "33",
			Before:   []string{"chown"},
		},
		m,
	)
}

func TestResources_dockerNetworks(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Docker.Networks = map[string]config.DockerNetworkConfig{
		"web": {},
		"six": {
			Subnets: []string{"fd00:dead:beef::/48", "10.1.0.0/16"},
			IPv6:    true,
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	six, ok := find[host.DockerNetwork](rs, "docker-network:six")
	require.True(t, ok)
	assert.Equal(
		t,
		host.DockerNetwork{
			Name:    "six",
			Subnets: []string{"fd00:dead:beef::/48", "10.1.0.0/16"},
			IPv6:    true,
		},
		six,
	)
	got := ids(rs)
	assert.Less(t, indexAfter(got, "docker-network:six", -1), indexAfter(got, "docker-network:web", -1))

	for subnets, want := range map[string]string{"fd00::/8": "needs ipv6: true", "10.1.0.0": "10.1.0.0"} {
		h.Config.Docker.Networks = map[string]config.DockerNetworkConfig{
			"bad": {
				Subnets: []string{subnets},
			},
		}
		_, err := Resources(h)
		assert.ErrorContains(t, err, want)
	}
}

func TestResources_dockerGroupMembers(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Docker.Users = []string{"alice", "carol"}
	h.Config.Users["bob"] = config.UserConfig{
		Groups: []string{"docker"},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	members, ok := find[host.GroupMembers](rs, "group-members:docker")
	require.True(t, ok)
	assert.Equal(t, []string{"alice", "bob", "carol"}, members.Members)
	got := ids(rs)
	assert.Less(t, indexAfter(got, "user:carol", -1), indexAfter(got, "group-members:docker", -1))
}

func TestResources_sharedDependenciesOnce(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)
	got := ids(rs)
	for _, id := range []string{"user:" + aurUser, "package:git", "command:install paru"} {
		count := 0
		for _, g := range got {
			if g == id {
				count++
			}
		}
		assert.Equal(t, 1, count, id)
	}
}

func TestResources_ipForwarding(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]string
		want     bool
	}{
		{
			"exit node",
			map[string]string{"advertise-exit-node": "true"},
			true,
		},
		{
			"routes",
			map[string]string{"advertise-routes": "10.0.0.0/8"},
			true,
		},
		{
			"neither",
			map[string]string{"advertise-exit-node": "false", "ssh": "true"},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(archLinux)
				h.Config.Tailscale.Settings = tt.settings
				rs, err := Resources(h)
				require.NoError(t, err)
				f, ok := find[host.File](rs, "file:/etc/sysctl.d/99-tailscale.conf")
				assert.Equal(t, tt.want, ok)
				if ok {
					assert.Equal(
						t,
						host.ResourceList{
							host.ServiceAction{Name: "systemd-sysctl", Action: "restart"},
						},
						f.Notify,
					)
				}
			},
		)
	}
}

func TestResources_systemAccountsAreLeftForPrune(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)
	cleanUp, ok := find[host.Users](rs, "users")
	require.True(t, ok)
	var system int
	for _, r := range rs {
		u, ok := r.(host.User)
		// The sensible account is never left over.
		if !ok || !u.System || u.Name == SensibleUser {
			continue
		}
		system++
		assert.True(t, u.Managed, "%s isn't marked as sensible's", u.Name)
		assert.Contains(t, cleanUp.System, u.Name)
	}
	assert.NotZero(t, system)
}

func TestResources_tailscaleRecordsItsSettings(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Tailscale.Settings = map[string]string{"ssh": "true", "accept-dns": "false"}
	rs, err := Resources(h)
	require.NoError(t, err)
	got := ids(rs)
	set := slices.Index(got, "tailscale-set")
	require.NotEqual(t, -1, set)
	for _, name := range []string{"ssh", "accept-dns"} {
		record := slices.Index(got, host.TailscaleRecord(name).ID())
		assert.Greater(t, record, set, "%s is recorded before it's set", name)
	}
	assert.Less(t, slices.Index(got, "dir:"+host.TailscaleRecords), slices.Index(got, host.TailscaleRecord("ssh").ID()))
	assert.Greater(t, slices.Index(got, "disowned-tailscale"), slices.Index(got, host.TailscaleRecord("ssh").ID()))

	// Once they're gone, the leftovers still come from the records.
	h.Config.Tailscale = nil
	rs, err = Resources(h)
	require.NoError(t, err)
	got = ids(rs)
	assert.NotContains(t, got, host.TailscaleRecord("ssh").ID())
	assert.Contains(t, got, "disowned-tailscale")
}

func TestResources_sshdReloadUnit(t *testing.T) {
	tests := []struct {
		osFamily string
		unit     string
	}{
		{archLinux, "sshd"},
		{debian, "ssh"},
	}
	for _, tt := range tests {
		t.Run(
			tt.osFamily,
			func(t *testing.T) {
				h := testHost(tt.osFamily)
				h.Config.AUR.Packages = nil
				rs, err := Resources(h)
				require.NoError(t, err)
				want := host.ResourceList{
					host.ServiceAction{Name: tt.unit, Action: "reload"},
				}
				for _, path := range []string{
					"/etc/ssh/sshd_config.d/05-sensible.conf",
					"/etc/ssh/sshd_config.d/10-sensible.conf",
				} {
					f, ok := find[host.File](rs, "file:"+path)
					require.True(t, ok, path)
					assert.Equal(t, want, f.Notify, path)
				}
				_, ok := find[host.Service](rs, "service:"+tt.unit)
				assert.True(t, ok)
			},
		)
	}
}

func TestResources_pamRSSHDebianArch(t *testing.T) {
	tests := []struct {
		distro, release string
		deb             string
	}{
		{"debian", "trixie", "debian-trixie-arm64-pam-rssh_1.2.2-1_arm64.deb"},
		{"ubuntu", "noble", "ubuntu-24.04-arm-pam-rssh_1.2.2-1_arm64.deb"},
	}
	for _, tt := range tests {
		t.Run(
			tt.distro,
			func(t *testing.T) {
				h := testHost(debian)
				h.Config.AUR.Packages = nil
				h.Facts.Distro, h.Facts.Release, h.Facts.Arch = tt.distro, tt.release, "aarch64"
				rs, err := Resources(h)
				require.NoError(t, err)
				d, ok := find[host.Download](rs, "download:/var/cache/"+tt.deb)
				require.True(t, ok)
				assert.NotEmpty(t, d.SHA256)
				for _, service := range []string{"sudo", "sudo-i"} {
					l, ok := find[host.LineInFile](
						rs,
						"line:/etc/pam.d/"+service+":"+`^\s*auth\s+\S+\s+\S*pam_rssh\.so`,
					)
					require.True(t, ok, service)
					assert.Contains(t, l.Line, "/lib/aarch64-linux-gnu/security/libpam_rssh.so")
				}
			},
		)
	}
}

func TestResources_pamRSSHArchHasNoLoginService(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)
	_, ok := find[host.LineInFile](rs, "line:/etc/pam.d/sudo-i:"+`^\s*auth\s+\S+\s+\S*pam_rssh\.so`)
	assert.False(t, ok)
}

func TestResources_remove(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Users["carol"] = config.UserConfig{Home: "/srv/carol"}
	h.Config.Remove = &config.RemoveConfig{
		Paths: config.Set{"/etc/ssh/sshd_config.d/10-other.conf", "~alice/.cache/old", "~carol/.old", "~root/.old"},
	}

	rs, err := Resources(h)
	require.NoError(t, err)
	assert.Equal(
		t,
		[]string{
			"absent:/etc/ssh/sshd_config.d/10-other.conf",
			"absent:/home/alice/.cache/old",
			"absent:/srv/carol/.old",
			"absent:/root/.old",
		},
		ids(rs)[:4],
	)
}

func TestResources_removeRejectsPaths(t *testing.T) {
	for _, p := range []string{"etc/x", "/", "/etc/../x", "/etc/x/", "~", "~alice", "~alice/", "~/x", "~alice/../bob"} {
		t.Run(
			p,
			func(t *testing.T) {
				h := testHost(archLinux)
				h.Config.Remove = &config.RemoveConfig{
					Paths: config.Set{p},
				}
				_, err := Resources(h)
				assert.ErrorContains(t, err, "remove.paths")
			},
		)
	}
}

func TestResources_leftoversComeFirst(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Leftovers = &config.LeftoversConfig{
		Ignore: config.KeptConfig{
			Paths: config.Set{"/etc/sudoers.d/README"},
		},
		External: config.KeptConfig{
			Packages: config.Set{"tool-*"},
		},
	}

	rs, err := Resources(h)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(rs), 2)
	assert.Equal(
		t,
		[]host.Resource{
			host.KeptLeftovers{
				Paths: []string{"/etc/sudoers.d/README"},
			},
			host.KeptLeftovers{
				Packages: []string{"tool-*"},
				External: true,
			},
		},
		[]host.Resource(rs[:2]),
	)
}

func TestResources_leftoversRejectPatterns(t *testing.T) {
	for _, tt := range []struct {
		config config.LeftoversConfig
		err    string
	}{
		{
			config.LeftoversConfig{
				Ignore: config.KeptConfig{
					Paths: config.Set{"etc/x"},
				},
			},
			"leftovers.ignore.paths",
		},
		{
			config.LeftoversConfig{
				External: config.KeptConfig{
					Paths: config.Set{"/"},
				},
			},
			"leftovers.external.paths",
		},
		{
			config.LeftoversConfig{
				Ignore: config.KeptConfig{
					Paths: config.Set{"/etc/[x"},
				},
			},
			"leftovers.ignore.paths",
		},
		{
			config.LeftoversConfig{
				Ignore: config.KeptConfig{
					Packages: config.Set{"package x"},
				},
			},
			"leftovers.ignore.packages",
		},
		{
			config.LeftoversConfig{
				External: config.KeptConfig{
					Packages: config.Set{""},
				},
			},
			"leftovers.external.packages",
		},
	} {
		t.Run(
			tt.err,
			func(t *testing.T) {
				h := testHost(archLinux)
				h.Config.Leftovers = &tt.config
				_, err := Resources(h)
				assert.ErrorContains(t, err, tt.err)
			},
		)
	}
}

func TestResources_pamRSSHOffRemovesOnlyItsLine(t *testing.T) {
	for _, tt := range []struct {
		osFamily string
		services []string
	}{
		{
			archLinux,
			[]string{"sudo"},
		},
		{
			debian,
			[]string{"sudo", "sudo-i"},
		},
	} {
		t.Run(
			tt.osFamily,
			func(t *testing.T) {
				h := testHost(tt.osFamily)
				h.Config.AUR = nil
				on, err := Resources(h)
				require.NoError(t, err)
				h.Config.PamRSSH = nil
				off, err := Resources(h)
				require.NoError(t, err)

				var removed []string
				for _, r := range off {
					l, ok := r.(host.LineInFile)
					if !ok || !l.Absent {
						continue
					}
					removed = append(removed, strings.TrimPrefix(l.Path, "/etc/pam.d/"))
					added, ok := find[host.LineInFile](on, "line:"+l.Path+":"+`^\s*auth\s+\S+\s+\S*pam_rssh\.so`)
					require.True(t, ok, l.Path)
					assert.Regexp(t, l.Regexp, added.Line)
					assert.NotRegexp(t, l.Regexp, "auth sufficient pam_rssh.so auth_key_file=/etc/other.keys")
				}
				assert.Equal(t, tt.services, removed)
			},
		)
	}
}

func TestAccessFiles(t *testing.T) {
	files := AccessFiles("ssh-ed25519 AAAA key")
	require.Len(t, files, 3)
	assert.Contains(t, files[0].Content, "sensible ALL=(root) "+host.AgentPath+" agent\n")
	assert.Contains(
		t,
		files[1].Content,
		"Match User sensible\n    AuthenticationMethods publickey\n    PubkeyAuthentication yes\n",
	)
	for _, line := range []string{
		"AuthorizedKeysCommand none",
		"AuthorizedPrincipalsCommand none",
		"AuthorizedPrincipalsFile none",
		"TrustedUserCAKeys none",
	} {
		assert.Contains(t, files[1].Content, "    "+line+"\n")
	}
	assert.Contains(
		t,
		files[2].Content,
		`restrict,command="/usr/bin/sudo -k -S -p '' `+host.AgentPath+` agent" ssh-ed25519 AAAA key`+"\n",
	)
	for _, f := range files {
		assert.Equal(t, "root", f.Owner, f.Path)
		assert.Empty(t, f.Notify, f.Path)
	}
}

func TestAccessFiles_authorizesEachKey(t *testing.T) {
	files := AccessFiles("ssh-ed25519 AAAA old", "ssh-ed25519 BBBB new")
	command := `restrict,command="/usr/bin/sudo -k -S -p '' ` + host.AgentPath + ` agent" `
	assert.Contains(t, files[2].Content, command+"ssh-ed25519 AAAA old\n"+command+"ssh-ed25519 BBBB new\n")
}

func TestResources_declaresAccessPackages(t *testing.T) {
	for osFamily, sshd := range map[string]string{debian: "openssh-server", archLinux: "openssh"} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Sudoers = nil
				h.Config.SSHD = nil
				rs, err := Resources(h)
				require.NoError(t, err)
				assert.Contains(t, ids(rs), "package:sudo")
				assert.Contains(t, ids(rs), "package:"+sshd)
			},
		)
	}
}

func TestResources_loginMessagesOnlyHiddenWhenQuiet(t *testing.T) {
	for _, quiet := range []bool{true, false} {
		h := testHost(debian)
		h.Config.AUR = nil
		if !quiet {
			h.Config.QuietLogin = nil
		}
		rs, err := Resources(h)
		require.NoError(t, err)

		hidden := slices.ContainsFunc(
			rs,
			func(r host.Resource) bool {
				_, ok := r.(host.CommentOut)
				return ok
			},
		)
		assert.Equal(t, quiet, hidden)
	}
}

func TestResources_onlyConfiguredUsersAreManaged(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Docker.Users = []string{"alice", "carol", "dave"}
	rs, err := Resources(h)
	require.NoError(t, err)

	var managed, unmanaged []string
	for _, r := range rs {
		if u, ok := r.(host.User); ok {
			if u.Managed {
				managed = append(managed, u.Name)
			} else if !slices.Contains(unmanaged, u.Name) {
				unmanaged = append(unmanaged, u.Name)
			}
		}
	}
	// The AUR build account is sensible's own, so it's marked too.
	assert.Equal(t, []string{aurUser, "alice", "bob"}, managed)
	assert.ElementsMatch(t, []string{"alice", "carol", "dave", SensibleUser}, unmanaged)
}

func TestResources_accountFilesInHome(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Users["git"] = config.UserConfig{Home: "/var/lib/git"}
	h.Config.SSHD.AuthorizedKeys = map[string]config.Set{
		"carol": {"ssh-ed25519 AAAA carol"},
		"git":   {"ssh-ed25519 AAAA git"},
		"root":  {"ssh-ed25519 AAAA root"},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	for name, home := range map[string]string{"carol": "/home/carol", "git": "/var/lib/git", "root": "/root"} {
		id := "file:" + home + "/.ssh/authorized_keys"
		f, ok := find[host.File](rs, id)
		require.True(t, ok, id)
		assert.Equal(t, name, f.Owner, id)
		assert.Empty(t, f.Group, id)
		d, ok := find[host.Dir](rs, "dir:"+home+"/.ssh")
		require.True(t, ok, home)
		assert.Equal(t, name, d.Owner)
		assert.Empty(t, d.Group)
	}
}

func TestResources_userHomeAndShell(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Users["git"] = config.UserConfig{Home: "/var/lib/git", Shell: "/usr/bin/git-shell"}
	rs, err := Resources(h)
	require.NoError(t, err)

	u, ok := find[host.User](rs, "user:git")
	require.True(t, ok)
	assert.Equal(t, "/var/lib/git", u.Home)
	assert.Equal(t, "/usr/bin/git-shell", u.Shell)
}

func TestResources_userErrors(t *testing.T) {
	tests := []struct {
		name string
		user config.UserConfig
		want string
	}{
		{
			"relative home",
			config.UserConfig{Home: "var/lib/git"},
			`users.alice.home must be an absolute path, not "var/lib/git"`,
		},
		{
			"unclean shell",
			config.UserConfig{Shell: "/bin/../bin/sh"},
			"users.alice.shell must be an absolute path",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(debian)
				h.Config.AUR = nil
				h.Config.Users["alice"] = tt.user
				_, err := Resources(h)
				assert.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestResources_hostname(t *testing.T) {
	tests := []struct {
		name       string
		osFamily   string
		configured string
		want       string
		hostsLine  string
	}{
		{
			"defaults to inventory name",
			archLinux,
			"",
			"testhost",
			"",
		},
		{
			"Debian maps the short name too",
			debian,
			"testhost.example.com",
			"testhost.example.com",
			"127.0.1.1\ttesthost.example.com testhost",
		},
		{
			"Debian short name",
			debian,
			"",
			"testhost",
			"127.0.1.1\ttesthost",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(tt.osFamily)
				h.Config.AUR = nil
				h.Config.Hostname.Name = tt.configured
				rs, err := Resources(h)
				require.NoError(t, err)

				f, ok := find[host.File](rs, "file:/etc/hostname")
				require.True(t, ok)
				assert.Equal(t, tt.want+"\n", f.Content)
				c, ok := find[host.Command](rs, "command:set hostname")
				require.True(t, ok)
				assert.Equal(t, tt.want, c.ApplyArgv[len(c.ApplyArgv)-1])

				l, ok := find[host.LineInFile](rs, "line:/etc/hosts:"+`^127\.0\.1\.1\s`)
				assert.Equal(t, tt.hostsLine != "", ok)
				assert.Equal(t, tt.hostsLine, l.Line)
			},
		)
	}
}

func TestResources_locale(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Locale.Generate = []string{"en_GB.UTF-8", "de_DE.ISO-8859-15@euro"}
	rs, err := Resources(h)
	require.NoError(t, err)

	f, ok := find[host.File](rs, "file:/etc/locale.gen")
	require.True(t, ok)
	assert.Equal(t, managedLines([]string{"en_GB.UTF-8 UTF-8", "de_DE.ISO-8859-15@euro ISO-8859-15"}), f.Content)

	c, ok := find[host.Command](rs, "command:generate locales")
	require.True(t, ok)
	assert.Equal(t, []string{"en_GB.utf8", "de_DE.iso885915@euro"}, c.CheckArgv[4:])
}

func TestResources_keyboard(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Keyboard = &config.KeyboardConfig{Layout: "gb", Model: "pc105", Options: "terminate:ctrl_alt_bksp"}
	rs, err := Resources(h)
	require.NoError(t, err)

	c, ok := find[host.Command](rs, "command:set keyboard layout")
	require.True(t, ok)
	assert.Equal(t, []string{"localectl", "set-x11-keymap", "gb", "pc105", "", "terminate:ctrl_alt_bksp"}, c.ApplyArgv)

	h.Config.Keyboard = nil
	rs, err = Resources(h)
	require.NoError(t, err)
	_, ok = find[host.Command](rs, "command:set keyboard layout")
	assert.False(t, ok)
}

func TestResources_keyboardErrors(t *testing.T) {
	tests := []struct {
		name     string
		osFamily string
		keyboard config.KeyboardConfig
		want     string
	}{
		{
			"Debian",
			debian,
			config.KeyboardConfig{Layout: "gb"},
			"only supported on Arch",
		},
		{
			"no layout",
			archLinux,
			config.KeyboardConfig{Model: "pc105"},
			"needs a layout",
		},
		{
			"two layouts",
			archLinux,
			config.KeyboardConfig{Layout: "gb,us"},
			"keyboard.layout",
		},
		{
			"spaced variant",
			archLinux,
			config.KeyboardConfig{Layout: "gb", Variant: "a b"},
			"keyboard.variant",
		},
		{
			"quoted options",
			archLinux,
			config.KeyboardConfig{Layout: "gb", Options: `"caps:escape"`},
			"keyboard.options",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(tt.osFamily)
				h.Config.AUR = nil
				h.Config.Keyboard = &tt.keyboard
				_, err := Resources(h)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.want)
			},
		)
	}
}

func TestKeyboardCheck(t *testing.T) {
	const (
		vconsole = "KEYMAP=uk\nXKBLAYOUT=gb\nXKBMODEL=pc105\nXKBOPTIONS=terminate:ctrl_alt_bksp\n"
		xorg     = `# Written by systemd-localed(8), read by systemd-localed and Xorg. It's
# probably wise not to edit this file manually. Use localectl(1) to
# update this file.
Section "InputClass"
        Identifier "system-keyboard"
        MatchIsKeyboard "on"
        Option "XkbLayout" "gb"
        Option "XkbModel" "pc105"
        Option "XkbOptions" "terminate:ctrl_alt_bksp"
EndSection
`
	)
	want := config.KeyboardConfig{Layout: "gb", Model: "pc105", Options: "terminate:ctrl_alt_bksp"}
	withVariant := want
	withVariant.Variant = "extd"
	tests := []struct {
		name     string
		vconsole string
		xorg     string
		keyboard config.KeyboardConfig
		inSync   bool
	}{
		{
			"set by localectl",
			vconsole,
			xorg,
			want,
			true,
		},
		{
			"quoted",
			"KEYMAP=uk\nXKBLAYOUT=\"gb\"\nXKBMODEL='pc105'\nXKBOPTIONS=\"terminate:ctrl_alt_bksp\"\n",
			xorg,
			want,
			true,
		},
		{
			"other layout",
			vconsole,
			xorg,
			config.KeyboardConfig{Layout: "us", Model: "pc105"},
			false,
		},
		{
			"no options",
			vconsole,
			xorg,
			config.KeyboardConfig{Layout: "gb", Model: "pc105"},
			false,
		},
		{
			"with a variant",
			vconsole,
			xorg,
			withVariant,
			false,
		},
		{
			"console only",
			vconsole,
			"",
			want,
			false,
		},
		{
			"X only",
			"",
			xorg,
			want,
			false,
		},
		{
			"X differs",
			vconsole,
			strings.Replace(xorg, `"gb"`, `"us"`, 1),
			want,
			false,
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(archLinux)
				h.Config.Keyboard = &tt.keyboard
				rs, err := Resources(h)
				require.NoError(t, err)
				c, ok := find[host.Command](rs, "command:set keyboard layout")
				require.True(t, ok)

				dir := t.TempDir()
				argv := slices.Clone(c.CheckArgv)
				for i, content := range []string{tt.vconsole, tt.xorg} {
					p := filepath.Join(dir, strconv.Itoa(i))
					if content != "" {
						require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
					}
					argv[4+i] = p
				}
				err = exec.CommandContext(t.Context(), argv[0], argv[1:]...).Run()
				assert.Equal(t, tt.inSync, err == nil, "check result: %v", err)
			},
		)
	}
}

func TestResources_ntpRestartsOnChange(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)
	restart := host.ResourceList{
		host.ServiceAction{Name: "systemd-timesyncd", Action: "restart"},
	}

	f, ok := find[host.File](rs, "file:"+timesyncdConfDir+"/sensible.conf")
	require.True(t, ok)
	assert.Contains(t, f.Content, "NTP=ntp.example.com\n")
	assert.Equal(t, restart, f.Notify)
	d, ok := find[host.OwnedDir](rs, "owned-dir:"+timesyncdConfDir)
	require.True(t, ok)
	assert.Equal(t, restart, d.Notify)
	require.NotEmpty(t, d.Header)
	assert.True(t, strings.HasPrefix(f.Content, d.Header), "the drop-in would be left for prune")
}

func TestResources_ntpUnsetStillRemovesTheDropIn(t *testing.T) {
	h := testHost(archLinux)
	rs, err := Resources(h)
	require.NoError(t, err)
	set, ok := find[host.OwnedDir](rs, "owned-dir:"+timesyncdConfDir)
	require.True(t, ok)

	h.Config.NTP = nil
	rs, err = Resources(h)
	require.NoError(t, err)
	unset, ok := find[host.OwnedDir](rs, "owned-dir:"+timesyncdConfDir)
	require.True(t, ok)
	assert.Equal(t, set, unset)
}

func TestResources_sudoersCleanUpRemovesOnlyItsOwnFiles(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)

	d, ok := find[host.OwnedDir](rs, "owned-dir:"+sudoersDir)
	require.True(t, ok)
	require.NotEmpty(t, d.Header)
	var files int
	for _, r := range rs {
		if f, ok := r.(host.File); ok && strings.HasPrefix(f.Path, sudoersDir+"/") {
			files++
			assert.True(t, strings.HasPrefix(f.Content, d.Header), "%s would be left for prune", f.Path)
		}
	}
	assert.NotZero(t, files)
}

func TestResources_jobs(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Jobs = map[string]config.JobConfig{
		"report": {
			Command:  []string{"/usr/bin/report", `50% of "$HOME"`, `a\b`},
			Schedule: "*-*-* 04:00",
			User:     "alice",
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	service, ok := find[host.File](rs, "file:/etc/systemd/system/sensible-report.service")
	require.True(t, ok)
	assert.Contains(t, service.Content, "\nExecStart=\"/usr/bin/report\" \"50%% of \\\"$$HOME\\\"\" \"a\\\\b\"\n")
	assert.Contains(t, service.Content, "\nUser=alice\n")
	timer, ok := find[host.File](rs, "file:/etc/systemd/system/sensible-report.timer")
	require.True(t, ok)
	assert.Contains(t, timer.Content, "\nOnCalendar=*-*-* 04:00\n")
	assert.Equal(t, []string{"systemd-analyze", "calendar", "*-*-* 04:00"}, timer.Validate)
	reload, ok := find[host.Command](rs, "command:reload systemd units")
	require.True(t, ok)
	assert.Equal(t, []string{service.ID(), timer.ID()}, reload.Watch)
}

func TestResources_firewall(t *testing.T) {
	tests := []struct {
		name    string
		allow   []string
		wantTCP string
		wantUDP string
	}{
		{
			name: "nothing allowed",
		},
		{
			name:    "ports in order, once each",
			allow:   []string{"443/tcp", "80/tcp", "60000-61000/udp", "53/udp", "53/tcp", "80/tcp"},
			wantTCP: "{ 53, 80, 443 }",
			wantUDP: "{ 53, 60000-61000 }",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				h := testHost(archLinux)
				h.Config.Firewall = &config.FirewallConfig{Allow: tt.allow}
				rs, err := Resources(h)
				require.NoError(t, err)

				rules, ok := find[host.File](rs, "file:"+firewallRules)
				require.True(t, ok)
				for proto, want := range map[string]string{"tcp": tt.wantTCP, "udp": tt.wantUDP} {
					input := "\t\t" + proto + " dport "
					published := "\t\tmeta l4proto " + proto + " ct original proto-dst "
					if want == "" {
						assert.NotContains(t, rules.Content, input)
						assert.NotContains(t, rules.Content, published)
					} else {
						assert.Contains(t, rules.Content, input+want+" accept\n")
						assert.Contains(t, rules.Content, published+want+" accept\n")
					}
				}
				assert.Equal(
					t,
					2,
					strings.Count(rules.Content, "\t\tiifname \"tailscale0\" accept\n"),
					"Tailscale is trusted for the host and published ports",
				)
				assert.Less(
					t,
					strings.Index(rules.Content, "\t\tiif lo accept\n"),
					strings.Index(rules.Content, "\t\tct state invalid drop\n"),
					"loopback is accepted even when conntrack marks it invalid",
				)
				assert.Equal(
					t,
					host.ResourceList{
						host.ServiceAction{Name: firewallUnit, Action: "reload"},
					},
					rules.Notify,
				)
				checkRuleset(t, rules)

				got := ids(rs)
				unit := "file:" + host.UnitsDir + "/" + firewallUnit
				for _, id := range []string{"package:nftables", unit, "service:" + firewallUnit} {
					assert.Contains(t, got, id)
				}
				assert.Less(t, slices.Index(got, unit), slices.Index(got, "systemd-units:sensible-"))
				assert.NotContains(t, got, "absent:"+firewallRules)
			},
		)
	}
}

// checkRuleset has nft check the ruleset in a network namespace of its own,
// where it's allowed to, if this machine can make one.
func checkRuleset(t *testing.T, rules host.File) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Log("nft isn't installed, so the ruleset isn't checked")
		return
	}
	file := filepath.Join(t.TempDir(), "rules.nft")
	require.NoError(t, os.WriteFile(file, []byte(rules.Content), 0o600))
	argv := slices.Clone(rules.Validate)
	argv[slices.Index(argv, "%s")] = file
	out, err := exec.CommandContext(t.Context(), "unshare", append([]string{"-rn"}, argv...)...).CombinedOutput()
	if err != nil && strings.HasPrefix(string(out), "unshare:") {
		t.Logf("the ruleset isn't checked: %s", out)
		return
	}
	assert.NoError(t, err, string(out))
}

func TestResources_firewallOff(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)

	got := ids(rs)
	assert.Contains(t, got, "absent:"+firewallRules)
	assert.NotContains(t, got, "file:"+host.UnitsDir+"/"+firewallUnit)
}

func TestResources_firewallErrors(t *testing.T) {
	for _, allow := range []string{"443", "443/sctp", "0/tcp", "65536/udp", "2-1/tcp", "http/tcp", "1-/udp"} {
		t.Run(
			allow,
			func(t *testing.T) {
				h := testHost(archLinux)
				h.Config.Firewall = &config.FirewallConfig{
					Allow: []string{allow},
				}
				_, err := Resources(h)
				assert.ErrorContains(t, err, "firewall.allow")
			},
		)
	}
}

func TestResources_noJobsStillCleansUp(t *testing.T) {
	h := testHost(archLinux)
	h.Config.Jobs = nil
	rs, err := Resources(h)
	require.NoError(t, err)

	assert.NotContains(t, ids(rs), "command:reload systemd units")
	assert.Contains(t, ids(rs), "systemd-units:sensible-")
}

func TestResources_dockerDaemon(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Docker.Daemon = map[string]any{
					"log-driver": "local",
					"log-opts":   map[string]any{"max-size": "10m"},
					"dns":        []any{"192.0.2.1"},
					"ipv6":       true,
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				file, ok := find[host.File](rs, "file:/etc/docker/daemon.json")
				require.True(t, ok)
				assert.JSONEq(
					t,
					`{"log-driver": "local", "log-opts": {"max-size": "10m"}, "dns": ["192.0.2.1"], "ipv6": true}`,
					file.Content,
				)
				restart, ok := find[host.Command](rs, "command:restart docker")
				require.True(t, ok)
				assert.Equal(t, []string{file.ID()}, restart.Watch)

				got := ids(rs)
				install := map[string]string{archLinux: "package:docker", debian: "package:docker-ce"}[osFamily]
				assert.Less(t, slices.Index(got, install), slices.Index(got, file.ID()), "dockerd validates the file")
				assert.Less(t, slices.Index(got, file.ID()), slices.Index(got, restart.ID()))
				assert.Less(t, slices.Index(got, restart.ID()), slices.Index(got, "docker-network:web"))
				assert.Less(t, slices.Index(got, restart.ID()), slices.Index(got, "compose:/srv/compose/web"))
			},
		)
	}
}

func TestResources_dockerDaemonUnset(t *testing.T) {
	rs, err := Resources(testHost(archLinux))
	require.NoError(t, err)
	assert.NotContains(t, ids(rs), "file:/etc/docker/daemon.json")
	assert.NotContains(t, ids(rs), "command:restart docker")
}

func TestResources_dockerRegistries(t *testing.T) {
	h := testHost(archLinux)
	rs, err := Resources(h)
	require.NoError(t, err)
	_, ok := find[host.File](rs, "file:/root/.docker/config.json")
	assert.False(t, ok, "root's client config is left alone without registries")

	h.Config.Docker.Auths = map[string]string{"b.example.com": "Yjpi", "a.example.com": "YTph"}
	rs, err = Resources(h)
	require.NoError(t, err)
	got := ids(rs)
	f, ok := find[host.File](rs, "file:/root/.docker/config.json")
	require.True(t, ok)
	assert.Equal(
		t,
		host.File{
			Path: "/root/.docker/config.json",
			Content: "{\n\t\"auths\": {\n" +
				"\t\t\"a.example.com\": {\n\t\t\t\"auth\": \"YTph\"\n\t\t},\n" +
				"\t\t\"b.example.com\": {\n\t\t\t\"auth\": \"Yjpi\"\n\t\t}\n" +
				"\t}\n}\n",
			Owner:  "root",
			Group:  "root",
			Mode:   0o600,
			Hidden: true,
		},
		f,
	)
	assert.Less(t, indexAfter(got, "dir:/root/.docker", -1), indexAfter(got, "file:/root/.docker/config.json", -1))
	assert.Less(
		t,
		indexAfter(got, "file:/root/.docker/config.json", -1),
		indexAfter(got, "compose:/srv/compose/web", -1),
	)
}

func TestResources_certs(t *testing.T) {
	h := testHost(archLinux)
	dir := "/opt/app/certs"
	h.Config.IssuedCerts = []config.Cert{
		{Name: "app", Dir: dir, Owner: "alice", Group: "users", CACert: "ca\n", Cert: "cert\n", Key: "key\n"},
	}
	h.Config.Stacks = []config.Stack{
		{
			Name:      "web",
			CertPaths: []string{dir + "/tls.key"},
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	index := func(id string) int {
		return slices.IndexFunc(rs, func(r host.Resource) bool { return r.ID() == id })
	}
	key, ok := find[host.File](rs, "file:"+dir+"/tls.key")
	require.True(t, ok)
	assert.Equal(t, "key\n", key.Content)
	assert.Equal(t, 0o600, int(key.Mode))
	assert.Equal(t, "alice", key.Owner)
	assert.True(t, key.Hidden)

	// The record comes first so a failed run can't leave an untracked key,
	// and clean-up comes after the stacks that may have been mounting it.
	record := index("cert-record:app")
	assert.Less(t, record, index("file:"+dir+"/tls.key"))
	assert.Less(t, index("file:"+dir+"/tls.key"), index("compose:/srv/compose/web"))
	assert.Less(t, index("compose:/srv/compose/web"), index("cert-records"))

	stack, ok := find[host.ComposeStack](rs, "compose:/srv/compose/web")
	require.True(t, ok)
	assert.Contains(t, stack.Watch, "file:"+dir+"/tls.key")
}

func TestResources_certsNotifyTheirUnits(t *testing.T) {
	h := testHost(archLinux)
	h.Config.IssuedCerts = []config.Cert{
		{
			Name:    "db",
			Dir:     "/etc/postgresql/tls",
			Reload:  []string{"nginx"},
			Restart: []string{"postgresql"},
		},
		{
			Name: "other",
			Dir:  "/srv/certs/other",
		},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	want := host.ResourceList{
		host.ServiceAction{Name: "nginx", Action: "reload"},
		host.ServiceAction{Name: "postgresql", Action: "restart"},
	}
	for _, file := range []string{config.CACertFile, config.CertFile, config.KeyFile} {
		f, ok := find[host.File](rs, "file:/etc/postgresql/tls/"+file)
		require.True(t, ok)
		assert.Equal(t, want, f.Notify, file)

		other, ok := find[host.File](rs, "file:/srv/certs/other/"+file)
		require.True(t, ok)
		assert.Empty(t, other.Notify, file)
	}
}

func TestResources_certsCleanUpWithoutCerts(t *testing.T) {
	rs, err := Resources(Host{
		Name:  "testhost",
		Facts: host.Facts{OSFamily: archLinux},
	})
	require.NoError(t, err)
	assert.True(t, slices.ContainsFunc(rs, func(r host.Resource) bool { return r.ID() == "cert-records" }))
}

func TestResources_disownedMatchWhatFeaturesWrite(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				if osFamily == debian {
					h.Config.AUR.Packages = nil
				}
				h.Config.Docker.Daemon = map[string]any{"log-driver": "local"}
				h.Config.Docker.Auths = map[string]string{"registry.example.com": "YTph"}
				h.Config.SSHD.AuthorizedKeys["root"] = config.Set{"ssh-ed25519 AAAA root"}
				h.Config.Users["git"] = config.UserConfig{Home: "/var/lib/git"}
				h.Config.SSHD.AuthorizedKeys["git"] = config.Set{"ssh-ed25519 AAAA git"}
				h.Config.SSHKnownHosts = true
				rs, err := Resources(h)
				require.NoError(t, err)

				disowned := trailingDisowned(t, rs)
				require.NotEmpty(t, disowned)
				zsh, ok := find[host.Disowned](rs, "disowned:zsh")
				require.True(t, ok)
				assert.Contains(t, zsh.Paths, "/var/lib/git/.zshrc")
				for _, d := range disowned {
					if d.Name == "zsh" {
						// Left by the zsh module sensible had, so nothing writes them.
						continue
					}
					for _, pattern := range d.Paths {
						assertWritten(t, rs, d, pattern)
					}
				}
				_, ok = find[host.DisownedPackages](rs, "disowned-packages")
				assert.True(t, ok)
			},
		)
	}
}

func TestResources_recordsOnlyPackagesSafeToPrune(t *testing.T) {
	for osFamily, docker := range map[string]string{archLinux: "docker", debian: "docker-ce"} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				if osFamily == debian {
					h.Config.AUR.Packages = nil
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				recorded := map[string]bool{}
				for _, r := range rs {
					switch r := r.(type) {
					case host.Package:
						if r.Record {
							recorded[r.Name] = true
						}
					case host.AURPackage:
						if r.Record {
							recorded[r.Name] = true
						}
					default:
					}
				}
				wanted := append([]string{docker, pamRSSHPackage(h)}, h.Config.Packages.Install...)
				wanted = append(wanted, h.Config.AUR.Packages...)
				for _, name := range wanted {
					assert.True(t, recorded[name], "%s isn't recorded", name)
				}
				for _, name := range []string{"git", "base-devel", "sudo", "zsh", "tailscale"} {
					assert.False(t, recorded[name], "%s is recorded, but other things may rely on it", name)
				}
			},
		)
	}
}

// trailingDisowned returns the Disowned resources, requiring them,
// DisownedPackages, UnneededPackages, DisownedAptSources, DisownedPacmanRepos,
// DisownedTailscale, DisownedXfconf and DisownedDconf to come after every
// other resource.
func trailingDisowned(t *testing.T, rs host.ResourceList) []host.Disowned {
	t.Helper()
	var disowned []host.Disowned
	trailing := false
	for _, r := range rs {
		switch d := r.(type) {
		case host.Disowned:
			disowned = append(disowned, d)
			trailing = true
		case host.DisownedPackages, host.UnneededPackages, host.DisownedAptSources, host.DisownedPacmanRepos,
			host.DisownedTailscale, host.DisownedXfconf, host.DisownedDconf:
			trailing = true
		default:
			require.False(t, trailing, "%s comes after a disowned resource", r.ID())
		}
	}
	return disowned
}

// assertWritten checks that a feature writes something matching pattern,
// and that what it writes passes d's filters, or it would go unreported once
// the feature's turned off.
func assertWritten(t *testing.T, rs host.ResourceList, d host.Disowned, pattern string) {
	t.Helper()
	written := 0
	for _, r := range rs {
		p, ok := declaredPath(r)
		if match, _ := filepath.Match(pattern, p); !ok || !match {
			continue
		}
		written++
		if f, ok := r.(host.File); ok && d.Header != "" {
			assert.True(t, strings.HasPrefix(f.Content, d.Header), "%s doesn't start with %q", p, d.Header)
		}
		if f, ok := r.(host.File); ok && d.Records != "" {
			assert.Contains(t, rs, host.WrittenRecordIn(d.Records, f), "%s isn't recorded", p)
		}
		if l, ok := r.(host.Symlink); ok && d.Target != "" {
			assert.Equal(t, d.Target, l.Target)
		}
		if g, ok := r.(host.GitCheckout); ok && d.Records != "" {
			assert.True(t, d.Checkouts, "%s is a checkout", p)
			assert.Contains(t, rs, host.CheckoutRecordIn(d.Records, g.Path), "%s isn't recorded", p)
		}
		if l, ok := r.(host.Symlink); ok && d.Records != "" {
			assert.Contains(t, rs, host.SymlinkRecordIn(d.Records, l.Path, l.Target), "%s isn't recorded", p)
		}
	}
	assert.NotZero(t, written, "nothing writes %s", pattern)
}

func declaredPath(r host.Resource) (string, bool) {
	switch r := r.(type) {
	case host.File:
		return r.Path, true
	case host.Symlink:
		return r.Path, true
	case host.GitCheckout:
		return r.Path, true
	case host.Download:
		return r.Path, true
	default:
		return "", false
	}
}

func TestResources_disownedReloadsSSHD(t *testing.T) {
	for osFamily, unit := range map[string]string{archLinux: "sshd", debian: "ssh"} {
		h := testHost(osFamily)
		h.Config.AUR.Packages = nil
		rs, err := Resources(h)
		require.NoError(t, err)

		d, ok := find[host.Disowned](rs, "disowned:sshd")
		require.True(t, ok)
		assert.Equal(
			t,
			host.ResourceList{
				host.ServiceAction{Name: unit, Action: "reload"},
				sshdSocketRestart(h),
			},
			d.Notify,
		)
	}
}

func TestResources_sshdListenSettingsRestartSocket(t *testing.T) {
	for osFamily, unit := range map[string]string{archLinux: "sshd", debian: "ssh"} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR.Packages = nil
				h.Config.SSHD.Settings = map[string]config.SSHDSetting{
					"MaxAuthTries":  {"3"},
					"Port":          {"22", "2222"},
					"listenaddress": {"192.0.2.1"},
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				settings, ok := find[host.File](rs, "file:"+sshdDropIn)
				require.True(t, ok)
				assert.Equal(t, managedLines([]string{"MaxAuthTries 3"}), settings.Content)
				assert.Equal(
					t,
					host.ResourceList{
						host.ServiceAction{Name: unit, Action: "reload"},
					},
					settings.Notify,
				)

				listen, ok := find[host.File](rs, "file:"+sshdListenDropIn)
				require.True(t, ok)
				assert.Equal(
					t,
					managedLines([]string{"Port 22", "Port 2222", "listenaddress 192.0.2.1"}),
					listen.Content,
				)
				require.Len(t, listen.Notify, 2)
				assert.Equal(t, host.ServiceAction{Name: unit, Action: "reload"}, listen.Notify[0])
				restart, ok := listen.Notify[1].(host.Command)
				require.True(t, ok)
				assert.Contains(t, restart.ApplyArgv[len(restart.ApplyArgv)-1], "systemctl restart "+unit+".socket")
			},
		)
	}
}

func TestResources_sshdSettingLists(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.SSHD.Settings = map[string]config.SSHDSetting{
		"AcceptEnv":    {"LANG", "LC_*"},
		"MaxAuthTries": {"3"},
	}
	rs, err := Resources(h)
	require.NoError(t, err)
	settings, ok := find[host.File](rs, "file:"+sshdDropIn)
	require.True(t, ok)
	assert.Equal(t, managedLines([]string{"AcceptEnv LANG", "AcceptEnv LC_*", "MaxAuthTries 3"}), settings.Content)

	h.Config.SSHD.Settings = map[string]config.SSHDSetting{
		"maxauthtries": {"3", "4"},
	}
	_, err = Resources(h)
	require.ErrorContains(t, err, "sshd.settings.maxauthtries takes one value")

	// sshd combines every line of an access list.
	h.Config.SSHD.Settings = map[string]config.SSHDSetting{
		"AllowUsers": {"chris", "sensible"},
	}
	_, err = Resources(h)
	require.NoError(t, err)
	h.Config.SSHD.Settings = map[string]config.SSHDSetting{
		"AllowUsers": {"chris", "root"},
	}
	_, err = Resources(h)
	require.ErrorContains(t, err, "sshd.settings.AllowUsers must admit sensible")
	h.Config.SSHD.Settings = map[string]config.SSHDSetting{
		"DenyUsers": {"root", "sensible"},
	}
	_, err = Resources(h)
	assert.ErrorContains(t, err, "sshd.settings.DenyUsers must not match sensible")
}

func TestResources_sshdAccessListsAdmitSensible(t *testing.T) {
	tests := []struct {
		key, value string
		err        string
	}{
		{key: "AllowUsers", value: "chris", err: "sshd.settings.AllowUsers must admit sensible"},
		{key: "allowusers", value: "chris sensible"},
		{key: "AllowUsers", value: "chris sensible@192.0.2.1"},
		{key: "AllowUsers", value: "*"},
		{key: "AllowUsers", value: "sens?ble"},
		{key: "AllowUsers", value: "sens*x", err: "must admit sensible"},
		{key: "AllowGroups", value: "wheel", err: "sshd.settings.AllowGroups must admit sensible"},
		{key: "AllowGroups", value: "wheel sensible"},
		{key: "DenyUsers", value: "root"},
		{key: "DenyUsers", value: "root sensible@*", err: "sshd.settings.DenyUsers must not match sensible"},
		{key: "denyusers", value: "s*", err: "must not match sensible"},
		{key: "DenyGroups", value: "sensible", err: "sshd.settings.DenyGroups must not match sensible"},
		{key: "DenyGroups", value: "sensiblex"},
	}
	for _, tt := range tests {
		t.Run(
			tt.key+" "+tt.value,
			func(t *testing.T) {
				h := testHost(debian)
				h.Config.AUR = nil
				h.Config.SSHD.Settings = map[string]config.SSHDSetting{
					tt.key: {tt.value},
				}
				_, err := Resources(h)
				if tt.err == "" {
					assert.NoError(t, err)
				} else {
					assert.ErrorContains(t, err, tt.err)
				}
			},
		)
	}
}

func TestParuInstallScript_disablesDebugPackage(t *testing.T) {
	bin, tmp := t.TempDir(), t.TempDir()
	out := filepath.Join(t.TempDir(), "debug")
	fakes := map[string]string{
		"runuser": "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
		"git":     "#!/bin/sh\nfor a; do dir=$a; done\nmkdir -p \"$dir\"\n",
		// Reads its user config after a system config that enables debug
		// packages, and records the last word on them.
		"makepkg": "#!/bin/bash\nOPTIONS=(strip debug lto)\n" +
			"source \"${XDG_CONFIG_HOME:-$HOME/.config}/pacman/makepkg.conf\"\n" +
			"for o in \"${OPTIONS[@]}\"; do case $o in debug|'!debug') last=$o;; esac; done\n" +
			"echo \"$last\" >\"$OUT\"\n",
	}
	for name, script := range fakes {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755))
	}

	cmd := exec.CommandContext(t.Context(), "sh", "-c", paruInstallScript)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TMPDIR="+tmp, "OUT="+out)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))

	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "!debug\n", string(got))
	entries, err := os.ReadDir(tmp)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestResources_files(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Files = []config.FileConfig{
					{
						Path:  "/etc/systemd/zram-generator.conf",
						Owner: "root", Group: "root", Mode: 0o644,
						Data:   "[zram0]\n",
						Hidden: true,
					},
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				f, ok := find[host.File](rs, "file:/etc/systemd/zram-generator.conf")
				require.True(t, ok)
				assert.Equal(
					t,
					host.File{
						Path:    "/etc/systemd/zram-generator.conf",
						Content: "[zram0]\n",
						Owner:   "root",
						Group:   "root",
						Mode:    0o644,
						Hidden:  true,
					},
					f,
				)
				d, ok := find[host.Disowned](rs, "disowned:files")
				require.True(t, ok)
				record := host.WrittenRecordIn(d.Records, f)
				assert.Contains(t, rs, record)
				_, ok = find[host.Dir](rs, "dir:"+filepath.Dir(record.Path))
				assert.True(t, ok, "the records' directory isn't created")
			},
		)
	}
}

func TestResources_filesSymlinks(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Files = []config.FileConfig{
					{Path: "/etc/resolv.conf", Symlink: "/run/systemd/resolve/stub-resolv.conf"},
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				l, ok := find[host.Symlink](rs, "symlink:/etc/resolv.conf")
				require.True(t, ok)
				assert.Equal(
					t,
					host.Symlink{
						Path:    "/etc/resolv.conf",
						Target:  "/run/systemd/resolve/stub-resolv.conf",
						Replace: true,
					},
					l,
				)
				d, ok := find[host.Disowned](rs, "disowned:files")
				require.True(t, ok)
				assert.Contains(t, rs, host.SymlinkRecordIn(d.Records, l.Path, l.Target))
			},
		)
	}
}

func TestResources_filesNotifyTheirUnits(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Files = []config.FileConfig{
					{
						Path:    "/etc/resolv.conf",
						Symlink: "/run/systemd/resolve/stub-resolv.conf",
						Restart: config.Set{"tailscaled.service"},
					},
					{
						Path:    "/etc/app.conf",
						Data:    "x\n",
						Reload:  config.Set{"nginx.service", "app.service"},
						Restart: config.Set{"app.service"},
					},
					{
						Path: "/etc/other.conf",
						Data: "y\n",
					},
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				l, ok := find[host.Symlink](rs, "symlink:/etc/resolv.conf")
				require.True(t, ok)
				assert.Equal(
					t,
					host.ResourceList{
						host.ServiceAction{Name: "tailscaled.service", Action: "restart"},
					},
					l.Notify,
				)
				f, ok := find[host.File](rs, "file:/etc/app.conf")
				require.True(t, ok)
				assert.Equal(
					t,
					host.ResourceList{
						host.ServiceAction{Name: "nginx.service", Action: "reload"},
						host.ServiceAction{Name: "app.service", Action: "restart"},
					},
					f.Notify,
				)
				other, ok := find[host.File](rs, "file:/etc/other.conf")
				require.True(t, ok)
				assert.Empty(t, other.Notify)
			},
		)
	}
}

func TestResources_symlinkAlsoWrittenByAFeature(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Files = []config.FileConfig{
		{Path: "/etc/localtime", Symlink: "/usr/share/zoneinfo/UTC"},
	}

	_, err := Resources(h)

	assert.ErrorContains(t, err, "/etc/localtime is written twice")
}

func TestResources_filesAcceptingRemoteChangesKnowTheirRecord(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Files = []config.FileConfig{
					{Path: "/etc/app.conf", Data: "a\n", AcceptRemote: true},
					{Path: "/etc/other.conf", Data: "b\n"},
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				app, ok := find[host.File](rs, "file:/etc/app.conf")
				require.True(t, ok)
				d, ok := find[host.Disowned](rs, "disowned:files")
				require.True(t, ok)
				record := host.WrittenRecordIn(d.Records, app)
				assert.Equal(t, record.Path, app.Record)
				assert.Contains(t, rs, record)
				other, ok := find[host.File](rs, "file:/etc/other.conf")
				require.True(t, ok)
				assert.Empty(t, other.Record)
			},
		)
	}
}

func TestResources_fileAlsoWrittenByAFeature(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Files = []config.FileConfig{
		{Path: "/etc/hostname", Data: "other\n"},
	}

	_, err := Resources(h)

	assert.ErrorContains(t, err, "/etc/hostname is written twice")
}

func TestResources_filesCreateTheirDirectories(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Files = []config.FileConfig{
		{Path: "/etc/foo.d/a.conf", Data: "a\n"},
		{Path: "/etc/foo.d/b.conf", Data: "b\n"},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	all := ids(rs)
	dir := slices.Index(all, "dir:/etc/foo.d")
	require.GreaterOrEqual(t, dir, 0)
	assert.Len(
		t,
		slices.DeleteFunc(slices.Clone(all), func(id string) bool { return id != "dir:/etc/foo.d" }),
		1,
		"the directory is declared more than once",
	)
	assert.Greater(t, slices.Index(all, "file:/etc/foo.d/a.conf"), dir)
	d, _ := find[host.Dir](rs, "dir:/etc/foo.d")
	assert.Equal(t, host.Dir{Path: "/etc/foo.d"}, d)
}

func TestResources_directories(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				data := config.DirectoryConfig{Path: "/srv/app/data", Owner: "alice", Group: "users", Mode: 0o770}
				h.Config.Directories = []config.DirectoryConfig{
					data,
					{Path: "/srv/app", Owner: "root", Group: "root", Mode: 0o755},
					data,
				}
				h.Config.Files = []config.FileConfig{
					{Path: "/srv/app/data/a.conf", Data: "a\n"},
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				all := ids(rs)
				parent := slices.Index(all, "dir:/srv/app")
				child := slices.Index(all, "dir:/srv/app/data")
				require.GreaterOrEqual(t, parent, 0)
				assert.Greater(t, child, parent, "a directory comes after its parent")
				assert.Greater(t, slices.Index(all, "file:/srv/app/data/a.conf"), child)
				var declared []host.Dir
				for _, r := range rs {
					if d, ok := r.(host.Dir); ok && d.Path == data.Path {
						declared = append(declared, d)
					}
				}
				assert.Equal(
					t,
					[]host.Dir{
						{Path: data.Path, Owner: "alice", Group: "users", Mode: 0o770},
					},
					declared,
				)

				d, ok := find[host.Disowned](rs, "disowned:directories")
				require.True(t, ok)
				assert.True(t, d.Dirs)
				assert.Greater(t, slices.Index(all, d.ID()), slices.Index(all, "disowned:files"))
				record := host.DirRecordIn(d.Records, data.Path)
				assert.Contains(t, rs, record)
				_, ok = find[host.Dir](rs, "dir:"+filepath.Dir(record.Path))
				assert.True(t, ok, "the records' directory isn't created")
			},
		)
	}
}

func TestResources_directoryAlsoMadeByAFeature(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Directories = []config.DirectoryConfig{
		{Path: host.WrittenDir, Owner: "root", Group: "root", Mode: 0o755},
	}

	_, err := Resources(h)

	assert.ErrorContains(t, err, "directory "+host.WrittenDir+" is given different ownership or modes")
}

func TestResources_services(t *testing.T) {
	for _, osFamily := range []string{archLinux, debian} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR = nil
				h.Config.Services = map[string]config.ServiceState{
					"bluetooth.service":   config.ServiceEnabled,
					"fwupd-refresh.timer": config.ServiceDisabled,
					"smartd.service":      config.ServiceMasked,
				}
				rs, err := Resources(h)
				require.NoError(t, err)

				for _, want := range []host.Service{
					{Name: "bluetooth.service", Enabled: true},
					{Name: "fwupd-refresh.timer"},
					{Name: "smartd.service", Masked: true},
				} {
					got, ok := find[host.Service](rs, want.ID())
					require.True(t, ok, want.Name)
					assert.Equal(t, want, got)
				}
			},
		)
	}
}

func TestResources_userServices(t *testing.T) {
	h := testHost(archLinux)
	h.Config.AUR = nil
	h.Config.UserServices = map[string]map[string]config.ServiceState{
		"alice": {"bp-sync.service": config.ServiceEnabled, "tracker.service": config.ServiceMasked},
		"bob":   {"bp-sync.service": config.ServiceDisabled},
	}
	rs, err := Resources(h)
	require.NoError(t, err)

	for _, want := range []host.UserService{
		{User: "alice", Name: "bp-sync.service", Enabled: true},
		{User: "alice", Name: "tracker.service", Masked: true},
		{User: "bob", Name: "bp-sync.service"},
	} {
		got, ok := find[host.UserService](rs, want.ID())
		require.True(t, ok, want.ID())
		assert.Equal(t, want, got)
	}
}

func TestResources_serviceAlsoRunByAFeature(t *testing.T) {
	h := testHost(debian)
	h.Config.AUR = nil
	h.Config.Services = map[string]config.ServiceState{"systemd-timesyncd": config.ServiceMasked}

	_, err := Resources(h)

	assert.ErrorContains(t, err, "service systemd-timesyncd is given two different states")
}

func TestResources_xfconf(t *testing.T) {
	h := testHost(archLinux)
	prop := config.XfconfConfig{
		User:     "alice",
		Channel:  "xfce4-keyboard-shortcuts",
		Property: "/commands/custom/Super_L",
		Type:     "string",
		Value:    config.XfconfValue{Value: "/usr/bin/glauncher"},
	}
	h.Config.Xfconf = []config.XfconfConfig{
		prop,
		{
			User:     "alice",
			Channel:  "xfwm4",
			Property: "/general/count",
			Type:     "int",
			Value:    config.XfconfValue{Value: "04"},
		},
		{
			User:     "alice",
			Channel:  "xfce4-panel",
			Property: "/panels",
			Type:     "int",
			Value: config.XfconfValue{
				Array: true,
				Items: []string{"02", "1"},
			},
		},
		prop,
	}

	rs, err := Resources(h)
	require.NoError(t, err)
	got := ids(rs)
	want := host.XfconfProperty{
		User:     "alice",
		Channel:  "xfwm4",
		Property: "/general/count",
		Type:     "int",
		Value:    "4",
	}
	r, ok := find[host.XfconfProperty](rs, want.ID())
	require.True(t, ok)
	assert.Equal(t, want, r)
	panels, ok := find[host.XfconfProperty](rs, "xfconf:alice:xfce4-panel/panels")
	require.True(t, ok)
	assert.True(t, panels.Array)
	assert.Equal(t, []string{"2", "1"}, panels.Items)
	record := host.XfconfRecord("alice", "xfce4-keyboard-shortcuts", "/commands/custom/Super_L").ID()
	assert.Less(t, slices.Index(got, "dir:"+host.XfconfRecords), slices.Index(got, record))
	assert.Less(
		t,
		slices.Index(got, "user:alice"),
		slices.Index(got, "xfconf:alice:xfce4-keyboard-shortcuts/commands/custom/Super_L"),
	)
	assert.Contains(t, got, "disowned-xfconf")
}

func TestResources_xfconfErrors(t *testing.T) {
	valid := config.XfconfConfig{
		User:     "alice",
		Channel:  "xfwm4",
		Property: "/general/count",
		Type:     "int",
		Value:    config.XfconfValue{Value: "4"},
	}
	tests := map[string]func(c *config.XfconfConfig){
		"missing user":     func(c *config.XfconfConfig) { c.User = "" },
		"bad channel":      func(c *config.XfconfConfig) { c.Channel = "a/b" },
		"relative":         func(c *config.XfconfConfig) { c.Property = "general/count" },
		"empty component":  func(c *config.XfconfConfig) { c.Property = "/general//count" },
		"unknown type":     func(c *config.XfconfConfig) { c.Type = "array" },
		"value not a type": func(c *config.XfconfConfig) { c.Value.Value = "four" },
		"item not a type": func(c *config.XfconfConfig) {
			c.Value = config.XfconfValue{
				Array: true,
				Items: []string{"4", "four"},
			}
		},
	}
	for name, mutate := range tests {
		t.Run(
			name,
			func(t *testing.T) {
				h := testHost(archLinux)
				c := valid
				mutate(&c)
				h.Config.Xfconf = []config.XfconfConfig{c}
				_, err := Resources(h)
				assert.ErrorContains(t, err, "xfconf[0]")
			},
		)
	}

	h := testHost(archLinux)
	other := valid
	other.Value = config.XfconfValue{
		Array: true,
		Items: []string{"4"},
	}
	h.Config.Xfconf = []config.XfconfConfig{valid, other}
	_, err := Resources(h)
	assert.ErrorContains(t, err, "set twice")
}

func TestResources_dconf(t *testing.T) {
	for osFamily, packages := range map[string][]string{
		archLinux: {"dconf", "dbus"},
		debian:    {"dconf-cli", "dconf-service"},
	} {
		t.Run(
			osFamily,
			func(t *testing.T) {
				h := testHost(osFamily)
				h.Config.AUR.Packages = nil
				h.Config.Dconf = []config.DconfConfig{
					{User: "alice", Key: "/org/gnome/desktop/interface/color-scheme", Value: "'prefer-dark'"},
					// The same value, written differently.
					{User: "alice", Key: "/org/gnome/desktop/interface/color-scheme", Value: `"prefer-dark"`},
				}
				rs, err := Resources(h)
				require.NoError(t, err)
				got := ids(rs)
				want := host.DconfKey{
					User:  "alice",
					Key:   "/org/gnome/desktop/interface/color-scheme",
					Value: "'prefer-dark'",
				}
				r, ok := find[host.DconfKey](rs, want.ID())
				require.True(t, ok)
				assert.Equal(t, want, r)
				record := host.DconfRecord("alice", want.Key).ID()
				assert.Less(t, slices.Index(got, "dir:"+host.DconfRecords), slices.Index(got, record))
				assert.Less(t, slices.Index(got, "user:alice"), slices.Index(got, want.ID()))
				for _, p := range packages {
					i := slices.Index(got, host.Package{Name: p}.ID())
					assert.GreaterOrEqual(t, i, 0, p)
					assert.Less(t, i, slices.Index(got, want.ID()), p)
				}
				assert.Contains(t, got, "disowned-dconf")
			},
		)
	}
}

func TestResources_dconfErrors(t *testing.T) {
	valid := config.DconfConfig{User: "alice", Key: "/org/gnome/desktop/interface/color-scheme", Value: "'default'"}
	tests := map[string]func(c *config.DconfConfig){
		"missing user":        func(c *config.DconfConfig) { c.User = "" },
		"missing value":       func(c *config.DconfConfig) { c.Value = "" },
		"relative":            func(c *config.DconfConfig) { c.Key = "org/gnome/color-scheme" },
		"dir":                 func(c *config.DconfConfig) { c.Key = "/org/gnome/" },
		"empty component":     func(c *config.DconfConfig) { c.Key = "/org//gnome" },
		"unterminated string": func(c *config.DconfConfig) { c.Value = "'default" },
		"unbalanced":          func(c *config.DconfConfig) { c.Value = "['a', 'b'" },
	}
	for name, mutate := range tests {
		t.Run(
			name,
			func(t *testing.T) {
				h := testHost(archLinux)
				c := valid
				mutate(&c)
				h.Config.Dconf = []config.DconfConfig{c}
				_, err := Resources(h)
				assert.ErrorContains(t, err, "dconf[0]")
			},
		)
	}

	h := testHost(archLinux)
	other := valid
	other.Value = "'prefer-dark'"
	h.Config.Dconf = []config.DconfConfig{valid, other}
	_, err := Resources(h)
	assert.ErrorContains(t, err, "set twice")
}

func TestResources_sshdManagedHostKey(t *testing.T) {
	ids := func(rs host.ResourceList) []string {
		out := make([]string, 0, len(rs))
		for _, r := range rs {
			out = append(out, r.ID())
		}
		return out
	}
	generate := "command:generate sshd's host key"
	remove := "command:remove sshd's other host keys"

	t.Run(
		"off",
		func(t *testing.T) {
			rs, err := Resources(testHost(archLinux))
			require.NoError(t, err)
			assert.NotContains(t, ids(rs), generate)
			assert.NotContains(t, ids(rs), "service:sshdgenkeys")
		},
	)

	tests := []struct {
		pin     HostKeyPin
		hostKey bool
		removes bool
	}{
		{HostKeyUnpinned, false, false},
		{HostKeyPinned, true, false},
		{HostKeyPinnedAlone, true, true},
	}
	for _, tt := range tests {
		t.Run(
			fmt.Sprint(tt.pin),
			func(t *testing.T) {
				h := testHost(debian)
				h.Config.AUR = nil
				h.Config.SSHD.ManageHostKey = true
				h.HostKeyPin = tt.pin
				rs, err := Resources(h)
				require.NoError(t, err)
				got := ids(rs)

				// The key exists before the drop-in that names it is checked.
				assert.Less(t, slices.Index(got, generate), slices.Index(got, "file:"+sshdDropIn))
				dropIn, _ := find[host.File](rs, "file:"+sshdDropIn)
				assert.Equal(t, tt.hostKey, strings.Contains(dropIn.Content, "HostKey "+host.ManagedHostKeyPath+"\n"))
				assert.Equal(t, tt.removes, slices.Contains(got, remove))
				assert.NotContains(t, got, "service:sshdgenkeys")
			},
		)
	}

	t.Run(
		"arch keeps its unit from making the default keys",
		func(t *testing.T) {
			h := testHost(archLinux)
			h.Config.SSHD.ManageHostKey = true
			rs, err := Resources(h)
			require.NoError(t, err)
			svc, ok := find[host.Service](rs, "service:sshdgenkeys")
			require.True(t, ok)
			assert.True(t, svc.Masked)
		},
	)

	t.Run(
		"turned off keeps sshd on the pinned key",
		func(t *testing.T) {
			h := testHost(debian)
			h.Config.AUR = nil
			h.HostKeyPin = HostKeyPinnedAlone
			rs, err := Resources(h)
			require.NoError(t, err)
			dropIn, _ := find[host.File](rs, "file:"+sshdDropIn)
			assert.Contains(t, dropIn.Content, "HostKey "+host.ManagedHostKeyPath+"\n")
			assert.NotContains(t, ids(rs), generate)
			assert.NotContains(t, ids(rs), remove)
		},
	)

	for _, family := range []string{debian, archLinux} {
		t.Run(
			"block removed keeps sshd on the pinned key on "+family,
			func(t *testing.T) {
				h := testHost(family)
				if family == debian {
					h.Config.AUR = nil
				}
				h.Config.SSHD = &config.SSHDConfig{}
				h.HostKeyPin = HostKeyPinnedAlone
				emptied, err := Resources(h)
				require.NoError(t, err)

				h.Config.SSHD = nil
				rs, err := Resources(h)
				require.NoError(t, err)
				assert.Equal(t, emptied, rs)
				dropIn, _ := find[host.File](rs, "file:"+sshdDropIn)
				assert.Contains(t, dropIn.Content, "HostKey "+host.ManagedHostKeyPath+"\n")

				h.HostKeyPin = HostKeyUnpinned
				rs, err = Resources(h)
				require.NoError(t, err)
				assert.NotContains(t, ids(rs), "file:"+sshdDropIn)
			},
		)
	}

	t.Run(
		"rejects HostKey in settings",
		func(t *testing.T) {
			h := testHost(debian)
			h.Config.AUR = nil
			h.Config.SSHD.ManageHostKey = true
			h.Config.SSHD.Settings = map[string]config.SSHDSetting{
				"hostkey": {"/etc/ssh/other"},
			}
			_, err := Resources(h)
			require.ErrorContains(t, err, "sshd.settings.hostkey can't be set with sshd.manage_host_key")

			h.Config.SSHD.ManageHostKey = false
			_, err = Resources(h)
			assert.NoError(t, err)
		},
	)
}

func TestHostKeySwitch(t *testing.T) {
	h := testHost(debian)
	h.Config.SSHD.ManageHostKey = true
	rs, err := HostKeySwitch(h)
	require.NoError(t, err)
	require.Len(t, rs, 2)
	dropIn := rs[0].(host.File)
	assert.Equal(t, sshdDropIn, dropIn.Path)
	assert.Equal(t, managedLines([]string{"MaxAuthTries 3", "HostKey " + host.ManagedHostKeyPath}), dropIn.Content)
	assert.Equal(t, host.ServiceAction{Name: "ssh", Action: "reload"}, rs[1])

	h.Config.SSHD.ManageHostKey = false
	_, err = HostKeySwitch(h)
	assert.Error(t, err)
}

func TestResources_sshKnownHosts(t *testing.T) {
	h := testHost(archLinux)
	h.KnownHosts = []string{"web1.example.com ssh-ed25519 AAAA"}

	rs, err := Resources(h)
	require.NoError(t, err)
	assert.False(t, slices.ContainsFunc(rs, func(r host.Resource) bool { return r.ID() == "file:"+sshKnownHostsFile }))

	h.Config.SSHKnownHosts = true
	rs, err = Resources(h)
	require.NoError(t, err)
	i := slices.IndexFunc(rs, func(r host.Resource) bool { return r.ID() == "file:"+sshKnownHostsFile })
	require.GreaterOrEqual(t, i, 0)
	f := rs[i].(host.File)
	assert.Equal(t, managedHeader+"web1.example.com ssh-ed25519 AAAA\n", f.Content)
	assert.EqualValues(t, 0o644, f.Mode)
}
