package config

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostConfig_rolesArePhasedByWhatTheyDependOn(t *testing.T) {
	files := map[string]string{
		"hosts.d/hosts.yml":      "alpha:\n  roles: {vpn: , repo: , desktop: , plain: }\n",
		"roles/vpn/role.yml":     "ready_when: vpn status --host {host}\npackages:\n  install: [vpn]\n",
		"roles/repo/role.yml":    "depends_on: [vpn]\npackages:\n  install: [repo-tool]\n",
		"roles/desktop/role.yml": "depends_on: [repo]\npackages:\n  install: [desktop]\n",
		"roles/plain/role.yml":   "packages:\n  install: [plain]\n",
	}

	c, err := newTestRepo(t, files).open(t).HostConfig("alpha", "arch")

	require.NoError(t, err)
	assert.Equal(
		t,
		[]Phase{
			{
				Roles: []string{"plain", "vpn"},
				Ready: map[string]string{"vpn": "vpn status --host alpha"},
			},
			{
				Roles: []string{"repo"},
			},
			{
				Roles: []string{"desktop"},
			},
		},
		c.Phases,
	)
	assert.ElementsMatch(t, Set{"vpn", "repo-tool", "desktop", "plain"}, c.Packages.Install)
}

func TestHostConfig_rolesWithoutDependenciesAreOnePhase(t *testing.T) {
	files := map[string]string{
		"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
		"roles/a/role.yml":  "packages:\n  install: [a]\n",
		"roles/b/role.yml":  "packages:\n  install: [b]\n",
	}

	c, err := newTestRepo(t, files).open(t).HostConfig("alpha", "arch")

	require.NoError(t, err)
	assert.Equal(
		t,
		[]Phase{
			{
				Roles: []string{"a", "b"},
			},
		},
		c.Phases,
	)
}

func TestHostConfig_variantsSetDependencies(t *testing.T) {
	files := map[string]string{
		"hosts.d/hosts.yml":        "alpha:\n  roles: {vpn: , other: , repo: }\n",
		"roles/vpn/role.yml":       "ready_when: 'false'\n",
		"roles/vpn/role.arch.yml":  "ready_when: vpn status\n",
		"roles/other/role.yml":     "packages:\n  install: [other]\n",
		"roles/repo/role.yml":      "depends_on: [vpn]\n",
		"roles/repo/role.arch.yml": "depends_on: [other]\n",
	}

	c, err := newTestRepo(t, files).open(t).HostConfig("alpha", "arch")

	require.NoError(t, err)
	assert.Equal(
		t,
		[]Phase{
			{
				Roles: []string{"other", "vpn"},
				Ready: map[string]string{"vpn": "vpn status"},
			},
			{
				Roles: []string{"repo"},
			},
		},
		c.Phases,
	)
}

func TestHostConfig_childrenShareTheirParentsDependencies(t *testing.T) {
	files := map[string]string{
		"hosts.d/hosts.yml":        "alpha:\n  roles: {vpn: , media: , player: }\n",
		"roles/vpn/role.yml":       "ready_when: vpn status\n",
		"roles/media/role.yml":     "children: [one, two]\ndepends_on: [vpn]\n",
		"roles/media/one/role.yml": "packages:\n  install: [one]\n",
		"roles/media/two/role.yml": "depends_on: [media/one]\n",
		"roles/player/role.yml":    "depends_on: [media]\n",
	}

	c, err := newTestRepo(t, files).open(t).HostConfig("alpha", "arch")

	require.NoError(t, err)
	assert.Equal(
		t,
		[]Phase{
			{
				Roles: []string{"vpn"},
				Ready: map[string]string{"vpn": "vpn status"},
			},
			{
				Roles: []string{"media", "media/one"},
			},
			{
				Roles: []string{"media/two"},
			},
			{
				Roles: []string{"player"},
			},
		},
		c.Phases,
	)
}

func TestHostConfig_rejectsBadDependencies(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"role the host doesn't have",
			map[string]string{
				"roles/a/role.yml": "depends_on: [b]\n",
				"roles/b/role.yml": "",
			},
			"alpha: role a depends on b, which the host doesn't have",
		},
		{
			"cycle",
			map[string]string{
				"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: , c: }\n",
				"roles/a/role.yml":  "depends_on: [c]\n",
				"roles/b/role.yml":  "depends_on: [a]\n",
				"roles/c/role.yml":  "depends_on: [b]\n",
			},
			"alpha: roles a, b and c depend on each other",
		},
		{
			"itself",
			map[string]string{"roles/a/role.yml": "depends_on: [a]\n"},
			"alpha: roles a depend on each other",
		},
		{
			"not a list",
			map[string]string{"roles/a/role.yml": "depends_on: b\n"},
			"depends_on must be a list of roles",
		},
		{
			"empty command",
			map[string]string{"roles/a/role.yml": "ready_when: ''\n"},
			"ready_when must be a command",
		},
		{
			"partial",
			map[string]string{
				"roles/a/role.yml":       "partials:\n  - {partial: p}\n",
				"partials/p/partial.yml": "depends_on: [a]\n",
			},
			"a partial can't set depends_on",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				files := map[string]string{"hosts.d/hosts.yml": "alpha:\n  roles: {a: }\n"}
				maps.Copy(files, tt.files)
				r, err := newTestRepo(t, files).tryOpen()
				if err == nil {
					_, err = r.HostConfig("alpha", "arch")
				}

				require.ErrorContains(t, err, tt.want)
			},
		)
	}
}

func TestHostConfigOf_mergesSomeRolesWithTheSameGeneratedValues(t *testing.T) {
	files := map[string]string{
		"hosts.d/hosts.yml": "alpha:\n  roles: {a: , b: }\n",
		"roles/a/role.yml": "packages:\n  install: [a]\n" +
			"files: [{path: /etc/a, template: true, content: '{{.Values.token}}', values: {token: !generated token}}]\n",
		"roles/b/role.yml": "depends_on: [a]\npackages:\n  install: [b]\n",
	}
	r := newTestRepo(t, files).open(t)
	all, err := r.HostConfig("alpha", "arch")
	require.NoError(t, err)

	some, err := r.HostConfigOf("alpha", "arch", all.Phases[0].Roles, all)

	require.NoError(t, err)
	assert.Equal(t, Set{"a"}, some.Packages.Install)
	require.Len(t, some.Files, 1)
	assert.Equal(t, all.Files[0].Data, some.Files[0].Data)
	assert.NotEmpty(t, some.Files[0].Data)
}
