package host

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const composeArgs = "docker compose --file /srv/compose/web/docker-compose.yml "

func webConfig(t *testing.T) string {
	t.Helper()
	return readTestdata(t, "web-config.json")
}

func TestComposeStack_InSyncWhenEveryServiceRuns(t *testing.T) {
	sys := newTestSys(t)
	sys.on(composeArgs+"config --format json", webConfig(t), 0)
	sys.on(
		"docker ps *",
		"web\tapp\tFalse\trunning\tUp 2 hours\n"+
			"web\tworker\tFalse\trunning\tUp 2 hours\n"+
			"web\tworker\tFalse\trestarting\tRestarting (1) 2 seconds ago\n"+
			"web\tmanual\tFalse\tpaused\tUp 2 hours (Paused)\n"+
			"web\tmigrate\tFalse\texited\tExited (0) 2 hours ago\n"+
			"web\tapp\tTrue\texited\tExited (1) 2 hours ago\n"+
			"other\tgone\tFalse\texited\tExited (0) 2 hours ago\n"+
			"\t\t\trunning\tUp 2 hours\n",
		0,
	)

	change, err := ComposeStack{Dir: "/srv/compose/web"}.Check(context.Background(), sys)

	require.NoError(t, err)
	assert.True(t, change.InSync, change.Diff)
}

func TestComposeStack_InSyncWhenCompletedServicesArePruned(t *testing.T) {
	sys := newTestSys(t)
	sys.on(composeArgs+"config --format json", webConfig(t), 0)
	sys.on(
		"docker ps *",
		"web\tapp\tFalse\trunning\tUp 2 hours\n"+
			"web\tworker\tFalse\trunning\tUp 2 hours\n"+
			"web\tworker\tFalse\trunning\tUp 2 hours\n"+
			"web\tmanual\tFalse\trunning\tUp 2 hours\n",
		0,
	)

	change, err := ComposeStack{Dir: "/srv/compose/web"}.Check(context.Background(), sys)

	require.NoError(t, err)
	assert.True(t, change.InSync, change.Diff)
}

func TestComposeStack_StartsWhatIsDown(t *testing.T) {
	sys := newTestSys(t)
	sys.on(composeArgs+"config --format json", webConfig(t), 0)
	sys.on(
		"docker ps *",
		"web\tapp\tFalse\texited\tExited (0) 2 hours ago\n"+
			"web\tworker\tFalse\trunning\tUp 2 hours\n"+
			"web\toff\tFalse\texited\tExited (0) 2 hours ago\n"+
			"web\tmigrate\tFalse\texited\tExited (1) 2 hours ago\n"+
			"web\tremoved\tFalse\trunning\tUp 2 hours\n",
		0,
	)
	sys.on(composeArgs+"up --detach --no-recreate --remove-orphans", "", 0)
	r := ComposeStack{
		Dir:   "/srv/compose/web",
		Watch: []string{"file:/srv/compose/web/docker-compose.yml"},
	}

	change, err := r.Check(context.Background(), sys)
	require.NoError(t, err)
	assert.Equal(
		t,
		"start app (0 of 1 running)\n"+
			"start manual (0 of 1 running)\n"+
			"start migrate (0 of 1 running)\n"+
			"remove off, which has no replicas\n"+
			"start worker (1 of 2 running)\n"+
			"remove removed, which is no longer in the stack\n",
		change.Diff,
	)

	require.NoError(t, r.Apply(context.Background(), sys))
	assert.Contains(t, sys.ran, composeArgs+"up --detach --no-recreate --remove-orphans")
}

func TestComposeStack_RecreatesWhenFilesChange(t *testing.T) {
	sys := newTestSys(t)
	sys.on(composeArgs+"up --detach --force-recreate --remove-orphans", "", 0)
	st := newRunState()
	st.modified["file:/srv/compose/web/.env"] = true
	ctx := withRunState(context.Background(), st)
	r := ComposeStack{
		Dir:   "/srv/compose/web",
		Watch: []string{"file:/srv/compose/web/docker-compose.yml", "file:/srv/compose/web/.env"},
	}

	change, err := r.Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "recreate, as its files change\n", change.Diff)

	require.NoError(t, r.Apply(ctx, sys))
	assert.Equal(t, []string{composeArgs + "up --detach --force-recreate --remove-orphans"}, sys.ran)
}

func TestComposeStack_ListsContainersOncePerRun(t *testing.T) {
	sys := newTestSys(t)
	sys.on("docker compose *", `{"name": "x", "services": {}}`, 0)
	sys.on("docker ps *", "", 0)
	ctx := withRunState(context.Background(), newRunState())

	for _, dir := range []string{"/srv/compose/a", "/srv/compose/b"} {
		_, err := ComposeStack{Dir: dir}.Check(ctx, sys)
		require.NoError(t, err)
	}

	assert.Equal(
		t,
		[]string{
			"docker compose --file /srv/compose/a/docker-compose.yml config --format json",
			"docker ps --all --format " + containerFormat,
			"docker compose --file /srv/compose/b/docker-compose.yml config --format json",
		},
		sys.ran,
	)
}

func TestComposeProjects_TakesDownUndeclaredStacks(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/srv/compose/keep/docker-compose.yml", "")
	sys.write("/srv/compose/old/docker-compose.yml", "")
	sys.write("/srv/compose/stray", "")
	sys.on("docker compose --project-name old down --remove-orphans", "", 0)
	st := newRunState()
	st.declare(ComposeStack{Dir: "/srv/compose/keep"})
	ctx := withRunState(context.Background(), st)
	r := ComposeProjects{Path: "/srv/compose"}

	change, err := r.Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "take down and remove /srv/compose/old\ntake down and remove /srv/compose/stray\n", change.Diff)

	require.NoError(t, r.Apply(ctx, sys))
	assert.Equal(t, []string{"docker compose --project-name old down --remove-orphans"}, sys.ran)
	assert.True(t, sys.exists("/srv/compose/keep"))
	assert.False(t, sys.exists("/srv/compose/old"))
	assert.False(t, sys.exists("/srv/compose/stray"))
}

func TestComposeProjects_FailedDownKeepsFiles(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/srv/compose/old/docker-compose.yml", "")
	sys.on("docker compose *", "", 1)

	err := ComposeProjects{Path: "/srv/compose"}.Apply(context.Background(), sys)

	require.Error(t, err)
	assert.True(t, sys.exists("/srv/compose/old/docker-compose.yml"))
}

func TestComposeProjects_NothingToDoWithoutStacksDir(t *testing.T) {
	change, err := ComposeProjects{Path: "/srv/compose"}.Check(context.Background(), newTestSys(t))

	require.NoError(t, err)
	assert.True(t, change.InSync)
}

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return string(b)
}

const networkLs = "docker network ls --filter "

func TestDockerNetwork_Creates(t *testing.T) {
	sys := newTestSys(t)
	sys.on(networkLs+"name=^six$ --format {{.Name}}", "sixth\n", 0)
	sys.on("docker network create *", "", 0)
	r := DockerNetwork{
		Name:    "six",
		Subnets: []string{"fd00:dead:beef::/48"},
		IPv6:    true,
	}

	change, err := r.Check(context.Background(), sys)
	require.NoError(t, err)
	assert.Equal(t, "create network\n", change.Diff)

	require.NoError(t, r.Apply(context.Background(), sys))
	assert.Equal(
		t,
		"docker network create --label sensible.managed=true --ipv6 --subnet fd00:dead:beef::/48 six",
		sys.ran[len(sys.ran)-1],
	)
}

func TestDockerNetwork_ComparesDeclaredFamilies(t *testing.T) {
	tests := []struct {
		name    string
		network DockerNetwork
		warning string
	}{
		{
			"matching IPv6 subnet",
			DockerNetwork{
				Subnets: []string{"fd00:dead:beef::/48"},
				IPv6:    true,
			},
			"",
		},
		{
			"no subnets declared",
			DockerNetwork{IPv6: true},
			"",
		},
		{
			"different IPv4 subnet",
			DockerNetwork{
				Subnets: []string{"fd00:dead:beef::/48", "10.0.0.0/8"},
				IPv6:    true,
			},
			"subnets are 172.18.0.0/16 rather than 10.0.0.0/8\n",
		},
		{
			"IPv6 off",
			DockerNetwork{
				Subnets: []string{"10.0.0.0/8"},
			},
			"IPv6 is on rather than off\nsubnets are 172.18.0.0/16 rather than 10.0.0.0/8\n",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				sys := newTestSys(t)
				sys.on(networkLs+"name=^six$ --format {{.Name}}", "six\n", 0)
				sys.on("docker network inspect six", readTestdata(t, "network-six.json"), 0)
				tt.network.Name = "six"

				change, err := tt.network.Check(context.Background(), sys)

				require.NoError(t, err)
				assert.True(t, change.InSync)
				if tt.warning == "" {
					assert.Empty(t, change.Warning)
				} else {
					assert.Equal(t, tt.warning+"remove the network by hand for it to be recreated\n", change.Warning)
				}
			},
		)
	}
}

func TestDockerNetwork_NotYetCheckableWithoutDocker(t *testing.T) {
	_, err := DockerNetwork{Name: "web"}.Check(context.Background(), newTestSys(t))

	assert.ErrorIs(t, err, ErrNotYetCheckable)
}

func TestVolumes_WarnsAboutUndeclaredWithoutRemoving(t *testing.T) {
	sys := newTestSys(t)
	for _, path := range []string{"web/database-16", "web/database-17", "old/data"} {
		sys.write("/srv/volumes/"+path+"/PG_VERSION", "")
	}
	st := newRunState()
	for _, path := range []string{"/srv/volumes", "/srv/volumes/web", "/srv/volumes/web/database-17"} {
		st.declare(Dir{Path: path})
	}
	ctx := withRunState(context.Background(), st)
	r := Volumes{Path: "/srv/volumes"}

	change, err := r.Check(ctx, sys)
	require.NoError(t, err)
	assert.True(t, change.InSync)
	assert.Empty(t, change.Diff)
	assert.Equal(
		t,
		"/srv/volumes/old\n/srv/volumes/web/database-16\n"+
			"no role declares these; run `sensible prune` to remove them once they're not needed\n",
		change.Warning,
	)

	require.NoError(t, r.Apply(ctx, sys))
	assert.True(t, sys.exists("/srv/volumes/old/data/PG_VERSION"))
	assert.True(t, sys.exists("/srv/volumes/web/database-16/PG_VERSION"))
	assert.Empty(t, sys.ran)
}

func TestVolumes_NoWarningWhenAllDeclared(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/srv/volumes/web/data/file", "")
	st := newRunState()
	for _, path := range []string{"/srv/volumes/web", "/srv/volumes/web/data"} {
		st.declare(Dir{Path: path})
	}

	change, err := Volumes{Path: "/srv/volumes"}.Check(withRunState(context.Background(), st), sys)

	require.NoError(t, err)
	assert.Equal(t, Change{InSync: true}, change)
}

func TestVolumes_NoWarningWithoutVolumes(t *testing.T) {
	change, err := Volumes{Path: "/srv/volumes"}.Check(context.Background(), newTestSys(t))

	require.NoError(t, err)
	assert.Equal(t, Change{InSync: true}, change)
}

func TestDockerNetworks_RemovesUndeclared(t *testing.T) {
	sys := newTestSys(t)
	sys.on(networkLs+"label=sensible.managed=true --format {{.Name}}", "web\nold\n", 0)
	sys.on("docker network rm old", "", 0)
	st := newRunState()
	st.declare(DockerNetwork{Name: "web"})
	ctx := withRunState(context.Background(), st)

	change, err := DockerNetworks{}.Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "remove network old\n", change.Diff)

	require.NoError(t, DockerNetworks{}.Apply(ctx, sys))
	assert.Equal(t, "docker network rm old", sys.ran[len(sys.ran)-1])
}

func TestDockerNetworks_NothingWithoutDocker(t *testing.T) {
	change, err := DockerNetworks{}.Check(context.Background(), newTestSys(t))

	require.NoError(t, err)
	assert.True(t, change.InSync)
}

// firstStartStack scripts a stack with one service, app, whose container
// exists once the stack has been brought up, and a first-start action for
// it that runs print-link. It returns the stack's resources with the given
// compose file.
func firstStartStack(t *testing.T, sys *testSys) func(compose string) ResourceList {
	up := false
	sys.commands["docker compose *"] = func(c Cmd) Result {
		if slices.Contains(c.Argv, "up") {
			up = true
		}
		return Result{Stdout: `{"name": "web", "services": {"app": {}}}`}
	}
	sys.commands["docker ps *"] = func(Cmd) Result {
		if !up {
			return Result{}
		}
		return Result{Stdout: "web\tapp\tFalse\trunning\tUp 1 second\n"}
	}
	require.NoError(t, os.MkdirAll(sys.path("/srv/compose/web"), 0o755))
	return func(compose string) ResourceList {
		file := File{Path: "/srv/compose/web/docker-compose.yml", Content: compose}
		return ResourceList{
			file,
			ComposeStack{
				Dir:        "/srv/compose/web",
				Watch:      []string{file.ID()},
				FirstStart: map[string]string{"login-link": "app"},
			},
			FirstStart{
				Stack:   "/srv/compose/web",
				Service: "app",
				Name:    "login-link",
				Run:     []string{"print-link"},
			},
		}
	}
}

func TestFirstStart_RunsWhenItsServiceStartsForTheFirstTime(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/srv/compose/web/.env", "LOGIN='https://login.example.com'\n")
	var cmd Cmd
	sys.commands["print-link"] = func(c Cmd) Result {
		cmd = c
		return Result{Stdout: c.Env["LOGIN"] + "/abc\n", Stderr: "waiting for logs"}
	}
	stack := firstStartStack(t, sys)

	checked, applied := run(t, sys, stack("services: {app: {}}\n"))

	assert.Equal(
		t,
		"recreate, as its files change\nthen run login-link, as app starts for the first time\n",
		checked[1].Diff,
	)
	assert.Equal(t, StatusInSync, checked[2].Status, "it's shown with the stack")
	assert.Equal(t, StatusChanged, applied[2].Status, applied[2].Error)
	assert.Equal(t, "https://login.example.com/abc\n", applied[2].Output)
	assert.Equal(t, "/srv/compose/web", cmd.Dir)

	sys.ran = nil
	checked, applied = run(t, sys, stack("services: {app: {image: x}}\n"))
	assert.Equal(t, "recreate, as its files change\n", checked[1].Diff, "app already has a container")
	assert.Equal(t, StatusInSync, applied[2].Status)
	assert.NotContains(t, sys.ran, "cd /srv/compose/web && print-link")
}

func TestFirstStart_FailureIsRunAgainNextTime(t *testing.T) {
	sys := newTestSys(t)
	sys.commands["print-link"] = func(Cmd) Result {
		return Result{
			Stdout: "partial\n",
			Stderr: "timed out\n",
			Code:   124,
		}
	}
	list := firstStartStack(t, sys)("services: {app: {}}\n")

	_, applied := run(t, sys, list)
	assert.Equal(t, StatusFailed, applied[2].Status)
	assert.Equal(t, "exited with status 124: timed out", applied[2].Error)
	assert.Equal(t, "partial\n", applied[2].Output)

	sys.on("print-link", "https://login.example.com/abc\n", 0)
	checked, applied := run(t, sys, list)
	assert.Equal(t, StatusInSync, checked[1].Status)
	assert.Equal(t, "run, as app has started for the first time\n", checked[2].Diff)
	assert.Equal(t, StatusChanged, applied[2].Status)

	checked, _ = run(t, sys, list)
	assert.Equal(t, StatusInSync, checked[2].Status, "it's no longer owed once it's succeeded")
}

func TestComposeStack_PlansFirstStartsWithoutDocker(t *testing.T) {
	sys := newTestSys(t)
	st := newRunState()
	st.modified["file:/srv/compose/web/docker-compose.yml"] = true
	r := ComposeStack{
		Dir:        "/srv/compose/web",
		Watch:      []string{"file:/srv/compose/web/docker-compose.yml"},
		FirstStart: map[string]string{"b": "worker", "a": "app"},
	}

	change, err := r.Check(withRunState(context.Background(), st), sys)

	require.NoError(t, err)
	assert.Equal(
		t,
		"recreate, as its files change\n"+
			"then run a, as app starts for the first time\n"+
			"then run b, as worker starts for the first time\n",
		change.Diff,
	)
}
