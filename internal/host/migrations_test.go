package host

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testMigration(phase, on string) Migration {
	return Migration{
		Stack:  "/srv/compose/web",
		Name:   "major",
		Phase:  phase,
		On:     on,
		Before: []string{"dump"},
		After:  []string{"restore"},
	}
}

// migrate checks and applies both phases of a migration around its stack
// being recreated, as an apply would, returning each phase's diff or error.
func migrate(t *testing.T, sys Sys, on string) (before, after string, err error) {
	t.Helper()
	return migrateWith(t, sys, func(phase string) Migration { return testMigration(phase, on) })
}

func migrateWith(t *testing.T, sys Sys, migration func(phase string) Migration) (before, after string, err error) {
	t.Helper()
	st := newRunState()
	owed, err := readOwed(sys)
	require.NoError(t, err)
	st.owed = owed
	ctx := withRunState(context.Background(), st)
	for i, phase := range []string{PhaseBefore, PhaseAfter} {
		r := migration(phase)
		if phase == PhaseAfter {
			for _, dir := range r.stacks() {
				require.NoError(t, owed.settle(sys, owed.triggers, ComposeStack{Dir: dir}.ID()))
			}
		}
		change, cerr := r.Check(ctx, sys)
		require.NoError(t, cerr)
		if !change.InSync {
			if err = r.Apply(ctx, sys); err != nil {
				return before, after, err
			}
		}
		if i == 0 {
			before = change.Diff
		} else {
			after = change.Diff
		}
	}
	return before, after, nil
}

func TestMigration_FirstSeenRecordsWithoutRunning(t *testing.T) {
	sys := newTestSys(t)

	before, after, err := migrate(t, sys, "database-16")
	require.NoError(t, err)
	assert.Empty(t, before)
	assert.Equal(t, "record database-16\n", after)
	assert.Empty(t, sys.ran)

	before, after, err = migrate(t, sys, "database-16")
	require.NoError(t, err)
	assert.Empty(t, before+after)
}

func TestMigration_FirstValueIsntRecordedUntilTheStackIsUp(t *testing.T) {
	sys := newTestSys(t)
	require.NoError(t, os.MkdirAll(sys.path("/srv/compose/web"), 0o755))
	apply := func(on string) []string {
		owed, err := readOwed(sys)
		require.NoError(t, err)
		compose := File{Path: "/srv/compose/web/docker-compose.yml", Content: on + "\n", Mode: 0o644}
		list := ResourceList{
			testMigration(PhaseBefore, on),
			compose,
			ComposeStack{
				Dir:   "/srv/compose/web",
				Watch: []string{compose.ID()},
			},
			testMigration(PhaseAfter, on),
		}
		e := &engine{sys: sys, log: io.Discard, owed: owed}
		failedAt, err := e.check(context.Background(), list, func(Checked) error { return nil })
		require.NoError(t, err)
		require.Equal(t, -1, failedAt)
		var got []Applied
		_, err = e.apply(
			context.Background(),
			list,
			failedAt,
			func(msg any) error {
				if a, ok := msg.(Applied); ok {
					got = append(got, a)
				}
				return nil
			},
		)
		require.NoError(t, err)
		return statuses(got)
	}
	record := "/var/lib/sensible/migrations/web/major/record.json"

	sys.on("docker compose *", "no such image", 1)
	assert.Equal(
		t,
		[]string{
			"migration-before:web/major in-sync",
			"file:/srv/compose/web/docker-compose.yml changed",
			"compose:/srv/compose/web failed",
			"migration-after:web/major skipped",
		},
		apply("bad-tag"),
	)
	assert.False(t, sys.exists(record))

	// Neither command is scripted, so running one would fail.
	sys.on("docker compose *", "", 0)
	assert.Equal(
		t,
		[]string{
			"migration-before:web/major in-sync",
			"file:/srv/compose/web/docker-compose.yml changed",
			"compose:/srv/compose/web changed",
			"migration-after:web/major changed",
		},
		apply("good-tag"),
	)
	assert.Contains(t, sys.read(record), "good-tag")
}

func TestMigration_FirstValueWaitsForEveryChild(t *testing.T) {
	sys := newTestSys(t)
	r := Migration{
		Parent:   "apps",
		Children: []string{"/srv/compose/apps-a", "/srv/compose/apps-b"},
		Name:     "owner",
		Phase:    PhaseAfter,
		On:       "1:1",
	}
	st := newRunState()
	st.owed.triggers["compose:/srv/compose/apps-b"] = true

	err := r.Apply(withRunState(context.Background(), st), sys)

	require.ErrorContains(t, err, "stack /srv/compose/apps-b hasn't been recreated yet")
	assert.False(t, sys.exists("/var/lib/sensible/migrations/apps/owner/record.json"))
}

func TestMigration_PendingFinishesForTheCurrentValue(t *testing.T) {
	for _, tt := range []struct {
		name, on string
		secret   bool
		want     string
	}{
		{
			name: "corrected",
			on:   "c",
			want: "finish migrating a → c; before ran for an earlier value, b\n",
		},
		{
			name: "reverted",
			on:   "a",
			want: "finish migrating a → a; before ran for an earlier value, b\n",
		},
		{
			name:   "secret",
			on:     "c",
			secret: true,
			want:   "finish migrating (secret) → (secret); before ran for an earlier value, (secret)\n",
		},
	} {
		t.Run(
			tt.name,
			func(t *testing.T) {
				sys := newTestSys(t)
				sys.on("dump", "", 0)
				sys.on("restore", "", 0)
				run := func(on string) (string, string, error) {
					return migrateWith(
						t,
						sys,
						func(phase string) Migration {
							r := testMigration(phase, on)
							r.Secret = tt.secret
							return r
						},
					)
				}
				_, _, err := run("a")
				require.NoError(t, err)
				pending := testMigration(PhaseBefore, "b")
				pending.Secret = tt.secret
				require.NoError(t, pending.Apply(withRunState(context.Background(), newRunState()), sys))
				sys.ran = nil

				before, after, err := run(tt.on)
				require.NoError(t, err)
				assert.Empty(t, before)
				assert.Equal(t, tt.want, after)
				assert.Equal(t, []string{"cd /srv/compose/web && restore"}, sys.ran)

				before, after, err = run(tt.on)
				require.NoError(t, err)
				assert.Empty(t, before+after, "it isn't migrated again")
			},
		)
	}
}

func TestMigration_RevertingAFailedBeforeRecreatesTheStack(t *testing.T) {
	sys := newTestSys(t)
	_, _, err := migrate(t, sys, "a")
	require.NoError(t, err)
	sys.on("dump", "disk full", 1)
	_, _, err = migrate(t, sys, "b")
	require.Error(t, err)

	st := newRunState()
	st.owed, err = readOwed(sys)
	require.NoError(t, err)
	ctx := withRunState(context.Background(), st)
	change, err := testMigration(PhaseBefore, "a").Check(ctx, sys)
	require.NoError(t, err)
	assert.True(t, change.InSync)
	change, err = ComposeStack{Dir: "/srv/compose/web"}.Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "recreate, owed from an earlier change\n", change.Diff)
	change, err = testMigration(PhaseAfter, "a").Check(ctx, sys)
	require.NoError(t, err)
	assert.True(t, change.InSync)
}

func TestMigration_RunsAroundAChange(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/srv/compose/web/.env", "DB_PASSWORD='pw'\nUSER='app'\n")
	var cmds []Cmd
	for _, name := range []string{"dump", "restore"} {
		sys.commands[name] = func(c Cmd) Result {
			cmds = append(cmds, c)
			assert.True(t, sys.exists(c.Env["MIGRATION_DIR"]), "%s's MIGRATION_DIR exists", name)
			return Result{}
		}
	}
	_, _, err := migrate(t, sys, "database-16")
	require.NoError(t, err)

	ctx := withRunState(context.Background(), newRunState())
	change, err := testMigration(PhaseBefore, "database-17").Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "migrate database-16 → database-17\n", change.Diff)
	change, err = testMigration(PhaseAfter, "database-17").Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "finish migrating database-16 → database-17\n", change.Diff, "the plan shows both phases")

	_, _, err = migrate(t, sys, "database-17")
	require.NoError(t, err)
	assert.Equal(t, []string{"cd /srv/compose/web && dump", "cd /srv/compose/web && restore"}, sys.ran)
	require.Len(t, cmds, 2)
	work := "/var/lib/sensible/migrations/web/major/work"
	for _, c := range cmds {
		assert.Equal(t, "/srv/compose/web", c.Dir)
		assert.Equal(t, map[string]string{"DB_PASSWORD": "pw", "USER": "app", "MIGRATION_DIR": work}, c.Env)
	}
	assert.False(t, sys.exists(work), "MIGRATION_DIR is removed once after succeeds")

	before, after, err := migrate(t, sys, "database-17")
	require.NoError(t, err)
	assert.Empty(t, before+after)
}

func TestMigration_FailedAfterIsRetriedAlone(t *testing.T) {
	sys := newTestSys(t)
	_, _, err := migrate(t, sys, "a")
	require.NoError(t, err)
	sys.on("dump", "", 0)
	sys.on("restore", "not ready", 1)

	_, _, err = migrate(t, sys, "b")
	require.ErrorContains(t, err, "migration major: after: restore exited with status 1: not ready")
	assert.True(t, sys.exists("/var/lib/sensible/migrations/web/major/work"), "the dump is kept")

	sys.ran = nil
	sys.on("restore", "", 0)
	before, after, err := migrate(t, sys, "b")
	require.NoError(t, err)
	assert.Empty(t, before)
	assert.Equal(t, "finish migrating a → b\n", after)
	assert.Equal(t, []string{"cd /srv/compose/web && restore"}, sys.ran)
}

func TestMigration_FailedBeforeIsRetried(t *testing.T) {
	sys := newTestSys(t)
	_, _, err := migrate(t, sys, "a")
	require.NoError(t, err)
	sys.on("dump", "disk full", 1)

	_, _, err = migrate(t, sys, "b")
	require.ErrorContains(t, err, "migration major: before: dump exited with status 1")

	sys.ran = nil
	sys.on("dump", "", 0)
	sys.on("restore", "", 0)
	before, _, err := migrate(t, sys, "b")
	require.NoError(t, err)
	assert.Equal(t, "migrate a → b\n", before)
	assert.Equal(t, []string{"cd /srv/compose/web && dump", "cd /srv/compose/web && restore"}, sys.ran)
}

func TestMigration_AfterWaitsForTheStackToBeRecreated(t *testing.T) {
	sys := newTestSys(t)
	_, _, err := migrate(t, sys, "a")
	require.NoError(t, err)
	sys.on("dump", "", 0)
	sys.on("restore", "", 0)

	// The stack's recreate fails, so the run stops before the after phase
	// and the next starts with what's owed.
	ctx := withRunState(context.Background(), newRunState())
	require.NoError(t, testMigration(PhaseBefore, "b").Apply(ctx, sys))
	owed, err := readOwed(sys)
	require.NoError(t, err)
	assert.True(t, owed.triggers["compose:/srv/compose/web"])

	st := newRunState()
	st.owed = owed
	err = testMigration(PhaseAfter, "b").Apply(withRunState(context.Background(), st), sys)
	require.ErrorContains(t, err, "stack /srv/compose/web hasn't been recreated yet")
	assert.Equal(t, []string{"cd /srv/compose/web && dump"}, sys.ran)
}

func TestMigration_ParentRecreatesItsChildren(t *testing.T) {
	sys := newTestSys(t)
	sys.write("/srv/compose/apps-a/.env", "A='a'\n")
	parent := func(on string) func(string) Migration {
		return func(phase string) Migration {
			return Migration{
				Parent:   "apps",
				Children: []string{"/srv/compose/apps-a", "/srv/compose/apps-b"},
				Name:     "owner",
				Phase:    phase,
				On:       on,
				Before:   []string{"chown"},
				After:    []string{"check"},
			}
		}
	}
	_, _, err := migrateWith(t, sys, parent("1:1"))
	require.NoError(t, err)
	assert.True(t, sys.exists("/var/lib/sensible/migrations/apps/owner/record.json"))

	var cmds []Cmd
	for _, name := range []string{"chown", "check"} {
		sys.commands[name] = func(c Cmd) Result {
			cmds = append(cmds, c)
			return Result{}
		}
	}
	ctx := withRunState(context.Background(), newRunState())
	require.NoError(t, parent("2:2")(PhaseBefore).Apply(ctx, sys))
	owed, err := readOwed(sys)
	require.NoError(t, err)
	assert.True(t, owed.triggers["compose:/srv/compose/apps-a"])
	assert.True(t, owed.triggers["compose:/srv/compose/apps-b"])

	require.NoError(t, owed.settle(sys, owed.triggers, "compose:/srv/compose/apps-a"))
	st := newRunState()
	st.owed = owed
	err = parent("2:2")(PhaseAfter).Apply(withRunState(context.Background(), st), sys)
	require.ErrorContains(t, err, "stack /srv/compose/apps-b hasn't been recreated")

	_, _, err = migrateWith(t, sys, parent("2:2"))
	require.NoError(t, err)
	require.Len(t, cmds, 2)
	for _, c := range cmds {
		assert.Empty(t, c.Dir, "it runs in /")
		assert.Equal(t, map[string]string{"MIGRATION_DIR": "/var/lib/sensible/migrations/apps/owner/work"}, c.Env)
	}
}

func TestMigration_SecretIsntShownOrKept(t *testing.T) {
	sys := newTestSys(t)
	r := testMigration(PhaseAfter, "hunter2")
	r.Secret = true

	change := checkApply(t, sys, r)
	assert.Equal(t, "record (secret)\n", change.Diff)
	assert.NotContains(t, sys.read("/var/lib/sensible/migrations/web/major/record.json"), "hunter2")
}

func TestMigrations_ForgetsUndeclared(t *testing.T) {
	sys := newTestSys(t)
	for _, path := range []string{"web/major", "web/gone", "old/major"} {
		sys.write("/var/lib/sensible/migrations/"+path+"/record.json", "{}\n")
	}
	st := newRunState()
	st.declare(testMigration(PhaseBefore, "x"))
	ctx := withRunState(context.Background(), st)

	change, err := Migrations{}.Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(t, "forget migration old/major\nforget migration web/gone\n", change.Diff)

	require.NoError(t, Migrations{}.Apply(ctx, sys))
	assert.True(t, sys.exists("/var/lib/sensible/migrations/web/major/record.json"))
	assert.False(t, sys.exists("/var/lib/sensible/migrations/web/gone"))
	assert.False(t, sys.exists("/var/lib/sensible/migrations/old"))
}

func TestMigrations_SaysWhatForgettingDeletes(t *testing.T) {
	sys := newTestSys(t)
	dir := "/var/lib/sensible/migrations/"
	sys.write(dir+"old/major/record.json", `{"hash":"1","shown":"16","pending":{"hash":"2","shown":"17"}}`)
	sys.write(dir+"old/major/work/dump.sql", "data")
	sys.write(dir+"web/gone/record.json", `{"hash":"1","shown":"16"}`)
	sys.write(dir+"web/gone/work/dump.sql", "data")
	st := newRunState()
	st.declare(testMigration(PhaseBefore, "x"))
	ctx := withRunState(context.Background(), st)

	change, err := Migrations{}.Check(ctx, sys)
	require.NoError(t, err)
	assert.Equal(
		t,
		"forget migration old/major, which is pending (16 → 17), and delete the files it saved in $MIGRATION_DIR\n"+
			"forget migration web/gone, whose before didn't finish, and delete the files it saved in $MIGRATION_DIR\n",
		change.Diff,
	)

	require.NoError(t, Migrations{}.Apply(ctx, sys))
	assert.False(t, sys.exists(dir+"old"))
	assert.False(t, sys.exists(dir+"web/gone"))
}
