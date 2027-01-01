package run

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"chameth.com/sensible/internal/host"
)

var pruneResources = host.ResourceList{
	host.Package{Name: "zsh"},
	host.Volumes{Path: "/srv/volumes"},
}

func TestPrune_asksBeforeRemovingEachLeftover(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	answers := map[string]string{
		"Remove /srv/volumes/old from acidburn? [y=yes, n=no (default), p=preview, d=directory] ": "y",
		"Remove /srv/volumes/older from acidburn? [y=yes, n=no (default), p=preview] ":            "n",
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return answers[prompt], nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old", "/srv/volumes/older"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Len(t, f.confirmed, 2)
	assert.Equal(t, []string{"/srv/volumes/old"}, agent.removed)
	assert.Contains(t, f.out.String(), "  ✓ acidburn: /srv/volumes/old\n  - acidburn: /srv/volumes/older  kept\n")
}

func TestPrune_ignoreAnswerRecordsTheLeftover(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	var ignored []string
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{
			resources: pruneResources,
			ignored: map[string][]string{
				"volumes:/srv/volumes": {"/srv/volumes/kept"},
			},
			ignore: func(id, item string) error {
				ignored = append(ignored, id+" "+item)
				return nil
			},
		}, nil
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return "i", nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Equal(
		t,
		[]string{
			"Remove /srv/volumes/old from acidburn? [y=yes, n=no (default), i=ignore, p=preview] ",
		},
		f.confirmed,
	)
	assert.Equal(t, []string{"volumes:/srv/volumes /srv/volumes/old"}, ignored)
	assert.Empty(t, agent.removed)
	assert.Equal(
		t,
		map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/kept"},
		},
		agent.ignored,
	)
	assert.Contains(t, f.out.String(), "  - acidburn: /srv/volumes/old  ignored\n")
}

func TestPrune_forgetAnswerDropsTheRecordInsteadOfIgnoring(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{
			resources: pruneResources,
			ignore: func(id, item string) error {
				t.Errorf("ignored %s %s", id, item)
				return nil
			},
		}, nil
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return "f", nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old", "/srv/volumes/written"},
		},
		forgettable: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/written"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Equal(
		t,
		[]string{
			"Remove /srv/volumes/old from acidburn? [y=yes, n=no (default), i=ignore, p=preview, d=directory] ",
			"Remove /srv/volumes/written from acidburn? [y=yes, n=no (default), f=forget, p=preview] ",
		},
		f.confirmed,
	)
	assert.Empty(t, agent.removed)
	assert.Equal(t, []string{"/srv/volumes/written"}, agent.forgotten)
	assert.Contains(t, f.out.String(), "  - acidburn: /srv/volumes/written  forgotten\n")
}

func TestPrune_previewShowsAPathThenAsksAgain(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	answers := []string{"p", "preview", "y"}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old"},
		},
		previews: map[string]host.Previewed{
			"/srv/volumes/old": {
				Lines: []string{"data/", "data/\x1b[2Jfile"},
				Cut:   "3 more entries",
			},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	wantPrompt := "Remove /srv/volumes/old from acidburn? [y=yes, n=no (default), p=preview] "
	assert.Equal(t, slices.Repeat([]string{wantPrompt}, 3), f.confirmed)
	assert.Equal(t, []string{"/srv/volumes/old"}, agent.removed)
	preview := "    data/\n    data/\\x1b[2Jfile\n    … 3 more entries\n"
	assert.Equal(t, 2, strings.Count(f.out.String(), preview))
}

func TestPrune_directoryAnswerApprovesWhatsPendingUnderIt(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	answers := []string{"n", "d", "2", "n", "n"}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}
	first := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {
				"/srv/volumes/a/kept",
				"/srv/volumes/a/b/one",
				"/srv/volumes/ab/other",
				"/srv/volumes/a/b/two",
				"/srv/volumes/a/three",
			},
		},
		removeFailure: "/srv/volumes/a/b/two",
	}
	second := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/a/b/one"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", first), f.target("zerocool", second)})

	require.ErrorIs(t, err, errFailed)
	assert.Equal(
		t,
		[]string{
			"Remove /srv/volumes/a/kept from acidburn? [y=yes, n=no (default), p=preview, d=directory] ",
			"Remove /srv/volumes/a/b/one from acidburn? [y=yes, n=no (default), p=preview, d=directory] ",
			"Remove the leftovers under which directory on acidburn? [1-4, b=back (default)] ",
			"Remove /srv/volumes/ab/other from acidburn? [y=yes, n=no (default), p=preview, d=directory] ",
			"Remove /srv/volumes/a/b/one from zerocool? [y=yes, n=no (default), p=preview] ",
		},
		f.confirmed,
	)
	assert.Contains(
		t,
		f.out.String(),
		"    1  /srv/volumes/a/b/  2 pending removals\n"+
			"    2  /srv/volumes/a/  3 pending removals\n"+
			"    3  /srv/volumes/  4 pending removals\n"+
			"    4  /srv/  4 pending removals\n",
	)
	assert.Equal(t, []string{"/srv/volumes/a/b/one", "/srv/volumes/a/three"}, first.removed)
	assert.Contains(t, f.out.String(), "✗ acidburn: /srv/volumes/a/b/two: busy")
	assert.Empty(t, second.removed)
}

func TestPrune_asksAgainWhenNoDirectoryIsChosen(t *testing.T) {
	for _, choice := range []string{"", "b", "0", "3"} {
		t.Run(
			choice,
			func(t *testing.T) {
				f := newRunnerFixture(t, pruneResources)
				answers := []string{"d", choice, "n", "n"}
				f.runner.Ask = func(string) (string, error) {
					answer := answers[0]
					answers = answers[1:]
					return answer, nil
				}
				agent := &fakeAgent{
					leftovers: map[string][]string{
						"volumes:/srv/volumes": {"/srv/volumes/old", "/srv/volumes/older"},
					},
				}

				err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

				require.NoError(t, err)
				assert.Empty(t, answers)
				assert.Empty(t, agent.removed)
			},
		)
	}
}

func TestPrune_reportsFailedPreviewThenAsksAgain(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	answers := []string{"p", "n"}
	f.runner.Ask = func(prompt string) (string, error) {
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Empty(t, answers)
	assert.Contains(t, f.out.String(), "✗ acidburn: /srv/volumes/old: not found")
	assert.Contains(t, f.out.String(), "- acidburn: /srv/volumes/old  kept")
}

func TestPrune_offersNoPreviewOfLeftoversThatArentPaths(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return "p", nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"user bob"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Equal(t, []string{"Remove user bob from acidburn? [y=yes, n=no (default)] "}, f.confirmed)
	assert.NotContains(t, agent.messages(), "Preview")
}

func TestPrune_keepsSecretsWhoseVolumeIsIgnored(t *testing.T) {
	f := newRunnerFixture(t, nil)
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{
			resources: pruneResources,
			ignored: map[string][]string{
				"volumes:/srv/volumes": {"/srv/volumes/app"},
			},
			unusedSecrets: []savedSecrets{
				{
					stack: "app",
					names: []string{"db"},
					drop:  func() error { return nil },
				},
			},
		}, nil
	}

	err := f.runner.Prune(t.Context(), []target{
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Empty(t, f.confirmed)
	assert.Contains(t, f.out.String(), "Nothing to prune\n")
}

func TestPrune_skipsHostsWithChangesToApply(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old"},
		},
	}
	agent.status = func(r host.Resource) host.Status {
		if r.ID() == "package:zsh" {
			return host.StatusDrifted
		}
		return host.StatusInSync
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Empty(t, f.confirmed)
	assert.NotContains(t, agent.messages(), "Prune")
	assert.Contains(t, f.out.String(), "1 change to apply first")
}

func TestPrune_reportsFailedRemoval(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/old"},
		},
		removeFailure: "/srv/volumes/old",
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "✗ acidburn: /srv/volumes/old: busy")
}

func TestPrune_nothingToPrune(t *testing.T) {
	f := newRunnerFixture(t, pruneResources)

	err := f.runner.Prune(t.Context(), []target{
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Empty(t, f.confirmed)
	assert.Contains(t, f.out.String(), "Nothing to prune\n")
}

// withUnusedSecrets has the fixture's hosts report saved values for the
// stacks, returning the stacks whose values were dropped.
func withUnusedSecrets(f *runnerFixture, stacks ...string) *[]string {
	var dropped []string
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		c := compiled{resources: pruneResources}
		for _, s := range stacks {
			c.unusedSecrets = append(
				c.unusedSecrets,
				savedSecrets{
					stack: s,
					names: []string{"db", "token"},
					drop: func() error {
						dropped = append(dropped, s)
						return nil
					},
				},
			)
		}
		return c, nil
	}
	return &dropped
}

func TestPrune_offersSecretsOnceTheirVolumesAreRemoved(t *testing.T) {
	f := newRunnerFixture(t, nil)
	dropped := withUnusedSecrets(f, "app", "kept", "gone")
	answers := map[string]string{
		"Remove /srv/volumes/app from acidburn? [y=yes, n=no (default), p=preview, d=directory] ": "y",
		"Remove /srv/volumes/kept from acidburn? [y=yes, n=no (default), p=preview] ":             "n",
		"acidburn: remove unused secrets app.db, app.token? [y=yes, n=no (default)] ":             "y",
		"acidburn: remove unused secrets gone.db, gone.token? [y=yes, n=no (default)] ":           "y",
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return answers[prompt], nil
	}
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/app", "/srv/volumes/kept"},
		},
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Equal(
		t,
		[]string{
			"Remove /srv/volumes/app from acidburn? [y=yes, n=no (default), p=preview, d=directory] ",
			"Remove /srv/volumes/kept from acidburn? [y=yes, n=no (default), p=preview] ",
			"acidburn: remove unused secrets app.db, app.token? [y=yes, n=no (default)] ",
			"acidburn: remove unused secrets gone.db, gone.token? [y=yes, n=no (default)] ",
		},
		f.confirmed,
	)
	assert.Equal(t, []string{"app", "gone"}, *dropped)
	assert.Contains(t, f.out.String(), "- unused secrets kept.db, kept.token  once /srv/volumes/kept is removed\n")
	assert.Contains(t, f.out.String(), "- acidburn: unused secrets kept.db, kept.token  kept with /srv/volumes/kept\n")
}

func TestPrune_keepsSecretsWhenTheirVolumeRemovalFails(t *testing.T) {
	f := newRunnerFixture(t, nil)
	dropped := withUnusedSecrets(f, "app")
	agent := &fakeAgent{
		leftovers: map[string][]string{
			"volumes:/srv/volumes": {"/srv/volumes/app"},
		},
		removeFailure: "/srv/volumes/app",
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.ErrorIs(t, err, errFailed)
	assert.Equal(t, []string{"Remove /srv/volumes/app from acidburn? [y=yes, n=no (default), p=preview] "}, f.confirmed)
	assert.Empty(t, *dropped)
}

func TestPrune_offersNoSecretsWhenLeftoversCantBeListed(t *testing.T) {
	f := newRunnerFixture(t, nil)
	dropped := withUnusedSecrets(f, "app")
	agent := &fakeAgent{listFailure: "volumes:/srv/volumes"}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.ErrorIs(t, err, errFailed)
	assert.Empty(t, f.confirmed)
	assert.Empty(t, *dropped)
	assert.NotContains(t, f.out.String(), "unused secrets")
}

func TestPrune_offersSecretsOfStacksStillThere(t *testing.T) {
	f := newRunnerFixture(t, nil)
	dropped := false
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{
			resources: pruneResources,
			unusedSecrets: []savedSecrets{{
				stack: "app",
				names: []string{"old"},
				inUse: true,
				drop: func() error {
					dropped = true
					return nil
				},
			}},
		}, nil
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return "y", nil
	}
	err := f.runner.Prune(t.Context(), []target{
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Equal(
		t,
		[]string{
			"acidburn: remove unused secret app.old? [y=yes, n=no (default)] ",
		},
		f.confirmed,
	)
	assert.True(t, dropped)
	assert.Contains(t, f.out.String(), "- unused secret app.old\n")
}

var unneededResources = host.ResourceList{
	host.UnneededPackages{},
}

func unneededAgent() *fakeAgent {
	return &fakeAgent{
		leftovers: map[string][]string{
			"unneeded-packages": {"package lib32-a", "package lib32-b", "package lib32-c"},
		},
		groups: map[string]string{"unneeded-packages": "unneeded things"},
		with: map[string]map[string][]string{
			"unneeded-packages": {
				"package lib32-a": {"lib32-x", "lib32-y"},
			},
		},
	}
}

const unneededGroupPrompt = "Remove 3 unneeded things and 2 more (5 listed) from acidburn? " +
	"[y=yes, n=no (default), e=ask individually, p=show list] "

func TestPrune_listsTheGroupBeforeAsking(t *testing.T) {
	f := newRunnerFixture(t, unneededResources)
	agent := unneededAgent()
	answers := []string{"p", "y"}
	list := "    package lib32-a\n      also removes: lib32-x, lib32-y\n    package lib32-b\n    package lib32-c\n"
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		assert.Equal(t, len(f.confirmed), strings.Count(f.out.String(), list))
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Equal(t, slices.Repeat([]string{unneededGroupPrompt}, 2), f.confirmed)
	assert.Equal(t, []string{"package lib32-a", "package lib32-b", "package lib32-c"}, agent.removed)
	assert.Contains(t, f.out.String(), "- 3 unneeded things\n")
	assert.Contains(t, f.out.String(), "  ✓ acidburn: package lib32-c\n")
}

func TestPrune_asksAboutEachOfAGroupOnRequest(t *testing.T) {
	f := newRunnerFixture(t, nil)
	var ignored []string
	f.runner.Compile = func(target, host.Facts) (compiled, error) {
		return compiled{
			resources: unneededResources,
			ignore: func(id, item string) error {
				ignored = append(ignored, id+" "+item)
				return nil
			},
		}, nil
	}
	answers := map[string][]string{
		unneededGroupPrompt: {"e"},
		"Remove package lib32-a from acidburn? [y=yes, n=no (default), i=ignore, p=preview] ": {"p", "y"},
		"Remove package lib32-b from acidburn? [y=yes, n=no (default), i=ignore] ":            {"i"},
		"Remove package lib32-c from acidburn? [y=yes, n=no (default), i=ignore] ":            {"n"},
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		answer := answers[prompt][0]
		answers[prompt] = answers[prompt][1:]
		return answer, nil
	}
	agent := unneededAgent()

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Len(t, f.confirmed, 5)
	assert.Equal(t, []string{"package lib32-a"}, agent.removed)
	assert.Equal(t, []string{"unneeded-packages package lib32-b"}, ignored)
	assert.Contains(t, f.out.String(), "\n    also removes: lib32-x, lib32-y\n")
	assert.Contains(t, f.out.String(), "  - acidburn: package lib32-c  kept\n")
}

func TestPrune_offersALoneMemberOfAGroupOnItsOwn(t *testing.T) {
	f := newRunnerFixture(t, unneededResources)
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return "y", nil
	}
	agent := unneededAgent()
	agent.leftovers["unneeded-packages"] = []string{"package lib32-a"}

	err := f.runner.Prune(t.Context(), []target{f.target("acidburn", agent)})

	require.NoError(t, err)
	assert.Equal(t, []string{"Remove package lib32-a from acidburn? [y=yes, n=no (default), p=preview] "}, f.confirmed)
	assert.Equal(t, []string{"package lib32-a"}, agent.removed)
}
