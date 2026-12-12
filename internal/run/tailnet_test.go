package run

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tailscale/hujson"

	"chameth.com/sensible/internal/config"
)

type fakeTailnet struct {
	policy string
	etag   string
	// nodes are listed until apply starts, then joined as well.
	nodes, joined []tailnetNode
	applying      bool
	invalid       error
	setErr        error

	validated []string
	set       []string
	setETags  []string
	expiry    []string
	deleted   []string
}

func (f *fakeTailnet) Policy(context.Context) ([]byte, string, error) {
	return []byte(f.policy), f.etag, nil
}

func (f *fakeTailnet) ValidatePolicy(_ context.Context, policy []byte) error {
	f.validated = append(f.validated, string(policy))
	return f.invalid
}

func (f *fakeTailnet) SetPolicy(_ context.Context, policy []byte, etag string) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.set = append(f.set, string(policy))
	f.setETags = append(f.setETags, etag)
	return nil
}

func (f *fakeTailnet) Nodes(context.Context) ([]tailnetNode, error) {
	if f.applying {
		return append(f.nodes, f.joined...), nil
	}
	return f.nodes, nil
}

func (f *fakeTailnet) DisableKeyExpiry(_ context.Context, id string) error {
	f.expiry = append(f.expiry, id)
	return nil
}

func (f *fakeTailnet) DeleteNode(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return nil
}

func node(name, v4, v6 string) tailnetNode {
	return tailnetNode{
		id:                "id-" + name,
		name:              name,
		addresses:         []string{v4, v6},
		keyExpiryDisabled: true,
	}
}

var testNodes = map[string]tailnetNode{
	"app": node("app", "100.64.0.2", "fd7a:115c:a1e0::2"),
	"db":  node("db", "100.64.0.1", "fd7a:115c:a1e0::1"),
}

func grant(target string, ip []string, from ...string) config.TailnetGrant {
	return config.TailnetGrant{
		Target: target,
		IP:     ip, From: from,
		Source: "test",
	}
}

func TestUpdatePolicy_replacesOwnedSectionsAndKeepsTheRestAsWritten(t *testing.T) {
	declared := config.TailnetDeclared{
		Grants: []config.TailnetGrant{
			grant("db", []string{"tcp:5432"}, "app", "tag:ci"),
		},
		IPSets: map[string][]string{
			"trusted": {"db", "192.0.2.0/24"},
		},
	}

	live := readTestdata(t, "tailnet/live.hujson")

	u, errs := updatePolicy(live, declared, testNodes)

	require.Empty(t, errs)
	assert.Empty(t, u.waiting)
	assert.Equal(t, string(readTestdata(t, "tailnet/updated.hujson")), string(u.policy))
	require.Len(t, u.sections, 2)
	assert.Equal(t, "grants", u.sections[0].name)
	assert.Contains(t, string(live), "\"grants\": "+u.sections[0].before+",\n")
	assert.Equal(t, "ipsets", u.sections[1].name)
	assert.Empty(t, u.sections[1].before)
	_, err := hujson.Parse(u.policy)
	assert.NoError(t, err)
}

func TestUpdatePolicy_mergesSourcesOfGrantsWithTheSamePortsAndCapabilities(t *testing.T) {
	app := map[string][]any{
		"tailscale.com/cap/relay": {
			map[string]any{},
		},
	}
	declared := config.TailnetDeclared{
		Grants: []config.TailnetGrant{
			grant("db", []string{"tcp:5432"}, "app"),
			grant("db", []string{"tcp:5432"}, "tag:ci", "app"),
			grant("db", []string{"tcp:22"}, "autogroup:admin"),
			{
				Target: "db",
				App:    app,
				From:   []string{"tag:relay"},
			},
		},
	}

	u, errs := updatePolicy([]byte("{}"), declared, testNodes)

	require.Empty(t, errs)
	var policy struct {
		Grants []struct {
			Src []string         `json:"src"`
			IP  []string         `json:"ip"`
			App map[string][]any `json:"app"`
		} `json:"grants"`
	}
	std, err := hujson.Standardize(u.policy)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(std, &policy))
	require.Len(t, policy.Grants, 3)
	assert.Equal(t, []string{"tag:relay"}, policy.Grants[0].Src)
	assert.Equal(t, app["tailscale.com/cap/relay"], policy.Grants[0].App["tailscale.com/cap/relay"])
	assert.Equal(t, []string{"autogroup:admin"}, policy.Grants[1].Src)
	assert.Equal(t, []string{"tcp:22"}, policy.Grants[1].IP)
	assert.Equal(t, []string{"100.64.0.2", "fd7a:115c:a1e0::2", "tag:ci"}, policy.Grants[2].Src)
}

func TestUpdatePolicy_leavesSectionsNothingIsDeclaredForAlone(t *testing.T) {
	declared := config.TailnetDeclared{
		IPSets: map[string][]string{
			"servers": {"db"},
		},
	}

	u, errs := updatePolicy(readTestdata(t, "tailnet/live.hujson"), declared, testNodes)

	require.Empty(t, errs)
	require.Len(t, u.sections, 1)
	assert.Equal(t, "ipsets", u.sections[0].name)
	assert.Contains(t, string(u.policy), `{"src": ["*"], "dst": ["*"], "ip": ["*"]},`)
}

func TestUpdatePolicy_sectionsThatMeanTheSameAreLeftAsWritten(t *testing.T) {
	policy := `{
  // Kept as it is.
  "grants": [{"src": ["tag:ci"], "dst": ["100.64.0.1", "fd7a:115c:a1e0::1"], "ip": ["tcp:5432"]}],
}`
	declared := config.TailnetDeclared{
		Grants: []config.TailnetGrant{
			grant("db", []string{"tcp:5432"}, "tag:ci"),
		},
	}

	u, errs := updatePolicy([]byte(policy), declared, testNodes)

	require.Empty(t, errs)
	assert.Empty(t, u.sections)
	assert.Equal(t, policy, string(u.policy))
}

func TestUpdatePolicy_defersDeclaredNodesNotOnTheTailnet(t *testing.T) {
	declared := config.TailnetDeclared{
		Grants: []config.TailnetGrant{
			grant("db", []string{"tcp:5432"}, "app", "new"),
			grant("new", []string{"tcp:443"}, "app"),
			grant("db", []string{"tcp:22"}, "new"),
		},
		Nodes: map[string][]string{
			"new": {"services"},
		},
		IPSets: map[string][]string{
			"services": {"new"},
		},
	}

	u, errs := updatePolicy([]byte("{}"), declared, testNodes)

	require.Empty(t, errs)
	assert.Equal(t, []string{"new"}, u.waiting)
	text := string(u.policy)
	assert.Equal(t, 1, strings.Count(text, `"src"`))
	assert.NotContains(t, text, "tcp:443")
	assert.NotContains(t, text, "tcp:22")
	assert.Contains(t, text, `"ipset:services": [],`)
}

func TestUpdatePolicy_namingAnUnknownNodeIsAnError(t *testing.T) {
	declared := config.TailnetDeclared{
		Grants: []config.TailnetGrant{
			grant("db", []string{"tcp:5432"}, "ghost"),
		},
	}

	_, errs := updatePolicy([]byte("{}"), declared, testNodes)

	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "test names node ghost, which isn't on the tailnet")
}

func TestSplicePolicy_addsSectionsToAnEmptyPolicy(t *testing.T) {
	updated, sections, err := splicePolicy([]byte("{}"), map[string][]byte{"ipsets": []byte("{}")})

	require.NoError(t, err)
	assert.Len(t, sections, 1)
	assert.Contains(t, string(updated), "\n\t\"ipsets\": {},\n")
	std, err := hujson.Standardize(updated)
	require.NoError(t, err)
	assert.JSONEq(t, `{"ipsets": {}}`, string(std))
}

func tailnetFixture(t *testing.T, provider *fakeTailnet, declared config.TailnetDeclared) *runnerFixture {
	t.Helper()
	f := newRunnerFixture(t, testResources)
	f.runner.TailnetSettings = config.TailnetSettings{Provider: "tailscale"}
	f.runner.Tailnet = func(config.TailnetSettings) (tailnetProvider, error) { return provider, nil }
	f.runner.TailnetDeclared = func() (config.TailnetDeclared, error) { return declared, nil }
	f.runner.SaveTailnetState = func(config.TailnetState) error { return nil }
	return f
}

func TestExecute_tailnetIsPlannedAndAppliedAfterHosts(t *testing.T) {
	expiring := node("app", "100.64.0.2", "fd7a:115c:a1e0::2")
	expiring.keyExpiryDisabled = false
	unsigned := node("db", "100.64.0.1", "fd7a:115c:a1e0::1")
	unsigned.lockError, unsigned.nodeKey = "unsigned", "nodekey:abc"
	provider := &fakeTailnet{
		policy: "{}",
		etag:   `"v1"`,
		nodes:  []tailnetNode{expiring, unsigned, node("laptop", "100.64.0.9", "fd7a:115c:a1e0::9")},
	}
	f := tailnetFixture(
		t,
		provider,
		config.TailnetDeclared{
			Grants: []config.TailnetGrant{
				grant("db", []string{"tcp:5432"}, "app"),
			},
			Nodes: map[string][]string{"app": nil, "db": nil},
		},
	)
	var saved []config.TailnetState
	f.runner.SaveTailnetState = func(s config.TailnetState) error {
		saved = append(saved, s)
		return nil
	}

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{status: deferDocker}),
		},
		true,
	)

	require.NoError(t, err)
	out := f.out.String()
	assert.Contains(t, out, "> Resolving tailnet changes\n  + policy grants\n    @@ -0,0 +1,13 @@\n    +[\n")
	assert.Contains(t, out, "+\t\t\t\t\"100.64.0.2\", // app")
	assert.Contains(t, out, "  ~ node app  key expiry: on → off\n")
	assert.Contains(
		t,
		out,
		"node db isn't signed for tailnet lock (unsigned); sign it with `tailscale lock sign nodekey:abc`",
	)
	assert.Contains(t, out, "node laptop isn't in the configuration")
	assert.Contains(t, out, "3 changes on 2 targets")
	assert.Greater(
		t,
		strings.Index(out, "> Applying tailnet changes\n  ✓ policy file\n  ✓ node app key expiry\n"),
		strings.Index(out, "✓ service docker"),
	)
	require.Len(t, provider.set, 1)
	assert.Equal(t, provider.validated, provider.set)
	assert.Equal(t, []string{`"v1"`}, provider.setETags)
	assert.Equal(t, []string{"id-app"}, provider.expiry)
	assert.Equal(
		t,
		[]config.TailnetState{
			{
				Nodes: []string{"app", "db"},
			},
		},
		saved,
	)
}

func TestExecute_tailnetAddsNodesThatJoinDuringApply(t *testing.T) {
	joining := node("new", "100.64.0.3", "fd7a:115c:a1e0::3")
	joining.keyExpiryDisabled = false
	provider := &fakeTailnet{
		policy: "{}",
		nodes:  []tailnetNode{testNodes["db"]},
		joined: []tailnetNode{joining},
	}
	f := tailnetFixture(
		t,
		provider,
		config.TailnetDeclared{
			Grants: []config.TailnetGrant{
				grant("db", []string{"tcp:5432"}, "new"),
			},
			Nodes: map[string][]string{"new": nil},
		},
	)
	f.runner.Confirm = func(prompt string) (bool, error) {
		f.confirmed = append(f.confirmed, prompt)
		provider.applying = true
		return true, nil
	}

	err := f.runner.Execute(t.Context(), nil, false)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  + policy grants\n")
	assert.Contains(t, f.out.String(), "  ? node new  waiting to join the tailnet\n")
	assert.Equal(t, []string{"Apply 1 change on 1 target; 1 more will be checked during apply? [y/N] "}, f.confirmed)
	require.Len(t, provider.set, 1)
	assert.Contains(t, provider.set[0], `"100.64.0.3", // new`)
	assert.Equal(t, []string{"id-new"}, provider.expiry)
}

func TestExecute_tailnetNodesStillWaitingAreReported(t *testing.T) {
	provider := &fakeTailnet{
		policy: "{\"grants\": []}",
		nodes:  []tailnetNode{testNodes["db"]},
	}
	f := tailnetFixture(
		t,
		provider,
		config.TailnetDeclared{
			Grants: []config.TailnetGrant{
				grant("db", []string{"tcp:5432"}, "new"),
			},
			Nodes: map[string][]string{"new": nil},
		},
	)

	err := f.runner.Execute(t.Context(), nil, true)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "node new still hasn't joined the tailnet")
	assert.Empty(t, provider.set)
}

func TestExecute_tailnetErrorsPushNothing(t *testing.T) {
	provider := &fakeTailnet{
		policy: "{}",
		nodes:  []tailnetNode{testNodes["db"]},
	}
	f := tailnetFixture(
		t,
		provider,
		config.TailnetDeclared{
			Grants: []config.TailnetGrant{
				grant("db", []string{"tcp:5432"}, "tag:ci"),
				grant("db", []string{"tcp:22"}, "ghost"),
			},
		},
	)

	err := f.runner.Execute(t.Context(), nil, true)

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "names node ghost")
	assert.Empty(t, provider.validated)
	assert.Empty(t, provider.set)
}

func TestExecute_tailnetPolicyChangedSincePlanFails(t *testing.T) {
	f := tailnetFixture(
		t,
		&fakeTailnet{
			policy: "{}",
			nodes:  []tailnetNode{testNodes["db"]},
			setErr: errPolicyChanged,
		},
		config.TailnetDeclared{
			Grants: []config.TailnetGrant{
				grant("db", []string{"tcp:5432"}, "tag:ci"),
			},
		},
	)

	err := f.runner.Execute(t.Context(), nil, true)

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "policy file: the policy file has changed since it was planned")
}

func TestPrune_offersTailnetNodesNothingDeclares(t *testing.T) {
	provider := &fakeTailnet{
		nodes: []tailnetNode{
			testNodes["db"],
			node("old", "100.64.0.4", "fd7a:115c:a1e0::4"),
			node("phone", "100.64.0.5", "fd7a:115c:a1e0::5"),
			node("ignored", "100.64.0.6", "fd7a:115c:a1e0::6"),
		},
	}
	f := tailnetFixture(
		t,
		provider,
		config.TailnetDeclared{
			Nodes: map[string][]string{"db": nil},
		},
	)
	f.runner.TailnetState = config.TailnetState{
		Nodes:   []string{"db", "gone", "old"},
		Ignored: []string{"ignored"},
	}
	var saved []config.TailnetState
	f.runner.SaveTailnetState = func(s config.TailnetState) error {
		saved = append(saved, s)
		return nil
	}
	answers := map[string]string{
		"Remove node gone from the tailnet? [y=yes, n=no (default), f=forget] ":  "f",
		"Remove node old from the tailnet? [y=yes, n=no (default), f=forget] ":   "y",
		"Remove node phone from the tailnet? [y=yes, n=no (default), i=ignore] ": "i",
	}
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return answers[prompt], nil
	}

	require.NoError(t, f.runner.Prune(t.Context(), nil))

	assert.Equal(
		t,
		[]string{
			"Remove node gone from the tailnet? [y=yes, n=no (default), f=forget] ",
			"Remove node old from the tailnet? [y=yes, n=no (default), f=forget] ",
			"Remove node phone from the tailnet? [y=yes, n=no (default), i=ignore] ",
		},
		f.confirmed,
	)
	assert.Equal(t, []string{"id-old"}, provider.deleted)
	assert.Equal(
		t,
		[]config.TailnetState{
			{
				Nodes:   []string{"db", "old"},
				Ignored: []string{"ignored"},
			},
			{
				Nodes:   []string{"db"},
				Ignored: []string{"ignored"},
			},
			{
				Nodes:   []string{"db"},
				Ignored: []string{"ignored", "phone"},
			},
		},
		saved,
	)
}

func TestTailscale_talksToTheAPI(t *testing.T) {
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/api/v2/oauth/token" {
			form, _ := url.ParseQuery(string(body))
			assert.Equal(t, "id", form.Get("client_id"))
			assert.Equal(t, "secret", form.Get("client_secret"))
			assert.Equal(t, "client_credentials", form.Get("grant_type"))
			_, _ = w.Write([]byte(`{"access_token":"token"}`))
			return
		}
		assert.Equal(t, "Bearer token", r.Header.Get("Authorization"))
		requests = append(requests, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("If-Match")+" "+string(body))
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/tailnet/-/acl":
			assert.Equal(t, "application/hujson", r.Header.Get("Accept"))
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte("{} // policy"))
		case "POST /api/v2/tailnet/-/acl/validate":
			_, _ = w.Write([]byte(`{"message": "bad grant", "data": [{"errors": ["no such tag"]}]}`))
		case "POST /api/v2/tailnet/-/acl":
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"message": "precondition failed"}`))
		case "GET /api/v2/tailnet/-/devices":
			_, _ = w.Write(
				[]byte(`{"devices": [{"id": "1", "name": "App.example.ts.net", "addresses": ["100.64.0.2"],
				"keyExpiryDisabled": false, "nodeKey": "nodekey:1", "tailnetLockError": "unsigned"}]}`),
			)
		default:
		}
	}))
	t.Cleanup(srv.Close)
	ts := &tailscale{url: srv.URL, tailnet: "-", clientID: "id", clientSecret: "secret", client: srv.Client()}

	policy, etag, err := ts.Policy(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "{} // policy", string(policy))
	assert.Equal(t, `"v1"`, etag)
	require.EqualError(
		t,
		ts.ValidatePolicy(t.Context(), []byte("{}")),
		"the new policy file isn't valid: bad grant; no such tag",
	)
	require.ErrorIs(t, ts.SetPolicy(t.Context(), []byte("{}"), `"v1"`), errPolicyChanged)
	nodes, err := ts.Nodes(t.Context())
	require.NoError(t, err)
	assert.Equal(
		t,
		[]tailnetNode{{
			id:        "1",
			name:      "app",
			addresses: []string{"100.64.0.2"},
			nodeKey:   "nodekey:1",
			lockError: "unsigned",
		}},
		nodes,
	)
	require.NoError(t, ts.DisableKeyExpiry(t.Context(), "1"))
	require.NoError(t, ts.DeleteNode(t.Context(), "1"))
	assert.Equal(
		t,
		[]string{
			"GET /api/v2/tailnet/-/acl  ",
			"POST /api/v2/tailnet/-/acl/validate  {}",
			`POST /api/v2/tailnet/-/acl "v1" {}`,
			"GET /api/v2/tailnet/-/devices?fields=all  ",
			`POST /api/v2/device/1/key  {"keyExpiryDisabled":true}`,
			"DELETE /api/v2/device/1  ",
		},
		requests,
	)
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}
