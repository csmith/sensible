package run

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"chameth.com/sensible/internal/config"
	"chameth.com/sensible/internal/host"
)

type fakeSecret struct {
	ID       string `json:"id"`
	Prefix   string `json:"prefix"`
	IsActive bool   `json:"isActive"`
}

type fakeGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// fakePocketID is enough of Pocket ID's admin API for sensible, serving one
// user group per page. Like Pocket ID by default, it gives each new
// confidential client a secret of its own.
type fakePocketID struct {
	groups []fakeGroup

	mu      sync.Mutex
	clients map[string]map[string]any
	secrets map[string][]fakeSecret
	// logos are the uploaded logos' file names and contents, by client ID
	// and then "light" or "dark".
	logos map[string]map[string]string
	apis  map[string]*fakeAPI
	// grants are the clients' grants on each API, by API and client ID.
	grants map[string]map[string]fakeGrant
	// appConfig is the application configuration, by key.
	appConfig map[string]string
	requests  []string
	nextID    int
}

func newFakePocketID(t *testing.T) (*fakePocketID, *httptest.Server) {
	t.Helper()
	f := &fakePocketID{
		groups: []fakeGroup{
			{ID: "g1", Name: "admins"},
			{ID: "g2", Name: "family"},
		},
		clients: map[string]map[string]any{},
		secrets: map[string][]fakeSecret{},
		logos:   map[string]map[string]string{},
		apis:    map[string]*fakeAPI{},
		grants:  map[string]map[string]fakeGrant{},
		appConfig: map[string]string{
			"appName":          "Pocket ID",
			"smtpPassword":     "hunter2",
			"cimdUrlAllowlist": "[]",
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/user-groups", f.listGroups)
	mux.HandleFunc("POST /api/oidc/clients", f.create)
	mux.HandleFunc("GET /api/oidc/clients/{id}", f.client(f.get))
	mux.HandleFunc("PUT /api/oidc/clients/{id}", f.client(f.update))
	mux.HandleFunc("DELETE /api/oidc/clients/{id}", f.client(f.delete))
	mux.HandleFunc("PUT /api/oidc/clients/{id}/allowed-user-groups", f.client(f.setGroups))
	mux.HandleFunc("GET /api/oidc/clients/{id}/secrets", f.client(f.listSecrets))
	mux.HandleFunc("POST /api/oidc/clients/{id}/secrets", f.client(f.addSecret))
	mux.HandleFunc("DELETE /api/oidc/clients/{id}/secrets/{secret}", f.client(f.deleteSecret))
	mux.HandleFunc("POST /api/oidc/clients/{id}/logo", f.client(f.setLogo))
	mux.HandleFunc("GET /api/application-configuration/all", f.listAppConfig)
	mux.HandleFunc("PUT /api/application-configuration", f.replaceAppConfig)
	f.routeAPIs(mux)
	srv := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Api-Key") != "key" {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"Invalid API key"}`))
					return
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				f.requests = append(f.requests, r.Method+" "+r.URL.Path)
				mux.ServeHTTP(w, r)
			},
		),
	)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakePocketID) listGroups(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("pagination[page]"))
	writeJSON(
		w,
		http.StatusOK,
		map[string]any{
			"data":       f.groups[page-1 : page],
			"pagination": map[string]int{"currentPage": page, "totalPages": len(f.groups)},
		},
	)
}

func (f *fakePocketID) create(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	id := body["id"].(string)
	body["allowedUserGroups"] = []any{}
	f.clients[id] = body
	if body["isPublic"] != true {
		f.secrets[id] = append(f.secrets[id], fakeSecret{ID: "auto", Prefix: "AUTO", IsActive: true})
	}
	writeJSON(w, http.StatusCreated, body)
}

// client serves a request about an existing client.
func (f *fakePocketID) client(handle func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, ok := f.clients[id]; !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Record not found"})
			return
		}
		handle(w, r, id)
	}
}

func (f *fakePocketID) get(w http.ResponseWriter, _ *http.Request, id string) {
	writeJSON(w, http.StatusOK, f.clients[id])
}

func (f *fakePocketID) update(w http.ResponseWriter, r *http.Request, id string) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.clients[id] = body
	writeJSON(w, http.StatusOK, body)
}

func (f *fakePocketID) delete(w http.ResponseWriter, _ *http.Request, id string) {
	delete(f.clients, id)
	delete(f.secrets, id)
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakePocketID) setGroups(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		UserGroupIDs []string `json:"userGroupIds"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	groups := make([]any, 0, len(body.UserGroupIDs))
	for _, g := range body.UserGroupIDs {
		groups = append(groups, map[string]string{"id": g})
	}
	f.clients[id]["allowedUserGroups"] = groups
	writeJSON(w, http.StatusOK, f.clients[id])
}

func (f *fakePocketID) listSecrets(w http.ResponseWriter, _ *http.Request, id string) {
	writeJSON(w, http.StatusOK, append([]fakeSecret{}, f.secrets[id]...))
}

func (f *fakePocketID) addSecret(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Secret string `json:"secret"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.nextID++
	s := fakeSecret{ID: "s" + strconv.Itoa(f.nextID), Prefix: body.Secret[:4], IsActive: true}
	f.secrets[id] = append(f.secrets[id], s)
	writeJSON(w, http.StatusCreated, s)
}

func (f *fakePocketID) deleteSecret(w http.ResponseWriter, r *http.Request, id string) {
	f.secrets[id] = slices.DeleteFunc(f.secrets[id], func(s fakeSecret) bool { return s.ID == r.PathValue("secret") })
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakePocketID) setLogo(w http.ResponseWriter, r *http.Request, id string) {
	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	data, _ := io.ReadAll(file)
	theme, flag := "light", "hasLogo"
	if r.URL.Query().Get("light") == "false" {
		theme, flag = "dark", "hasDarkLogo"
	}
	if f.logos[id] == nil {
		f.logos[id] = map[string]string{}
	}
	f.logos[id][theme] = header.Filename + ": " + string(data)
	f.clients[id][flag] = true
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakePocketID) listAppConfig(w http.ResponseWriter, _ *http.Request) {
	vars := make([]map[string]any, 0, len(f.appConfig))
	for _, key := range slices.Sorted(maps.Keys(f.appConfig)) {
		vars = append(vars, map[string]any{"key": key, "value": f.appConfig[key], "type": "string", "isPublic": false})
	}
	writeJSON(w, http.StatusOK, vars)
}

func (f *fakePocketID) replaceAppConfig(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.appConfig = body
	w.WriteHeader(http.StatusOK)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// appSecretIDs are the IDs of the secrets of the client app.
func (f *fakePocketID) appSecretIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.secrets["app"]))
	for _, s := range f.secrets["app"] {
		ids = append(ids, s.ID)
	}
	return ids
}

const testSecret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// oidcFixture is a runner whose hosts declare the clients given for them,
// with sensible managing those in records, using a fake Pocket ID.
type oidcFixture struct {
	*runnerFixture
	pocketID *fakePocketID
	declared map[string]map[string]config.OIDCClientConfig
	records  map[string]map[string]config.SavedOIDCClient
	// declaredAPIs and apiRecords are the same for APIs.
	declaredAPIs map[string]map[string]config.OIDCAPIConfig
	apiRecords   map[string][]string
	saved        []string
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	pid, srv := newFakePocketID(t)
	f := &oidcFixture{
		runnerFixture: newRunnerFixture(t, testResources),
		pocketID:      pid,
		declared:      map[string]map[string]config.OIDCClientConfig{},
		records:       map[string]map[string]config.SavedOIDCClient{},
		declaredAPIs:  map[string]map[string]config.OIDCAPIConfig{},
		apiRecords:    map[string][]string{},
	}
	f.runner.OIDC = func(config.OIDCSettings) (oidcProvider, error) {
		return &pocketID{url: srv.URL, key: "key", client: srv.Client()}, nil
	}
	f.runner.OIDCOwners = map[string]map[string]config.SavedOIDCClient{}
	f.runner.SaveOIDCClient = func(host, id string, saved config.SavedOIDCClient) error {
		if f.records[host] == nil {
			f.records[host] = map[string]config.SavedOIDCClient{}
		}
		f.records[host][id] = saved
		return nil
	}
	f.runner.OIDCAPIOwners = map[string]string{}
	f.runner.Compile = func(tg target, _ host.Facts) (compiled, error) {
		if f.records[tg.name] == nil {
			f.records[tg.name] = map[string]config.SavedOIDCClient{}
		}
		records := f.records[tg.name]
		return compiled{
			resources:   testResources,
			oidcClients: f.declared[tg.name],
			oidcAPIs:    f.declaredAPIs[tg.name],
			oidc: oidcRecords{
				clients: maps.Clone(records),
				save: func(id string, saved config.SavedOIDCClient) error {
					records[id] = saved
					return nil
				},
				drop: func(id string) error {
					delete(records, id)
					return nil
				},
				apis: slices.Clone(f.apiRecords[tg.name]),
				saveAPI: func(identifier string) error {
					f.apiRecords[tg.name] = append(f.apiRecords[tg.name], identifier)
					return nil
				},
				dropAPI: func(identifier string) error {
					f.apiRecords[tg.name] = slices.DeleteFunc(
						f.apiRecords[tg.name],
						func(a string) bool { return a == identifier },
					)
					return nil
				},
			},
			save: func() error {
				f.saved = append(f.saved, tg.name)
				return nil
			},
		}, nil
	}
	return f
}

// manage records that sensible manages the client for acidburn.
func (f *oidcFixture) manage(id, secretID string) {
	if f.records["acidburn"] == nil {
		f.records["acidburn"] = map[string]config.SavedOIDCClient{}
	}
	f.records["acidburn"][id] = config.SavedOIDCClient{SecretID: secretID, URLs: testURLs()}
	f.runner.OIDCOwners[id] = map[string]config.SavedOIDCClient{"acidburn": f.records["acidburn"][id]}
}

// existing puts a client in Pocket ID with one secret, which is the test
// secret if secretID is "ours".
func (f *oidcFixture) existing(id string, settings map[string]any, secretID string) {
	client := map[string]any{
		"id":   id,
		"name": "App",
		"callbackURLs": []any{
			"https://app.example.com/callback",
		},
		"logoutCallbackURLs": nil,
		"isPublic":           false,
		"pkceEnabled":        false,
		"isGroupRestricted":  true,
		"allowedUserGroups": []any{
			map[string]any{"id": "g1", "name": "admins"},
		},
		"description": "Set by hand",
	}
	maps.Copy(client, settings)
	f.pocketID.clients[id] = client
	prefix := "OTHR"
	if secretID == "ours" {
		prefix = testSecret[:4]
	}
	f.pocketID.secrets[id] = []fakeSecret{
		{ID: secretID, Prefix: prefix, IsActive: true},
	}
}

var testClient = config.OIDCClientConfig{
	Name:         "App",
	CallbackURLs: config.Set{"https://app.example.com/callback"},
	Groups:       config.Set{"admins"},
	SecretValue:  testSecret,
}

// testURLs are the test client's URLs as they're recorded.
func testURLs() *config.SavedOIDCURLs {
	return &config.SavedOIDCURLs{Callback: testClient.CallbackURLs}
}

func TestExecute_oidcClientIsCreatedWithOnlySensiblesSecret(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	out := f.out.String()
	assert.Contains(t, out, "> Resolving OIDC changes\n  + client app\n")
	assert.Contains(t, out, "1 change on 1 target")
	assert.Contains(t, out, "> Applying OIDC changes\n  ✓ client app\n")
	assert.Equal(t, []string{"acidburn"}, f.saved, "the new secret is saved first")
	client := f.pocketID.clients["app"]
	assert.Equal(t, "App", client["name"])
	assert.Equal(t, true, client["isGroupRestricted"])
	assert.Equal(
		t,
		[]any{
			map[string]string{"id": "g1"},
		},
		client["allowedUserGroups"],
	)
	assert.Equal(t, []string{"s1"}, f.pocketID.appSecretIDs())
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "s1", URLs: testURLs()},
		},
		f.records["acidburn"],
	)
}

func TestExecute_oidcClientNeedsNoChange(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.existing("app", nil, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		false,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "> Resolving OIDC changes\n  ✓ 1 unchanged\n")
	assert.Contains(t, f.out.String(), "No changes\n")
}

func TestExecute_oidcClientIsUpdatedKeepingWhatSensibleDoesntManage(t *testing.T) {
	f := newOIDCFixture(t)
	changed := testClient
	changed.Name = "New name"
	changed.Groups = config.Set{"family", "admins"}
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": changed}
	f.existing("app", nil, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(
		t,
		f.out.String(),
		"> Resolving OIDC changes\n"+
			"  ~ client app  name: App → New name\n"+
			"  ~ client app  groups: admins → admins, family\n",
	)
	client := f.pocketID.clients["app"]
	assert.Equal(t, "New name", client["name"])
	assert.Equal(t, "Set by hand", client["description"])
	assert.Equal(
		t,
		[]any{
			map[string]string{"id": "g1"},
			map[string]string{"id": "g2"},
		},
		client["allowedUserGroups"],
	)
	assert.Equal(t, []string{"ours"}, f.pocketID.appSecretIDs())
	assert.NotContains(t, f.pocketID.requests, "POST /api/oidc/clients/app/secrets")
}

func TestExecute_oidcSecretIsReplacedWhenItDoesntMatch(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.existing("app", nil, "stale")
	f.manage("app", "stale")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(
		t,
		f.out.String(),
		"> Resolving OIDC changes\n  ~ client app  secret\n  - client app  1 other secret\n",
	)
	assert.Equal(t, []string{"s1"}, f.pocketID.appSecretIDs())
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "s1", URLs: testURLs()},
		},
		f.records["acidburn"],
	)
	assert.NotContains(t, f.pocketID.requests, "PUT /api/oidc/clients/app")
}

func TestExecute_oidcClientMadeByHandIsTakenOver(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{
		"app": {
			Name:         "App",
			CallbackURLs: config.Set{"https://app.example.com/callback"},
			Public:       true,
		},
	}
	f.existing(
		"app",
		map[string]any{
			"isGroupRestricted": false,
			"allowedUserGroups": []any{},
		},
		"hand",
	)

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(
		t,
		f.out.String(),
		"> Resolving OIDC changes\n"+
			"  ~ client app  public: false → true\n"+
			"  ~ client app  pkce: false → true\n"+
			"  - client app  1 other secret\n"+
			"  ~ client app  hosts: none → acidburn\n",
	)
	assert.Equal(t, true, f.pocketID.clients["app"]["isPublic"])
	assert.Empty(t, f.pocketID.appSecretIDs())
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "", URLs: testURLs()},
		},
		f.records["acidburn"],
	)
}

func TestExecute_oidcClientMovesBetweenHostsInTheSameRun(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["smarts"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.existing("app", nil, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
			f.target("smarts", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(
		t,
		f.out.String(),
		"  ~ client app  secret\n  - client app  1 other secret\n  ~ client app  hosts: acidburn → smarts\n",
	)
	assert.Empty(t, f.records["acidburn"])
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "s1", URLs: testURLs()},
		},
		f.records["smarts"],
	)
}

func TestExecute_oidcPlanErrors(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *oidcFixture)
		want  string
	}{
		{
			"unknown group",
			func(f *oidcFixture) {
				c := testClient
				c.Groups = config.Set{"nobody"}
				f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": c}
			},
			`client app: no user group named "nobody"`,
		},
		{
			"hosts disagree",
			func(f *oidcFixture) {
				c := testClient
				c.SkipConsent = true
				f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
				f.declared["smarts"] = map[string]config.OIDCClientConfig{"app": c}
			},
			"client app: acidburn and smarts set different skip_consent",
		},
		{
			"secrets differ",
			func(f *oidcFixture) {
				c := testClient
				c.SecretValue = "another-secret-value"
				f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
				f.declared["smarts"] = map[string]config.OIDCClientConfig{"app": c}
			},
			"client app: acidburn and smarts set different secret",
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				f := newOIDCFixture(t)
				tt.setup(f)

				err := f.runner.Execute(
					t.Context(),
					[]target{
						f.target("acidburn", &fakeAgent{}),
						f.target("smarts", &fakeAgent{}),
					},
					true,
				)

				require.ErrorIs(t, err, errFailed)
				assert.Contains(t, f.out.String(), tt.want)
				assert.Empty(t, f.pocketID.clients)
			},
		)
	}
}

func TestPocketID_reportsAPIErrors(t *testing.T) {
	_, srv := newFakePocketID(t)
	p := &pocketID{url: srv.URL, key: "wrong", client: srv.Client()}

	_, err := p.Groups(t.Context())

	assert.ErrorContains(
		t,
		err,
		"GET /api/user-groups?pagination%5Blimit%5D=100&pagination%5Bpage%5D=1: Invalid API key",
	)
}

func TestPrune_offersOIDCClientsNoLongerDeclared(t *testing.T) {
	f := newOIDCFixture(t)
	f.existing("old", nil, "ours")
	f.existing("kept", nil, "ours")
	f.manage("old", "ours")
	f.manage("kept", "ours")
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"kept": testClient}

	err := f.runner.Prune(t.Context(), []target{
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"Remove OIDC client old from acidburn? [y=yes, n=no (default), f=forget] "}, f.confirmed)
	assert.Contains(t, f.out.String(), "  ✓ acidburn: OIDC client old\n")
	assert.NotContains(t, f.pocketID.clients, "old")
	assert.Contains(t, f.pocketID.clients, "kept")
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"kept": {SecretID: "ours", URLs: testURLs()},
		},
		f.records["acidburn"],
	)
}

func TestPrune_forgetsOIDCClientsWithoutDeletingThem(t *testing.T) {
	f := newOIDCFixture(t)
	f.existing("old", nil, "ours")
	f.manage("old", "ours")
	f.runner.Ask = func(prompt string) (string, error) {
		f.confirmed = append(f.confirmed, prompt)
		return "f", nil
	}

	err := f.runner.Prune(t.Context(), []target{
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  - acidburn: OIDC client old  forgotten\n")
	assert.Contains(t, f.pocketID.clients, "old")
	assert.Empty(t, f.records["acidburn"])
}

func TestPrune_dropsOIDCClientsAlreadyGone(t *testing.T) {
	f := newOIDCFixture(t)
	f.manage("gone", "ours")

	err := f.runner.Prune(t.Context(), []target{
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Empty(t, f.records["acidburn"])
}

func TestExecute_oidcClientIsCreatedWithALaunchURLAndLogos(t *testing.T) {
	f := newOIDCFixture(t)
	c := testClient
	c.LaunchURL = "https://app.example.com"
	c.Logo, c.LogoData = "/config/roles/app/files/app.svg", []byte("<svg/>")
	c.DarkLogo, c.DarkLogoData = "/config/roles/app/files/app-dark.png", []byte("PNG")
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": c}

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "> Resolving OIDC changes\n  + client app\n")
	assert.Equal(t, "https://app.example.com", f.pocketID.clients["app"]["launchURL"])
	assert.Equal(t, map[string]string{"light": "app.svg: <svg/>", "dark": "app-dark.png: PNG"}, f.pocketID.logos["app"])
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "s1", Logo: testHash("<svg/>"), DarkLogo: testHash("PNG"), URLs: testURLs()},
		},
		f.records["acidburn"],
	)
}

func testHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestExecute_oidcLaunchURLIsLeftAloneUnlessDeclared(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.existing("app", map[string]any{"launchURL": "https://by.hand"}, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "✓ 1 unchanged\n")

	changed := testClient
	changed.Name = "New name"
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": changed}
	f.out.Reset()

	err = f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Equal(t, "https://by.hand", f.pocketID.clients["app"]["launchURL"])
}

func TestExecute_oidcLaunchURLIsChanged(t *testing.T) {
	f := newOIDCFixture(t)
	c := testClient
	c.LaunchURL = "https://app.example.com"
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": c}
	f.existing("app", map[string]any{"launchURL": "https://by.hand"}, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  ~ client app  launch_url: https://by.hand → https://app.example.com\n")
	assert.Equal(t, "https://app.example.com", f.pocketID.clients["app"]["launchURL"])
}

func TestExecute_oidcLogoIsOnlyUploadedWhenItsNotTheOneSensibleUploaded(t *testing.T) {
	tests := []struct {
		name     string
		data     string
		recorded string
		has      bool
		upload   bool
	}{
		{"same logo", "<svg/>", testHash("<svg/>"), true, false},
		{"changed logo", "<svg>new</svg>", testHash("<svg/>"), true, true},
		{"logo removed by hand", "<svg/>", testHash("<svg/>"), false, true},
		{"logo set by hand", "<svg/>", "", true, true},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				f := newOIDCFixture(t)
				c := testClient
				c.Logo, c.LogoData = "/config/roles/app/files/app.svg", []byte(tt.data)
				f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": c}
				f.existing("app", map[string]any{"hasLogo": tt.has, "hasDarkLogo": true}, "ours")
				f.records["acidburn"] = map[string]config.SavedOIDCClient{
					"app": {SecretID: "ours", Logo: tt.recorded, DarkLogo: "dark", URLs: testURLs()},
				}
				f.runner.OIDCOwners["app"] = map[string]config.SavedOIDCClient{"acidburn": f.records["acidburn"]["app"]}

				err := f.runner.Execute(
					t.Context(),
					[]target{
						f.target("acidburn", &fakeAgent{}),
					},
					true,
				)

				require.NoError(t, err)
				if !tt.upload {
					assert.Contains(t, f.out.String(), "✓ 1 unchanged\n")
					assert.Empty(t, f.pocketID.logos)
					return
				}
				assert.Contains(t, f.out.String(), "> Resolving OIDC changes\n  ~ client app  logo\n")
				assert.Equal(t, map[string]string{"light": "app.svg: " + tt.data}, f.pocketID.logos["app"])
				assert.Equal(
					t,
					map[string]config.SavedOIDCClient{
						"app": {SecretID: "ours", Logo: testHash(tt.data), DarkLogo: "dark", URLs: testURLs()},
					},
					f.records["acidburn"],
				)
				assert.NotContains(t, f.pocketID.requests, "PUT /api/oidc/clients/app")
			},
		)
	}
}

func TestExecute_oidcClientIsCreatedSkippingConsent(t *testing.T) {
	f := newOIDCFixture(t)
	c := testClient
	c.SkipConsent = true
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": c}

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Equal(t, true, f.pocketID.clients["app"]["skipConsent"])
}

func TestExecute_oidcSkipConsentSetByHandIsPutBack(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.existing("app", map[string]any{"skipConsent": true}, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "> Resolving OIDC changes\n  ~ client app  skip_consent: true → false\n")
	assert.Equal(t, false, f.pocketID.clients["app"]["skipConsent"])
}

// shareApp records that sensible manages app, with our secret, for each
// host.
func (f *oidcFixture) shareApp(hosts ...string) {
	for _, h := range hosts {
		if f.records[h] == nil {
			f.records[h] = map[string]config.SavedOIDCClient{}
		}
		f.records[h]["app"] = config.SavedOIDCClient{SecretID: "ours"}
	}
	f.runner.OIDCOwners["app"] = map[string]config.SavedOIDCClient{}
	for _, h := range hosts {
		f.runner.OIDCOwners["app"][h] = f.records[h]["app"]
	}
}

// withCallback is the test client with another callback URL.
func withCallback(url string) config.OIDCClientConfig {
	c := testClient
	c.CallbackURLs = config.Set{url}
	return c
}

func TestExecute_oidcClientDeclaredByTwoHostsHasBothCallbacks(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["smarts"] = map[string]config.OIDCClientConfig{"app": withCallback("https://b.example.com/cb")}
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": withCallback("https://a.example.com/cb")}

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("smarts", &fakeAgent{}),
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "> Resolving OIDC changes\n  + client app\n")
	assert.Equal(
		t,
		[]any{"https://a.example.com/cb", "https://b.example.com/cb"},
		f.pocketID.clients["app"]["callbackURLs"],
	)
	assert.Equal(t, []string{"s1"}, f.pocketID.appSecretIDs())
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {
				SecretID: "s1",
				URLs: &config.SavedOIDCURLs{
					Callback: []string{"https://a.example.com/cb"},
				},
			},
		},
		f.records["acidburn"],
	)
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {
				SecretID: "s1",
				URLs: &config.SavedOIDCURLs{
					Callback: []string{"https://b.example.com/cb"},
				},
			},
		},
		f.records["smarts"],
	)
}

func TestExecute_oidcClientGainsAHost(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.declared["smarts"] = map[string]config.OIDCClientConfig{"app": withCallback("https://b.example.com/cb")}
	f.existing("app", nil, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
			f.target("smarts", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(
		t,
		f.out.String(),
		"  ~ client app  callback_urls: https://app.example.com/callback → "+
			"https://app.example.com/callback, https://b.example.com/cb\n",
	)
	assert.Contains(t, f.out.String(), "  ~ client app  hosts: acidburn → acidburn, smarts\n")
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {
				SecretID: "s1",
				URLs: &config.SavedOIDCURLs{
					Callback: []string{"https://b.example.com/cb"},
				},
			},
		},
		f.records["smarts"],
	)
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "s1", URLs: testURLs()},
		},
		f.records["acidburn"],
	)
}

func TestExecute_oidcClientLosesAHost(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": testClient}
	f.existing(
		"app",
		map[string]any{
			"callbackURLs": []any{"https://app.example.com/callback", "https://b.example.com/cb"},
		},
		"ours",
	)
	f.shareApp("acidburn", "smarts")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
			f.target("smarts", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  ~ client app  hosts: acidburn, smarts → acidburn\n")
	assert.Equal(t, []any{"https://app.example.com/callback"}, f.pocketID.clients["app"]["callbackURLs"])
	assert.Empty(t, f.records["smarts"])
	assert.Contains(t, f.records["acidburn"], "app")
}

func TestExecute_oidcClientLosesItsCallbackURLs(t *testing.T) {
	f := newOIDCFixture(t)
	machine := testClient
	machine.CallbackURLs = nil
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": machine}
	f.existing("app", nil, "ours")
	f.manage("app", "ours")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  ~ client app  callback_urls: https://app.example.com/callback → none\n")
	assert.Equal(t, []any{}, f.pocketID.clients["app"]["callbackURLs"])
}

// shareRecorded records that sensible manages app, with our secret, for
// each host, with the callback URL given for it.
func (f *oidcFixture) shareRecorded(urls map[string]string) {
	f.runner.OIDCOwners["app"] = map[string]config.SavedOIDCClient{}
	for h, url := range urls {
		saved := config.SavedOIDCClient{
			SecretID: "ours",
			URLs: &config.SavedOIDCURLs{
				Callback: []string{url},
			},
		}
		f.records[h] = map[string]config.SavedOIDCClient{"app": saved}
		f.runner.OIDCOwners["app"][h] = saved
	}
}

func TestExecute_oidcClientSharedWithAHostOutsideTheRunKeepsItsURLs(t *testing.T) {
	f := newOIDCFixture(t)
	c := withCallback("https://a.example.com/new")
	c.Name = "Renamed"
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": c}
	f.existing(
		"app",
		map[string]any{
			"callbackURLs": []any{"https://a.example.com/old", "https://b.example.com/cb"},
		},
		"ours",
	)
	f.shareRecorded(map[string]string{"acidburn": "https://a.example.com/old", "smarts": "https://b.example.com/cb"})

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(
		t,
		f.out.String(),
		"  ~ client app  callback_urls: https://a.example.com/old, https://b.example.com/cb → "+
			"https://a.example.com/new, https://b.example.com/cb\n",
	)
	assert.Equal(
		t,
		[]any{"https://a.example.com/new", "https://b.example.com/cb"},
		f.pocketID.clients["app"]["callbackURLs"],
	)
	assert.Equal(t, "Renamed", f.pocketID.clients["app"]["name"])
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {
				SecretID: "ours",
				URLs: &config.SavedOIDCURLs{
					Callback: []string{"https://a.example.com/new"},
				},
			},
		},
		f.records["acidburn"],
	)
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {
				SecretID: "ours",
				URLs: &config.SavedOIDCURLs{
					Callback: []string{"https://b.example.com/cb"},
				},
			},
		},
		f.records["smarts"],
	)
}

func TestExecute_oidcClientSharedWithAHostThatFailsToPlanKeepsItsURLs(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": withCallback("https://a.example.com/new")}
	f.existing(
		"app",
		map[string]any{
			"callbackURLs": []any{"https://a.example.com/old", "https://b.example.com/cb"},
		},
		"ours",
	)
	f.shareRecorded(map[string]string{"acidburn": "https://a.example.com/old", "smarts": "https://b.example.com/cb"})

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
			{name: "smarts", err: errors.New("no credentials")},
		},
		true,
	)

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "  ✓ client app\n")
	assert.Equal(
		t,
		[]any{"https://a.example.com/new", "https://b.example.com/cb"},
		f.pocketID.clients["app"]["callbackURLs"],
	)
	assert.Equal(
		t,
		&config.SavedOIDCURLs{
			Callback: []string{"https://b.example.com/cb"},
		},
		f.records["smarts"]["app"].URLs,
	)
}

func TestExecute_oidcClientOnlyAHostThatFailsToPlanHadIsLeftAlone(t *testing.T) {
	f := newOIDCFixture(t)
	f.existing("app", nil, "ours")
	f.shareRecorded(map[string]string{"smarts": "https://app.example.com/callback"})

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
			{name: "smarts", err: errors.New("no credentials")},
		},
		true,
	)

	require.ErrorIs(t, err, errFailed)
	assert.NotContains(t, f.out.String(), "OIDC")
	assert.Contains(t, f.records["smarts"], "app")
	assert.Equal(t, []any{"https://app.example.com/callback"}, f.pocketID.clients["app"]["callbackURLs"])
}

func TestExecute_oidcClientSharedWithAHostOutsideTheRunNeedsNoChange(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": withCallback("https://a.example.com/cb")}
	f.existing(
		"app",
		map[string]any{
			"callbackURLs": []any{"https://a.example.com/cb", "https://b.example.com/cb"},
		},
		"ours",
	)
	f.shareRecorded(map[string]string{"acidburn": "https://a.example.com/cb", "smarts": "https://b.example.com/cb"})

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "> Resolving OIDC changes\n  ✓ 1 unchanged\n")
}

func TestExecute_oidcClientSharedBeforeURLsWereRecordedKeepsTheOthers(t *testing.T) {
	f := newOIDCFixture(t)
	f.declared["acidburn"] = map[string]config.OIDCClientConfig{"app": withCallback("https://a.example.com/cb")}
	f.existing(
		"app",
		map[string]any{
			"callbackURLs": []any{"https://a.example.com/cb", "https://b.example.com/cb"},
		},
		"ours",
	)
	f.shareApp("acidburn", "smarts")

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.NoError(t, err)
	assert.Contains(t, f.out.String(), "  ~ client app  record callback URLs\n")
	assert.Equal(
		t,
		[]any{"https://a.example.com/cb", "https://b.example.com/cb"},
		f.pocketID.clients["app"]["callbackURLs"],
	)
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {
				SecretID: "ours",
				URLs: &config.SavedOIDCURLs{
					Callback: []string{"https://a.example.com/cb"},
				},
			},
		},
		f.records["acidburn"],
	)
	assert.Equal(
		t,
		map[string]config.SavedOIDCClient{
			"app": {SecretID: "ours"},
		},
		f.records["smarts"],
	)
}

func TestExecute_oidcClientDroppedWhileSharedWithAHostOutsideTheRun(t *testing.T) {
	tests := []struct {
		name     string
		recorded bool
	}{
		{"URLs recorded", true},
		{"URLs not recorded", false},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				f := newOIDCFixture(t)
				f.existing(
					"app",
					map[string]any{
						"callbackURLs": []any{"https://a.example.com/cb", "https://b.example.com/cb"},
					},
					"ours",
				)
				f.shareRecorded(
					map[string]string{"acidburn": "https://a.example.com/cb", "smarts": "https://b.example.com/cb"},
				)
				if !tt.recorded {
					f.runner.OIDCOwners["app"]["smarts"] = config.SavedOIDCClient{SecretID: "ours"}
				}

				err := f.runner.Execute(
					t.Context(),
					[]target{
						f.target("acidburn", &fakeAgent{}),
					},
					true,
				)

				require.NoError(t, err)
				assert.Contains(
					t,
					f.out.String(),
					"> Resolving OIDC changes\n"+
						"  ~ client app  callback_urls: https://a.example.com/cb, https://b.example.com/cb → "+
						"https://b.example.com/cb\n"+
						"  ~ client app  hosts: acidburn, smarts → smarts\n",
				)
				assert.Equal(t, []any{"https://b.example.com/cb"}, f.pocketID.clients["app"]["callbackURLs"])
				assert.Empty(t, f.records["acidburn"])
				assert.Contains(t, f.records["smarts"], "app")
			},
		)
	}
}

func TestPrune_oidcClientIsKeptWhileAnotherHostMayDeclareIt(t *testing.T) {
	tests := []struct {
		name    string
		targets []string
		smarts  bool
	}{
		{
			"other host outside the run",
			[]string{"acidburn"},
			false,
		},
		{
			"other host declares it",
			[]string{"acidburn", "smarts"},
			true,
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				f := newOIDCFixture(t)
				f.existing("app", nil, "ours")
				f.shareApp("acidburn", "smarts")
				if tt.smarts {
					f.declared["smarts"] = map[string]config.OIDCClientConfig{"app": testClient}
				}
				var targets []target
				for _, name := range tt.targets {
					targets = append(targets, f.target(name, &fakeAgent{}))
				}

				err := f.runner.Prune(t.Context(), targets)

				require.NoError(t, err)
				assert.Empty(t, f.confirmed)
				assert.Contains(t, f.pocketID.clients, "app")
			},
		)
	}
}

func TestPrune_oidcClientNoHostDeclaresIsOfferedOnce(t *testing.T) {
	f := newOIDCFixture(t)
	f.existing("app", nil, "ours")
	f.shareApp("acidburn", "smarts")

	err := f.runner.Prune(t.Context(), []target{
		f.target("smarts", &fakeAgent{}),
		f.target("acidburn", &fakeAgent{}),
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"Remove OIDC client app from acidburn? [y=yes, n=no (default), f=forget] "}, f.confirmed)
	assert.NotContains(t, f.pocketID.clients, "app")
	assert.Empty(t, f.records["acidburn"])
	assert.Empty(t, f.records["smarts"])
}

func TestExecute_oidcMetadataDocumentURLs(t *testing.T) {
	tests := []struct {
		name     string
		existing string
		urls     *config.Set
		want     string
		after    string
	}{
		{
			"turned on",
			"[]",
			&config.Set{"https://chatgpt.com/oauth/*", "https://claude.ai/client.json"},
			"> Resolving OIDC changes\n" +
				"  ~ metadata_document_urls: none → https://chatgpt.com/oauth/*, https://claude.ai/client.json\n",
			`["https://chatgpt.com/oauth/*","https://claude.ai/client.json"]`,
		},
		{
			"turned off",
			`["https://chatgpt.com/oauth/client.json"]`,
			&config.Set{},
			"> Resolving OIDC changes\n  ~ metadata_document_urls: https://chatgpt.com/oauth/client.json → none\n",
			"[]",
		},
		{
			"already as declared",
			`["https://chatgpt.com/oauth/client.json"]`,
			&config.Set{"https://chatgpt.com/oauth/client.json"},
			"> Resolving OIDC changes\n  ✓ 1 unchanged\n",
			`["https://chatgpt.com/oauth/client.json"]`,
		},
		{
			"left out",
			`["https://chatgpt.com/oauth/client.json"]`,
			nil,
			"No changes\n",
			`["https://chatgpt.com/oauth/client.json"]`,
		},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				f := newOIDCFixture(t)
				f.pocketID.appConfig["cimdUrlAllowlist"] = tt.existing
				f.runner.OIDCSettings.PocketID.MetadataDocumentURLs = tt.urls

				err := f.runner.Execute(
					t.Context(),
					[]target{
						f.target("acidburn", &fakeAgent{}),
					},
					true,
				)

				require.NoError(t, err)
				assert.Contains(t, f.out.String(), tt.want)
				assert.Equal(
					t,
					map[string]string{
						"appName":          "Pocket ID",
						"smtpPassword":     "hunter2",
						"cimdUrlAllowlist": tt.after,
					},
					f.pocketID.appConfig,
					"the rest of the configuration is kept",
				)
				if tt.urls == nil {
					assert.Empty(t, f.pocketID.requests)
				}
			},
		)
	}
}

func TestExecute_oidcMetadataDocumentURLsNeedPocketID213(t *testing.T) {
	f := newOIDCFixture(t)
	delete(f.pocketID.appConfig, "cimdUrlAllowlist")
	f.runner.OIDCSettings.PocketID.MetadataDocumentURLs = &config.Set{"https://chatgpt.com/oauth/client.json"}

	err := f.runner.Execute(
		t.Context(),
		[]target{
			f.target("acidburn", &fakeAgent{}),
		},
		true,
	)

	require.ErrorIs(t, err, errFailed)
	assert.Contains(t, f.out.String(), "metadata_document_urls: metadata documents need Pocket ID 2.13 or later")
}
