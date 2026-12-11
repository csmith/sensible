package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"chameth.com/sensible/internal/config"
)

// tailscale is a tailnet in Tailscale, reached with an OAuth client that has
// the policy_file and devices:core scopes.
type tailscale struct {
	url          string
	tailnet      string
	clientID     string
	clientSecret string
	client       *http.Client

	mu    sync.Mutex
	token string
}

func newTailscale(s config.TailscaleSettings) (*tailscale, error) {
	secret, err := s.OAuthClientSecret.Reveal()
	if err != nil {
		return nil, fmt.Errorf("sensible.yml: tailnet.tailscale.oauth_client_secret: %w", err)
	}
	tailnet := s.Tailnet
	if tailnet == "" {
		tailnet = "-"
	}
	return &tailscale{
		url:          "https://api.tailscale.com",
		tailnet:      tailnet,
		clientID:     s.OAuthClientID,
		clientSecret: secret,
		client:       providerClient(),
	}, nil
}

func (t *tailscale) Policy(ctx context.Context) ([]byte, string, error) {
	header, body, err := t.do(ctx, http.MethodGet, t.tailnetPath("acl"), nil, func(req *http.Request) {
		req.Header.Set("Accept", "application/hujson")
	})
	if err != nil {
		return nil, "", err
	}
	etag := header.Get("ETag")
	if etag == "" {
		return nil, "", errors.New("GET policy file: no ETag in the response")
	}
	return body, etag, nil
}

func (t *tailscale) ValidatePolicy(ctx context.Context, policy []byte) error {
	_, body, err := t.do(ctx, http.MethodPost, t.tailnetPath("acl", "validate"), policy, func(req *http.Request) {
		req.Header.Set("Content-Type", "application/hujson")
	})
	if err != nil {
		return err
	}
	var res struct {
		Message string `json:"message"`
		Data    []struct {
			User   string   `json:"user"`
			Errors []string `json:"errors"`
		} `json:"data"`
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return fmt.Errorf("validating policy file: %w", err)
	}
	if res.Message == "" {
		return nil
	}
	var msg strings.Builder
	msg.WriteString(res.Message)
	for _, d := range res.Data {
		msg.WriteString("; " + strings.Join(d.Errors, "; "))
	}
	return fmt.Errorf("the new policy file isn't valid: %s", msg.String())
}

// errPolicyChanged is returned when the policy file has been changed since
// it was read.
var errPolicyChanged = errors.New("the policy file has changed since it was planned; run apply again")

func (t *tailscale) SetPolicy(ctx context.Context, policy []byte, etag string) error {
	_, _, err := t.do(ctx, http.MethodPost, t.tailnetPath("acl"), policy, func(req *http.Request) {
		req.Header.Set("Content-Type", "application/hujson")
		req.Header.Set("Accept", "application/hujson")
		req.Header.Set("If-Match", etag)
	})
	var status statusError
	if errors.As(err, &status) && status.code == http.StatusPreconditionFailed {
		return errPolicyChanged
	}
	return err
}

func (t *tailscale) Nodes(ctx context.Context) ([]tailnetNode, error) {
	_, body, err := t.do(ctx, http.MethodGet, t.tailnetPath("devices")+"?fields=all", nil, nil)
	if err != nil {
		return nil, err
	}
	var res struct {
		Devices []struct {
			ID                string   `json:"id"`
			Name              string   `json:"name"`
			Addresses         []string `json:"addresses"`
			KeyExpiryDisabled bool     `json:"keyExpiryDisabled"`
			NodeKey           string   `json:"nodeKey"`
			TailnetLockError  string   `json:"tailnetLockError"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("listing devices: %w", err)
	}
	nodes := make([]tailnetNode, len(res.Devices))
	for i, d := range res.Devices {
		// The name is the node's MagicDNS name, which starts with its machine
		// name.
		name, _, _ := strings.Cut(d.Name, ".")
		nodes[i] = tailnetNode{
			id:                d.ID,
			name:              strings.ToLower(name),
			addresses:         d.Addresses,
			keyExpiryDisabled: d.KeyExpiryDisabled,
			nodeKey:           d.NodeKey,
			lockError:         d.TailnetLockError,
		}
	}
	return nodes, nil
}

func (t *tailscale) DisableKeyExpiry(ctx context.Context, id string) error {
	body := []byte(`{"keyExpiryDisabled":true}`)
	_, _, err := t.do(ctx, http.MethodPost, "/api/v2/device/"+url.PathEscape(id)+"/key", body, func(req *http.Request) {
		req.Header.Set("Content-Type", "application/json")
	})
	return err
}

func (t *tailscale) DeleteNode(ctx context.Context, id string) error {
	_, _, err := t.do(ctx, http.MethodDelete, "/api/v2/device/"+url.PathEscape(id), nil, nil)
	return err
}

func (t *tailscale) tailnetPath(elem ...string) string {
	return "/api/v2/tailnet/" + url.PathEscape(t.tailnet) + "/" + strings.Join(elem, "/")
}

type statusError struct {
	code int
	msg  string
}

func (e statusError) Error() string { return e.msg }

// do sends a request to the API with an access token, returning the
// response's headers and body, or an error if it wasn't a success.
func (t *tailscale) do(
	ctx context.Context,
	method, path string,
	body []byte,
	prepare func(*http.Request),
) (http.Header, []byte, error) {
	token, err := t.accessToken(ctx)
	if err != nil {
		return nil, nil, err
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.url+path, r)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if prepare != nil {
		prepare(req)
	}
	res, err := t.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		msg := res.Status
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &e) == nil && e.Message != "" {
			msg += ": " + e.Message
		}
		return nil, nil, statusError{code: res.StatusCode, msg: fmt.Sprintf("%s %s: %s", method, path, msg)}
	}
	return res.Header, b, nil
}

// accessToken gets an access token with the OAuth client's credentials the
// first time it's needed. It lasts an hour, longer than a run's calls to the
// API are spread over.
func (t *tailscale) accessToken(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" {
		return t.token, nil
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {t.clientID},
		"client_secret": {t.clientSecret},
	}
	req, err := http.NewRequestWithContext(ctx,
		http.MethodPost,
		t.url+"/api/v2/oauth/token",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := t.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("getting a Tailscale access token: %s", res.Status)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("getting a Tailscale access token: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("getting a Tailscale access token: the response has none")
	}
	t.token = out.AccessToken
	return t.token, nil
}
