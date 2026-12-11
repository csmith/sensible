package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"chameth.com/x/file"
	"filippo.io/age"
	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"golang.org/x/crypto/ssh"

	"chameth.com/sensible/internal/host"
)

// Inventory is the hosts merged from hosts.d.
type Inventory struct {
	Hosts map[string]HostEntry
}

type HostEntry struct {
	// Address is the host's public or LAN address, optionally with a port. The
	// machine the controller runs on is reached over loopback instead, using
	// the same port, so it can leave this empty.
	Address string `yaml:"address"`
	// DNSName gets A and AAAA records for the host's default addresses.
	// Empty disables DNS management for the host.
	DNSName string `yaml:"dns_name"`
	// HostKeys are the host's SSH public keys, which connections must match.
	HostKeys HostKeys `yaml:"host_keys"`
	// Roles are the host's roles, each with the parameters the host sets.
	Roles map[string]RoleParams `yaml:"roles"`
	// Traits are facts about the host, such as its hardware, that pick
	// roles' variant files.
	Traits map[string]string `yaml:"traits"`
	// Snippets are added after its roles' snippets of the same name.
	Snippets map[string][]string `yaml:"snippets"`
	// SSHKey is an OpenSSH-format private key for the sensible account. A
	// host without one hasn't been bootstrapped.
	SSHKey       Secret    `yaml:"ssh_key"`
	SudoPassword Secret    `yaml:"sudo_password"`
	Rotated      time.Time `yaml:"rotated"`
	// PendingSSHKey and PendingSudoPassword are credentials bootstrap saved
	// before giving them to the host. They're tried when SSHKey and
	// SudoPassword are rejected, as a bootstrap that stopped part way may
	// have left the host with them.
	PendingSSHKey       Secret `yaml:"pending_ssh_key"`
	PendingSudoPassword Secret `yaml:"pending_sudo_password"`
	// Generated are the values of the host's !generated tags, by stack and
	// name.
	Generated map[string]map[string]Secret `yaml:"generated"`
	// Certs are the certificates issued to the host, by name.
	Certs map[string]savedCert `yaml:"certs"`
	// Ignored are leftovers that are meant to stay on the host, as items by
	// the ID of the resource that lists them.
	Ignored map[string][]string `yaml:"ignored"`
	// OIDCClients are the OIDC provider's clients sensible created for the
	// host.
	OIDCClients map[string]SavedOIDCClient `yaml:"oidc_clients"`
	// OIDCAPIs are the identifiers of the OIDC provider's APIs sensible
	// manages for the host.
	OIDCAPIs Set `yaml:"oidc_apis"`
}

// SavedOIDCClient is what sensible registered with an OIDC client it
// manages: the ID of its secret, if any, the SHA-256 hashes of the logos it
// uploaded, in hex, and the callback URLs the host declared when it was last
// applied, which are nil if they weren't recorded.
type SavedOIDCClient struct {
	SecretID string         `yaml:"secret_id"`
	Logo     string         `yaml:"logo"`
	DarkLogo string         `yaml:"dark_logo"`
	URLs     *SavedOIDCURLs `yaml:"urls"`
}

// SavedOIDCURLs are a host's callback and logout callback URLs for a client.
type SavedOIDCURLs struct {
	Callback []string `yaml:"callback"`
	Logout   []string `yaml:"logout"`
}

// UnmarshalYAML also takes a bare secret ID, which is how a client without
// logos is written.
func (s *SavedOIDCClient) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	if str, ok := node.(*ast.StringNode); ok {
		*s = SavedOIDCClient{SecretID: str.Value}
		return nil
	}
	type plain SavedOIDCClient
	return decode(ctx, node, (*plain)(s))
}

func (s SavedOIDCClient) yaml() string {
	if s.Logo == "" && s.DarkLogo == "" && s.URLs == nil {
		return strconv.Quote(s.SecretID)
	}
	out := fmt.Sprintf(
		"{secret_id: %s, logo: %s, dark_logo: %s",
		strconv.Quote(s.SecretID),
		strconv.Quote(s.Logo),
		strconv.Quote(s.DarkLogo),
	)
	if s.URLs != nil {
		var lists []string
		for _, l := range []struct {
			key  string
			urls []string
		}{
			{"callback", s.URLs.Callback},
			{"logout", s.URLs.Logout},
		} {
			if len(l.urls) == 0 {
				continue
			}
			quoted := make([]string, len(l.urls))
			for i, u := range l.urls {
				quoted[i] = strconv.Quote(u)
			}
			lists = append(lists, l.key+": ["+strings.Join(quoted, ", ")+"]")
		}
		out += ", urls: {" + strings.Join(lists, ", ") + "}"
	}
	return out + "}"
}

// HostKeys drops duplicate keys, as a key is often in both a hand-written
// file and the state file.
type HostKeys []HostKey

func (k *HostKeys) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	var keys []HostKey
	if err := decode(ctx, node, &keys); err != nil {
		return err
	}
	*k = nil
	for _, key := range keys {
		if !slices.ContainsFunc(*k, func(o HostKey) bool { return bytes.Equal(o.Marshal(), key.Marshal()) }) {
			*k = append(*k, key)
		}
	}
	return nil
}

// HostKey is an SSH public key written as in authorized_keys.
type HostKey struct {
	ssh.PublicKey
}

func (k *HostKey) UnmarshalText(b []byte) error {
	key, _, _, rest, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return fmt.Errorf("invalid host key %q: %w", b, err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("invalid host key %q: expected a single key", b)
	}
	k.PublicKey = key
	return nil
}

func (k HostKey) String() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey)))
}

// Set is a list whose duplicates are dropped, keeping the first of each.
// Lists merged from several roles concatenate, so a plain []string keeps
// every role's copy of an item.
type Set []string

func (s *Set) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	var items []string
	if err := decode(ctx, node, &items); err != nil {
		return err
	}
	*s = nil
	for _, item := range items {
		if !slices.Contains(*s, item) {
			*s = append(*s, item)
		}
	}
	return nil
}

// Command is a program and its arguments. Unlike other lists, roles setting
// it differently conflict, and an OS variant replaces it.
type Command []string

// Config is one host's configuration, merged from its roles. A nil module
// is one no role mentions, which doesn't run.
type Config struct {
	AptRepos    map[string]AptRepoConfig    `yaml:"apt_repos"`
	PacmanRepos map[string]PacmanRepoConfig `yaml:"pacman_repos"`
	Packages    *PackagesConfig             `yaml:"packages"`
	AUR         *AURConfig                  `yaml:"aur"`
	Users       map[string]UserConfig       `yaml:"users"`
	Sudoers     map[string]Set              `yaml:"sudoers"`
	PamRSSH     *PamRSSHConfig              `yaml:"pam_rssh"`
	SSHD        *SSHDConfig                 `yaml:"sshd"`
	Tailscale   *TailscaleConfig            `yaml:"tailscale"`
	Firewall    *FirewallConfig             `yaml:"firewall"`
	Docker      *DockerConfig               `yaml:"docker"`
	Vim         *VimConfig                  `yaml:"vim"`
	QuietLogin  *QuietLoginConfig           `yaml:"quiet_login"`
	Hostname    *HostnameConfig             `yaml:"hostname"`
	Timezone    *TimezoneConfig             `yaml:"timezone"`
	Locale      *LocaleConfig               `yaml:"locale"`
	Keyboard    *KeyboardConfig             `yaml:"keyboard"`
	NTP         *NTPConfig                  `yaml:"ntp"`
	Jobs        map[string]JobConfig        `yaml:"jobs"`
	Backups     map[string]BackupConfig     `yaml:"backups"`
	Restic      *ResticConfig               `yaml:"restic"`
	Certs       map[string]CertConfig       `yaml:"certs"`
	Remove      *RemoveConfig               `yaml:"remove"`
	// SSHKnownHosts writes the keys pinned for the inventory's hosts to the
	// system-wide known_hosts.
	SSHKnownHosts bool `yaml:"ssh_known_hosts"`
	// Directories are made before Files, so files can go in them.
	Directories []DirectoryConfig `yaml:"directories"`
	Files       []FileConfig      `yaml:"files"`
	// Checkouts are git repositories kept at a commit.
	Checkouts []CheckoutConfig        `yaml:"checkouts"`
	Services  map[string]ServiceState `yaml:"services"`
	// UserServices are users' systemd user units, by user.
	UserServices map[string]map[string]ServiceState `yaml:"user_services"`
	Xfconf       []XfconfConfig                     `yaml:"xfconf"`
	Dconf        []DconfConfig                      `yaml:"dconf"`
	Leftovers    *LeftoversConfig                   `yaml:"leftovers"`
	// Snippets are pieces of text, by name, for templated files to use.
	// Roles' lists concatenate in role name order.
	Snippets map[string][]string `yaml:"snippets"`
	// OIDCClients are the OIDC provider's clients, by client ID. They're set
	// up from the controller, not on the host.
	OIDCClients map[string]OIDCClientConfig `yaml:"oidc_clients"`
	// OIDCAPIs are the OIDC provider's APIs, by identifier, which are also
	// set up from the controller.
	OIDCAPIs map[string]OIDCAPIConfig `yaml:"oidc_apis"`
	// TailnetGrants and TailnetNodes are the tailnet's grants, by what's
	// reached, and the nodes the host's roles bring onto it. They're set up
	// from the controller, from every host's roles: see TailnetDeclared.
	TailnetGrants map[string][]TailnetGrantConfig `yaml:"tailnet_grants"`
	TailnetNodes  map[string]TailnetNodeConfig    `yaml:"tailnet_nodes"`
	// Stacks come from the host's roles that have a docker-compose.yml,
	// rather than from a module, and are in name order.
	Stacks []Stack `yaml:"-"`
	// Generated are the !generated values of the host's roles that use them
	// or have them saved, in name order.
	Generated []GeneratedValues `yaml:"-"`
	// oidcSecrets are the values of the OIDC clients' !generated secrets, by
	// client ID.
	oidcSecrets map[string]string
	// Parents are in name order.
	Parents []Parent `yaml:"-"`
	// Volumes are those of the host's roles and their parents, in path
	// order.
	Volumes []Volume `yaml:"-"`
	// Phases are the host's roles in the order they're applied, by what
	// they depend on.
	Phases []Phase `yaml:"-"`
	// IssuedCerts are the certificates in Certs, ready to be written.
	IssuedCerts []Cert `yaml:"-"`
}

// AptRepoConfig is a deb822 apt source, named by its key. "{distro}" and
// "{release}" in any field are replaced by the host's os-release ID and
// release codename, e.g. "ubuntu" and "noble". Exactly one of SigningKeyURL
// and SigningKey is set.
type AptRepoConfig struct {
	URIs          Set    `yaml:"uris"`
	Suites        Set    `yaml:"suites"`
	Components    Set    `yaml:"components"`
	SigningKeyURL string `yaml:"signing_key_url"`
	// SigningKey is the path of a keyring already on the host, such as the
	// distribution's archive keyring.
	SigningKey string `yaml:"signing_key"`
}

// PacmanRepoConfig is a pacman repository, named by its key, which is its
// section in pacman.conf.
type PacmanRepoConfig struct {
	// Servers may use pacman's own "$arch".
	Servers  Set    `yaml:"servers"`
	SigLevel string `yaml:"sig_level"`
	// SigningKeyURL is downloaded and locally signed as SigningKeyID, a key
	// ID or an email address. Both are set or neither is.
	SigningKeyURL string `yaml:"signing_key_url"`
	SigningKeyID  string `yaml:"signing_key_id"`
}

type PackagesConfig struct {
	Install Set `yaml:"install"`
	// Remove is applied before Install, so replacements can be installed.
	Remove Set `yaml:"remove"`
}

type AURConfig struct {
	Packages Set `yaml:"packages"`
}

type UserConfig struct {
	Groups Set `yaml:"groups"`
	// Home defaults to /home/<name>, or /root. Changing it doesn't move the
	// existing directory.
	Home string `yaml:"home"`
	// Shell is left alone if empty.
	Shell string `yaml:"shell"`
}

type PamRSSHConfig struct {
	Keys Set `yaml:"keys"`
}

type SSHDConfig struct {
	Settings map[string]SSHDSetting `yaml:"settings"`
	// AuthorizedKeys are each user's login keys.
	AuthorizedKeys map[string]Set `yaml:"authorized_keys"`
	// ManageHostKey gives sshd a single host key that sensible generates,
	// in place of the installer's.
	ManageHostKey bool `yaml:"manage_host_key"`
}

// SSHDSetting is an sshd setting's values, each written as its own line. A
// scalar is a single value, and a list, which roles concatenate, drops
// duplicates like Set.
type SSHDSetting []string

func (v *SSHDSetting) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	if _, ok := node.(*ast.SequenceNode); ok {
		return decode(ctx, node, (*Set)(v))
	}
	var s string
	if err := decode(ctx, node, &s); err != nil {
		return err
	}
	*v = SSHDSetting{s}
	return nil
}

type TailscaleConfig struct {
	Settings map[string]string `yaml:"settings"`
}

// FirewallConfig drops unsolicited incoming traffic, to the host and to
// containers' published ports, other than to the ports in Allow.
type FirewallConfig struct {
	// Allow are ports or ranges with their protocol, e.g. "443/tcp" or
	// "60000-61000/udp".
	Allow Set `yaml:"allow"`
}

type DockerConfig struct {
	Users Set `yaml:"users"`
	// Networks are created before any stack, so stacks can share them as
	// external networks.
	Networks map[string]DockerNetworkConfig `yaml:"networks"`
	// Registries are the credentials root's Docker client pulls with, by
	// registry host, e.g. "ghcr.io".
	Registries map[string]RegistryConfig `yaml:"registries"`
	// Daemon is the content of /etc/docker/daemon.json, using Docker's own
	// option names. Without it, the file is left alone. dockerd checks it
	// before it's replaced, and changing it restarts Docker.
	Daemon map[string]any `yaml:"daemon"`

	// Auths are each registry's base64 "username:password", as Docker's
	// client config holds them. HostConfig sets it.
	Auths map[string]string `yaml:"-"`
}

type RegistryConfig struct {
	Username string `yaml:"username"`
	Password Secret `yaml:"password"`
}

func (c *DockerConfig) reveal() error {
	if len(c.Registries) == 0 {
		return nil
	}
	c.Auths = map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Registries)) {
		r := c.Registries[name]
		if r.Username == "" {
			return fmt.Errorf("docker.registries.%s needs a username", name)
		}
		password, err := r.Password.Reveal()
		if err != nil {
			return fmt.Errorf("docker.registries.%s.password: %w", name, err)
		}
		c.Auths[name] = base64.StdEncoding.EncodeToString([]byte(r.Username + ":" + password))
	}
	return nil
}

type DockerNetworkConfig struct {
	// Subnets are in CIDR form. Docker picks one for each address family
	// without one.
	Subnets Set  `yaml:"subnets"`
	IPv6    bool `yaml:"ipv6"`
}

type VimConfig struct{}

// QuietLoginConfig hides the message of the day and the last login notice.
// Removing it doesn't restore the lines it commented out.
type QuietLoginConfig struct{}

type HostnameConfig struct {
	// Name defaults to the host's inventory name.
	Name string `yaml:"name"`
}

type TimezoneConfig struct {
	// Zone is a tz database name, e.g. "Europe/London".
	Zone string `yaml:"zone"`
}

type LocaleConfig struct {
	// Lang is the system's LANG, e.g. "en_GB.UTF-8". It's always generated.
	Lang string `yaml:"lang"`
	// Generate are further locales to generate.
	Generate Set `yaml:"generate"`
}

// KeyboardConfig is the system keyboard layout, for the console and X, in
// XKB names. Only Layout is required.
type KeyboardConfig struct {
	Layout  string `yaml:"layout"`
	Model   string `yaml:"model"`
	Variant string `yaml:"variant"`
	Options string `yaml:"options"`
}

type NTPConfig struct {
	// Servers replace the distribution's default servers. Empty keeps them.
	Servers Set `yaml:"servers"`
}

type RemoveConfig struct {
	// Paths are removed, recursively, on every apply. Each is absolute, or
	// "~user/..." for a path in a user's home.
	Paths Set `yaml:"paths"`
}

// XfconfConfig is one of a user's Xfce settings.
type XfconfConfig struct {
	User    string `yaml:"user"`
	Channel string `yaml:"channel"`
	// Property is its path, e.g. "/commands/custom/Super_L".
	Property string      `yaml:"property"`
	Type     string      `yaml:"type"`
	Value    XfconfValue `yaml:"value"`
}

// DconfConfig is one of a user's dconf keys.
type DconfConfig struct {
	User string `yaml:"user"`
	// Key is its path, e.g. "/org/gnome/desktop/interface/color-scheme".
	Key string `yaml:"key"`
	// Value is a GVariant in text form, as `dconf write` takes it.
	Value string `yaml:"value"`
}

// XfconfValue is an xfconf setting's value, which a list makes an array.
type XfconfValue struct {
	Value string
	Array bool
	Items []string
}

func (v *XfconfValue) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	if _, ok := node.(*ast.SequenceNode); ok {
		*v = XfconfValue{Array: true}
		return decode(ctx, node, &v.Items)
	}
	*v = XfconfValue{}
	return decode(ctx, node, &v.Value)
}

// LeftoversConfig acknowledges what sensible finds on a host but didn't put
// there. Paths are absolute, and they and Packages may be glob patterns.
type LeftoversConfig struct {
	// Ignore may or may not be there, and is never warned about or pruned.
	Ignore KeptConfig `yaml:"ignore"`
	// External is managed outside sensible: it's never pruned, and is warned
	// about if it's missing.
	External KeptConfig `yaml:"external"`
}

type KeptConfig struct {
	Paths    Set `yaml:"paths"`
	Packages Set `yaml:"packages"`
}

// OIDCClientConfig is a client of sensible.yml's OIDC provider.
type OIDCClientConfig struct {
	// Name defaults to the client ID.
	Name string `yaml:"name"`
	// CallbackURLs may only be empty for a confidential client that never
	// signs anyone in, and only uses client credentials.
	CallbackURLs       Set `yaml:"callback_urls"`
	LogoutCallbackURLs Set `yaml:"logout_callback_urls"`
	// Public clients have no secret, and always use PKCE.
	Public bool `yaml:"public"`
	PKCE   bool `yaml:"pkce"`
	// SkipConsent sends signed-in users straight back to the client,
	// without asking them to approve it first.
	SkipConsent bool `yaml:"skip_consent"`
	// Groups are the names of the user groups that may use the client.
	// Empty allows everyone.
	Groups Set `yaml:"groups"`
	// Secret is the client's secret: a !generated value of the declaring
	// role, or an !age secret. Confidential clients need one.
	Secret ClientSecret `yaml:"secret"`
	// LaunchURL is where the provider's app list sends users. Empty leaves
	// the client's as it is.
	LaunchURL string `yaml:"launch_url"`
	// Logo and DarkLogo are images in the files directory of the role or
	// partial that declares the client, for light and dark themes. Empty
	// leaves the client's as it is.
	Logo     string `yaml:"logo"`
	DarkLogo string `yaml:"dark_logo"`

	// SecretValue is Secret's value, and LogoData and DarkLogoData the
	// logos' contents. HostConfig sets them.
	SecretValue            string `yaml:"-"`
	LogoData, DarkLogoData []byte `yaml:"-"`
}

// logoTypes are the image types OIDC client logos may be, by extension.
var logoTypes = []string{".png", ".jpg", ".jpeg", ".svg", ".gif", ".webp", ".ico"}

func readLogo(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	if !slices.Contains(logoTypes, strings.ToLower(filepath.Ext(path))) {
		return nil, fmt.Errorf("%s: a logo must be one of %s", path, strings.Join(logoTypes, ", "))
	}
	return os.ReadFile(path)
}

// ClientSecret is an OIDC client's secret as it's written: the name in a
// !generated tag, or an !age secret.
type ClientSecret struct {
	generated string
	secret    Secret
}

func (s *ClientSecret) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	*s = ClientSecret{}
	if isNull(node) {
		return nil
	}
	if tag, ok := node.(*ast.TagNode); ok {
		switch tag.Start.Value {
		case generatedTag:
			name, _, err := parseGenerated(tag)
			s.generated = name
			return err
		case ageTag:
			return s.secret.UnmarshalYAML(ctx, node)
		}
	}
	return nodeError(node, "expected a !generated or !age value")
}

func (s ClientSecret) IsZero() bool { return s.generated == "" && s.secret.IsZero() }

// Placeholder stands in for the secret without revealing it: the !generated
// value's name, or the !age secret's Placeholder. It's empty if there's no
// secret.
func (s ClientSecret) Placeholder() string {
	switch {
	case s.generated != "":
		return generatedPlaceholder(s.generated)
	case !s.secret.IsZero():
		return s.secret.Placeholder()
	default:
		return ""
	}
}

// finishOIDCClients sets the OIDC clients' secrets, from the stacks that
// generated them or by revealing them, checks the clients, and fills in
// their default names.
func (c *Config) finishOIDCClients(keys *keyring) error {
	clients := c.OIDCClients
	for id, secret := range c.oidcSecrets {
		client := clients[id]
		client.SecretValue = secret
		clients[id] = client
	}
	for _, id := range slices.Sorted(maps.Keys(clients)) {
		client := clients[id]
		if s := client.Secret.secret; !s.IsZero() {
			var err error
			if client.SecretValue, err = s.Reveal(); err != nil {
				return fmt.Errorf("oidc_clients.%s.secret: %w", id, err)
			}
		}
		// A confidential client without callback URLs can't sign anyone
		// in, and only gets tokens as itself, with client credentials.
		noLogin := len(client.CallbackURLs) == 0
		switch {
		case noLogin && client.Public:
			return fmt.Errorf("oidc_clients.%s: a public client needs callback_urls", id)
		case noLogin && len(client.LogoutCallbackURLs) > 0:
			return fmt.Errorf("oidc_clients.%s: logout_callback_urls needs callback_urls", id)
		case noLogin && client.LaunchURL != "":
			return fmt.Errorf("oidc_clients.%s: launch_url needs callback_urls", id)
		case client.Public && !client.Secret.IsZero():
			return fmt.Errorf("oidc_clients.%s: a public client has no secret", id)
		case !client.Public && client.Secret.IsZero():
			return fmt.Errorf("oidc_clients.%s: needs a !generated or !age secret, or public: true", id)
		case !client.Public && !keys.placeholder(client.SecretValue) && len(client.SecretValue) < 16:
			return fmt.Errorf("oidc_clients.%s: secret must be at least 16 characters", id)
		}
		if client.Name == "" {
			client.Name = id
		}
		var err error
		if client.LogoData, err = readLogo(client.Logo); err != nil {
			return fmt.Errorf("oidc_clients.%s.logo: %w", id, err)
		}
		if client.DarkLogoData, err = readLogo(client.DarkLogo); err != nil {
			return fmt.Errorf("oidc_clients.%s.dark_logo: %w", id, err)
		}
		clients[id] = client
	}
	return nil
}

// OIDCAPIConfig is an API, or resource server, of sensible.yml's OIDC
// provider.
type OIDCAPIConfig struct {
	// Name defaults to the identifier.
	Name        string                          `yaml:"name"`
	Permissions map[string]OIDCPermissionConfig `yaml:"permissions"`
	// Clients are the IDs of the OIDC clients that may call the API as
	// themselves, with client credentials, each with the keys of the
	// permissions it's granted.
	Clients map[string]Set `yaml:"clients"`
	// Users are the IDs of the OIDC clients that may call the API on behalf
	// of signed-in users, each with the keys of the permissions it's granted.
	Users map[string]Set `yaml:"users"`
	// MetadataDocumentClients are the keys of the permissions every client
	// registered with a metadata document is granted. Nil leaves the
	// provider's setting as it is.
	MetadataDocumentClients *Set `yaml:"metadata_document_clients"`
}

type OIDCPermissionConfig struct {
	// Name defaults to the permission's key.
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

// finishOIDCAPIs checks the APIs, fills in their default names, and drops
// trailing slashes from their identifiers, as the provider does.
func (c *Config) finishOIDCAPIs() error {
	if len(c.OIDCAPIs) == 0 {
		return nil
	}
	apis := map[string]OIDCAPIConfig{}
	for _, id := range slices.Sorted(maps.Keys(c.OIDCAPIs)) {
		api := c.OIDCAPIs[id]
		trimmed := strings.TrimRight(id, "/")
		if trimmed == "" {
			return fmt.Errorf("oidc_apis.%s: the identifier must be a URL", id)
		}
		if _, ok := apis[trimmed]; ok {
			return fmt.Errorf("oidc_apis.%s: %s is already declared", id, trimmed)
		}
		if api.Name == "" {
			api.Name = trimmed
		}
		for key, p := range api.Permissions {
			if p.Name == "" {
				p.Name = key
				api.Permissions[key] = p
			}
		}
		if err := api.checkGrants(); err != nil {
			return fmt.Errorf("oidc_apis.%s.%w", id, err)
		}
		apis[trimmed] = api
	}
	c.OIDCAPIs = apis
	return nil
}

// checkGrants checks that the API's grants are of its permissions.
func (api OIDCAPIConfig) checkGrants() error {
	check := func(field string, keys Set) error {
		for _, key := range keys {
			if _, ok := api.Permissions[key]; !ok {
				return fmt.Errorf("%s: no permission %q", field, key)
			}
		}
		return nil
	}
	for _, g := range []struct {
		field  string
		grants map[string]Set
	}{
		{"clients", api.Clients},
		{"users", api.Users},
	} {
		for _, client := range slices.Sorted(maps.Keys(g.grants)) {
			if err := check(g.field+"."+client, g.grants[client]); err != nil {
				return err
			}
		}
	}
	if api.MetadataDocumentClients != nil {
		return check("metadata_document_clients", *api.MetadataDocumentClients)
	}
	return nil
}

// ServiceState is what a systemd unit in services should be: enabled and
// running, disabled and stopped, or stopped and masked.
type ServiceState string

const (
	ServiceEnabled  ServiceState = "enabled"
	ServiceDisabled ServiceState = "disabled"
	ServiceMasked   ServiceState = "masked"
)

func (s *ServiceState) UnmarshalYAML(_ context.Context, node ast.Node) error {
	str, ok := node.(*ast.StringNode)
	if ok {
		switch state := ServiceState(str.Value); state {
		case ServiceEnabled, ServiceDisabled, ServiceMasked:
			*s = state
			return nil
		}
	}
	return nodeError(node, "a service must be enabled, disabled or masked")
}

// FileConfig is a file written as given, or a symlink.
type FileConfig struct {
	Path    string `yaml:"path"`
	Content *Value `yaml:"content"`
	// Symlink, if set, makes it a symlink to Symlink instead of a file.
	Symlink string `yaml:"symlink"`
	// Source is a file in the files directory of the role or partial that
	// declares it, used in place of Content. It's read when HostConfig merges
	// the host's roles, and decrypted if its name ends in .age.
	Source string `yaml:"source"`
	Perms  `yaml:",inline"`
	// AcceptRemote asks what to do when the file's been changed on the host,
	// rather than overwriting it. It needs a Source that isn't encrypted.
	AcceptRemote bool `yaml:"accept_remote"`
	// Template renders the content with text/template. See templateData.
	Template bool `yaml:"template"`
	// Values are given to the template as .Values, by name.
	Values map[string]FileValue `yaml:"values"`
	// Reload and Restart are systemd units acted on when it changes, as for
	// CertConfig.
	Reload  Set `yaml:"reload"`
	Restart Set `yaml:"restart"`

	// values are Values revealed.
	values map[string]string
	// Data is the file's content, decrypted. HostConfig sets it.
	Data string `yaml:"-"`
	// Hidden is set when Data is secret.
	Hidden bool `yaml:"-"`
}

// reveal decrypts the secrets the modules need ready to write, and fills in
// the default ownership and modes of files and directories.
func (c *Config) reveal(keys *keyring) error {
	if c.Docker != nil {
		if err := c.Docker.reveal(); err != nil {
			return err
		}
	}
	if c.Restic != nil {
		if err := c.Restic.reveal(); err != nil {
			return err
		}
	}
	for i := range c.Directories {
		c.Directories[i].Perms = c.Directories[i].withDefaults()
	}
	for i := range c.Files {
		if err := c.Files[i].reveal(keys); err != nil {
			return fmt.Errorf("files: %s: %w", c.Files[i].Path, err)
		}
	}
	return nil
}

// declaredPaths are the paths of the files, directories and checkouts the
// roles merged so far declare.
type declaredPaths struct {
	// written maps each path to its role.
	written map[string]string
	// dirs maps each directory to its ownership and mode.
	dirs      map[string]Perms
	checkouts map[string]CheckoutConfig
}

func newDeclaredPaths() declaredPaths {
	return declaredPaths{
		written:   map[string]string{},
		dirs:      map[string]Perms{},
		checkouts: map[string]CheckoutConfig{},
	}
}

// checkFilePaths rejects files, directories and checkouts in node, the
// role's settings, that the role or a role before it already declares, and
// adds the rest to paths. Roles may declare the same directory with the same
// ownership and mode, and the same checkout.
func checkFilePaths(role string, node ast.Node, paths declaredPaths) error {
	var files []FileConfig
	var directories []DirectoryConfig
	var repos []CheckoutConfig
	for _, v := range mappingValues(node) {
		var err error
		switch keyString(v.Key) {
		case "files":
			err = decode(context.Background(), merge(nil, v.Value), &files)
		case "directories":
			err = decode(context.Background(), merge(nil, v.Value), &directories)
		case "checkouts":
			err = decode(context.Background(), merge(nil, v.Value), &repos)
		default:
			continue
		}
		if err != nil {
			return fmt.Errorf("role %s: %s: %w", role, keyString(v.Key), err)
		}
	}
	for _, d := range directories {
		if err := paths.addDir(role, d); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := paths.addFile(role, f); err != nil {
			return err
		}
	}
	for _, c := range repos {
		if err := paths.addCheckout(role, c); err != nil {
			return err
		}
	}
	return nil
}

func checkCleanPath(role, key, path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("role %s: %s: %q isn't a clean absolute path", role, key, path)
	}
	return nil
}

// kindOf says what declares path.
func (p declaredPaths) kindOf(path string) string {
	if _, ok := p.checkouts[path]; ok {
		return "checkout"
	}
	if _, ok := p.dirs[path]; ok {
		return "directory"
	}
	return "file"
}

func (p declaredPaths) addDir(role string, d DirectoryConfig) error {
	if err := checkCleanPath(role, "directories", d.Path); err != nil {
		return err
	}
	perms := d.withDefaults()
	prev, ok := p.written[d.Path]
	prevPerms, wasDir := p.dirs[d.Path]
	switch {
	case ok && !wasDir:
		return fmt.Errorf("role %s: %s is declared as both a directory and a %s", role, d.Path, p.kindOf(d.Path))
	case ok && prev == role:
		return fmt.Errorf("role %s declares %s more than once", role, d.Path)
	case ok && prevPerms != perms:
		return fmt.Errorf("roles %s and %s give %s different ownership or modes", prev, role, d.Path)
	case ok:
		return nil
	}
	p.written[d.Path] = role
	p.dirs[d.Path] = perms
	return nil
}

func (p declaredPaths) addFile(role string, f FileConfig) error {
	if err := checkCleanPath(role, "files", f.Path); err != nil {
		return err
	}
	prev, ok := p.written[f.Path]
	switch kind := p.kindOf(f.Path); {
	case ok && kind != "file":
		return fmt.Errorf("role %s: %s is declared as both a %s and a file", role, f.Path, kind)
	case ok && prev == role:
		return fmt.Errorf("role %s writes %s more than once", role, f.Path)
	case ok:
		return fmt.Errorf("roles %s and %s both write %s", prev, role, f.Path)
	}
	p.written[f.Path] = role
	return nil
}

func (p declaredPaths) addCheckout(role string, c CheckoutConfig) error {
	if err := checkCleanPath(role, "checkouts", c.Path); err != nil {
		return err
	}
	if err := c.validate(); err != nil {
		return fmt.Errorf("role %s: checkouts: %s: %w", role, c.Path, err)
	}
	prev, ok := p.written[c.Path]
	prevCheckout, wasCheckout := p.checkouts[c.Path]
	switch {
	case ok && !wasCheckout:
		return fmt.Errorf("role %s: %s is declared as both a checkout and a %s", role, c.Path, p.kindOf(c.Path))
	case ok && prev == role:
		return fmt.Errorf("role %s declares %s more than once", role, c.Path)
	case ok && prevCheckout != c:
		return fmt.Errorf("roles %s and %s give %s different checkouts", prev, role, c.Path)
	case ok:
		return nil
	}
	p.written[c.Path] = role
	p.checkouts[c.Path] = c
	return nil
}

// CheckoutConfig is a git repository kept checked out at a commit.
type CheckoutConfig struct {
	Path string `yaml:"path"`
	Repo string `yaml:"repo"`
	// Commit is a full hash.
	Commit string `yaml:"commit"`
	// Owner runs git and owns the checkout. Empty means root.
	Owner string `yaml:"owner"`
}

var commitHash = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func (c CheckoutConfig) validate() error {
	switch {
	case c.Repo == "":
		return errors.New("needs a repo")
	case !commitHash.MatchString(c.Commit):
		return fmt.Errorf("commit must be a full hash, not %q", c.Commit)
	}
	return nil
}

// DirectoryConfig is a directory to make. Its ownership and mode default to
// root:root 0755.
type DirectoryConfig struct {
	Path  string `yaml:"path"`
	Perms `yaml:",inline"`
}

func (d DirectoryConfig) withDefaults() Perms {
	return rootPerms(d.Perms, 0o755)
}

// rootPerms fills in the default ownership, root:root, and the given mode.
// As elsewhere, a named owner without a group means the owner's primary
// group.
func rootPerms(p Perms, mode fs.FileMode) Perms {
	if p.Owner == "" {
		p.Owner = "root"
		if p.Group == "" {
			p.Group = "root"
		}
	}
	if p.Mode == 0 {
		p.Mode = mode
	}
	return p
}

// reveal sets the file's Data, and fills in the default ownership and mode,
// root:root 0644, or 0640 for a secret. As elsewhere, a named owner without a group means the
// owner's primary group.
func (f *FileConfig) reveal(keys *keyring) error {
	if f.Symlink != "" {
		if f.Content != nil || f.Source != "" || f.AcceptRemote || f.Template || f.Perms != (Perms{}) {
			return errors.New("a symlink can't have content, source, accept_remote, template, owner, group or mode")
		}
		return nil
	}
	switch {
	case f.Content != nil && f.Source != "":
		return errors.New("set content or source, not both")
	case f.AcceptRemote && (f.Source == "" || strings.HasSuffix(f.Source, ageSuffix)):
		return errors.New("accept_remote needs a source that isn't encrypted")
	case f.AcceptRemote && f.Template:
		return errors.New("accept_remote can't be used with template")
	case len(f.Values) > 0 && !f.Template:
		return errors.New("values needs template")
	case f.Content != nil:
		var err error
		if f.Data, f.Hidden, err = f.Content.reveal(); err != nil {
			return err
		}
	case f.Source != "":
		b, err := os.ReadFile(f.Source)
		if err != nil {
			return err
		}
		f.Data = string(b)
		if strings.HasSuffix(f.Source, ageSuffix) {
			secret, err := parseArmored(f.Data)
			if err != nil {
				return fmt.Errorf("%s: %w", f.Source, err)
			}
			secret.keys = keys
			if f.Data, err = secret.Reveal(); err != nil {
				return fmt.Errorf("%s: %w", f.Source, err)
			}
			f.Hidden = true
		}
	default:
		return errors.New("needs content, source or symlink")
	}
	for _, name := range slices.Sorted(maps.Keys(f.Values)) {
		value, secret, err := f.Values[name].reveal()
		if err != nil {
			return fmt.Errorf("values.%s: %w", name, err)
		}
		if f.values == nil {
			f.values = map[string]string{}
		}
		f.values[name] = value
		// The rendered file holds it.
		f.Hidden = f.Hidden || secret
	}
	mode := fs.FileMode(0o644)
	if f.Hidden {
		mode = 0o640
	}
	f.Perms = rootPerms(f.Perms, mode)
	return nil
}

// templateData is what a templated file's content is rendered with, beside
// the snippets function, which gives a snippet's list, empty if nothing
// contributes to it.
type templateData struct {
	Host     string
	Hostname string
	Traits   map[string]string
	// Values are the file's own values.
	Values map[string]string
}

// renderTemplates renders the content of the templated files, with the
// host's snippets added after the roles', returning the renderer for the
// stacks' templated files.
func (c *Config) renderTemplates(host hostNames, hostSnippets map[string][]string) (fileTemplater, error) {
	snippets := maps.Clone(c.Snippets)
	for name, s := range hostSnippets {
		if snippets == nil {
			snippets = map[string][]string{}
		}
		snippets[name] = append(slices.Clip(snippets[name]), s...)
	}
	c.Snippets = snippets
	t := fileTemplater{
		funcs: template.FuncMap{"snippets": func(name string) []string { return snippets[name] }},
		data:  templateData{Host: host.name, Hostname: host.hostname, Traits: host.traits},
	}
	for i, f := range c.Files {
		if !f.Template {
			continue
		}
		own := t
		own.data.Values = f.values
		out, err := own.render(f.Path, f.Data)
		if err != nil {
			return fileTemplater{}, fmt.Errorf("files: %w", err)
		}
		c.Files[i].Data = out
	}
	return t, nil
}

type fileTemplater struct {
	funcs template.FuncMap
	data  templateData
}

func (t fileTemplater) render(name, text string) (string, error) {
	tmpl, err := template.New(name).Funcs(t.funcs).Option("missingkey=error").Parse(text)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	if err := tmpl.Execute(&out, t.data); err != nil {
		return "", err
	}
	return out.String(), nil
}

// JobConfig is a command run on a schedule by a systemd timer.
type JobConfig struct {
	Command Command `yaml:"command"`
	// Schedule is a systemd calendar expression, as for OnCalendar.
	Schedule string `yaml:"schedule"`
	// User runs the command. Empty means root.
	User string `yaml:"user"`
}

// BackupConfig is something to back up: a directory, or what a command
// prints. A command needs restic 0.17 or later on the host.
type BackupConfig struct {
	Path    string  `yaml:"path"`
	Command Command `yaml:"command"`
}

// ResticConfig is where and how a host's backups are kept.
type ResticConfig struct {
	Repository string `yaml:"repository"`
	Password   Secret `yaml:"password"`
	// Environment is added to restic's, e.g. for the repository's
	// credentials.
	Environment map[string]Value `yaml:"environment"`
	// Options are restic's -o options.
	Options map[string]string `yaml:"options"`
	// Keep are the counts for forget's --keep-* flags, e.g. "daily".
	Keep map[string]int `yaml:"keep"`
	// Schedule is when backups run, as a systemd calendar expression. Empty
	// means daily.
	Schedule string `yaml:"schedule"`

	// Env is the environment restic runs with: the repository, password and
	// Environment, decrypted. HostConfig sets it.
	Env map[string]string `yaml:"-"`
	// Secrets are the decrypted values in Env.
	Secrets []string `yaml:"-"`
}

func (c *ResticConfig) reveal() error {
	if c.Repository == "" {
		return errors.New("restic needs a repository")
	}
	password, err := c.Password.Reveal()
	if err != nil {
		return fmt.Errorf("restic.password: %w", err)
	}
	c.Env = map[string]string{"RESTIC_REPOSITORY": c.Repository, "RESTIC_PASSWORD": password}
	c.Secrets = []string{password}
	for _, name := range slices.Sorted(maps.Keys(c.Environment)) {
		v := c.Environment[name]
		if _, ok := c.Env[name]; ok {
			return fmt.Errorf("restic.environment: %s is set from restic's own settings", name)
		}
		value, secret, err := v.reveal()
		if err != nil {
			return fmt.Errorf("restic.environment.%s: %w", name, err)
		}
		c.Env[name] = value
		if secret {
			c.Secrets = append(c.Secrets, value)
		}
	}
	return nil
}

// DNSSettings are the DNS provider, its settings, and the records each vhost
// gets.
type DNSSettings struct {
	// Provider names the DNS provider. Its settings are under its name.
	Provider  string            `yaml:"provider"`
	MyDNSHost MyDNSHostSettings `yaml:"mydnshost"`
	// Vhosts are the records a vhost gets for each host serving it, with
	// "{host}" in their content replaced by the host's dns_name. Empty leaves
	// vhosts' DNS alone.
	Vhosts []VhostRecord `yaml:"vhosts"`
	// SSHFP gives each host with a dns_name SSHFP records for its host keys.
	SSHFP bool `yaml:"sshfp"`
}

type VhostRecord struct {
	Type    string `yaml:"type"`
	Content string `yaml:"content"`
}

type MyDNSHostSettings struct {
	AuthUser Secret `yaml:"auth_user"`
	AuthKey  Secret `yaml:"auth_key"`
}

func (s DNSSettings) check() error {
	switch s.Provider {
	case "":
		if len(s.Vhosts) > 0 || s.SSHFP || !s.MyDNSHost.AuthUser.IsZero() || !s.MyDNSHost.AuthKey.IsZero() {
			return errors.New("dns.provider isn't set")
		}
	case "mydnshost":
		if s.MyDNSHost.AuthUser.IsZero() || s.MyDNSHost.AuthKey.IsZero() {
			return errors.New("dns.mydnshost: needs an auth_user and auth_key")
		}
	default:
		return fmt.Errorf("dns.provider: unknown provider %q", s.Provider)
	}
	for i, rec := range s.Vhosts {
		if rec.Type == "" || rec.Content == "" {
			return fmt.Errorf("dns.vhosts[%d]: needs a type and content", i)
		}
	}
	return nil
}

// OIDCSettings are the OIDC provider that oidc_clients are set up in, and
// its settings.
type OIDCSettings struct {
	// Provider names the OIDC provider. Its settings are under its name.
	Provider string           `yaml:"provider"`
	PocketID PocketIDSettings `yaml:"pocketid"`
}

type PocketIDSettings struct {
	// URL is where Pocket ID is served, e.g. "https://id.example.com".
	URL    string `yaml:"url"`
	APIKey Secret `yaml:"api_key"`
	// MetadataDocumentURLs are the URLs, or patterns, of the metadata
	// documents that clients may identify themselves with. Nil leaves the
	// provider's setting as it is.
	MetadataDocumentURLs *Set `yaml:"metadata_document_urls"`
}

func (s OIDCSettings) check() error {
	switch s.Provider {
	case "":
		if s.PocketID.URL != "" || !s.PocketID.APIKey.IsZero() || s.PocketID.MetadataDocumentURLs != nil {
			return errors.New("oidc.provider isn't set")
		}
	case "pocketid":
		if s.PocketID.URL == "" || s.PocketID.APIKey.IsZero() {
			return errors.New("oidc.pocketid: needs a url and api_key")
		}
		if err := checkAPIURL(s.PocketID.URL); err != nil {
			return fmt.Errorf("oidc.pocketid.url: %w", err)
		}
	default:
		return fmt.Errorf("oidc.provider: unknown provider %q", s.Provider)
	}
	return nil
}

// checkAPIURL checks that an API's URL is https, so its key isn't sent in
// the clear. Plain http is allowed to a loopback address.
func checkAPIURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return fmt.Errorf("%q has no host", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() == "localhost" || ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("%q isn't https", raw)
}

// Repo is a configuration directory.
type Repo struct {
	dir             string
	inventory       Inventory
	sources         map[string]setBy
	recipients      []age.Recipient
	identityCommand []string
	dns             DNSSettings
	oidc            OIDCSettings
	tailnet         TailnetSettings
	tailnetState    TailnetState
	keys            *keyring
	// roles maps every role, including child roles, to its children.
	roles map[string][]string
	// variants are each role's variant files, in the order they merge.
	variants map[string][]roleVariant
	// stacks are the roles with a docker-compose.yml, or whose partials
	// have one.
	stacks map[string]*stackDef
	// partials are the partials in partials/, by name.
	partials map[string]*partialDef
	// rolePartials are the partials each role includes, in order.
	rolePartials map[string][]partialUse
	// volumes are the compose.volumes of the roles that declare any.
	volumes map[string]map[string]Perms
	// roleVhosts are the !vhost tags written in each role's files, outside
	// its params.
	roleVhosts map[string][]*ast.TagNode
	// vhostFiles are the role files each !vhost written in a role is in,
	// including those in its params and partial arguments. Their
	// placeholders are filled for each host.
	vhostFiles map[*ast.TagNode]string
	// params are each role's declared parameters: role.yml's, then those
	// with each OS variant's merged over them.
	params map[string][]ast.Node
	// vhosts maps each vhost to the hosts serving it. unmappedVhosts are
	// the hosts whose params for a role don't resolve, so may serve vhosts
	// that aren't in it.
	vhosts         map[string][]string
	unmappedVhosts []string
	// dnsState maps each name sensible has set records for to the types it
	// manages there.
	dnsState     map[string][]string
	bootstrapKey BootstrapKey
	// caNames are sensible.yml's cas.
	caNames []string
	// cas are the CAs in the CA state file.
	cas map[string]savedCert
	// authorities are the CAs used so far, including any not yet saved.
	authorities map[string]*authority
	now         func() time.Time
}

// Open reads hosts.d and sensible.yml from dir and checks the directory's
// layout. A nil identity means CommandIdentity.
func Open(dir string, identity IdentitySource) (*Repo, error) {
	r, err := OpenSettings(dir)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		identity = r.CommandIdentity()
	}
	r.keys.source = identity

	if err := r.readCAs(); err != nil {
		return nil, err
	}
	if err := r.readDNSState(); err != nil {
		return nil, err
	}
	if err := r.readTailnetState(); err != nil {
		return nil, err
	}
	if err := r.readBootstrapKey(); err != nil {
		return nil, err
	}
	if err := r.readHosts(); err != nil {
		return nil, err
	}
	if err := r.checkLayout(); err != nil {
		return nil, err
	}
	return r, nil
}

// OpenSettings reads only the repo's sensible.yml, which is enough to
// encrypt secrets, without checking the rest of the repo.
func OpenSettings(dir string) (*Repo, error) {
	r := &Repo{
		dir:  dir,
		keys: &keyring{},
		now:  time.Now,
	}
	if err := r.readSettings(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Repo) Inventory() Inventory {
	return r.inventory
}

// DNS is the DNS settings from sensible.yml.
func (r *Repo) DNS() DNSSettings {
	return r.dns
}

// DNSState maps each name sensible has set records for, in any run, to the
// record types it manages there.
func (r *Repo) DNSState() map[string][]string {
	return r.dnsState
}

// SaveDNSState replaces the names sensible has set records for.
func (r *Repo) SaveDNSState(names map[string][]string) error {
	path := r.path(dnsStateFile)
	if len(names) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		r.dnsState = nil
		return nil
	}
	var out strings.Builder
	out.WriteString("# Managed by sensible. Local changes will be overwritten.\n")
	out.WriteString("names:\n")
	for _, name := range slices.Sorted(maps.Keys(names)) {
		types := make([]string, len(names[name]))
		for i, t := range names[name] {
			types[i] = strconv.Quote(t)
		}
		out.WriteString("  " + strconv.Quote(name) + ": [" + strings.Join(types, ", ") + "]\n")
	}
	if err := file.Write(path, []byte(out.String()), 0o600); err != nil {
		return err
	}
	r.dnsState = maps.Clone(names)
	return nil
}

// OIDC is the OIDC provider's settings from sensible.yml.
func (r *Repo) OIDC() OIDCSettings {
	return r.oidc
}

// Vhosts maps each vhost, as written with !vhost, to the hosts serving it.
func (r *Repo) Vhosts() map[string][]string {
	return r.vhosts
}

// UnmappedVhosts are the hosts that may serve vhosts Vhosts doesn't map, as
// their params for a role don't resolve, in order.
func (r *Repo) UnmappedVhosts() []string {
	return r.unmappedVhosts
}

// WriteCredentials encrypts the host's credentials into its state file,
// replacing any pending ones.
func (r *Repo) WriteCredentials(name, sshKey, sudoPassword string, rotated time.Time) error {
	key, password, err := r.encryptCredentials(name, sshKey, sudoPassword)
	if err != nil {
		return err
	}
	return r.updateState(
		name,
		func(s *hostState) {
			s.SSHKey = key
			s.SudoPassword = password
			s.Rotated = rotated
			s.PendingSSHKey = Secret{}
			s.PendingSudoPassword = Secret{}
		},
	)
}

// SavePendingCredentials encrypts credentials the host is about to be given
// into its state file, so they aren't lost if bootstrap stops before
// WriteCredentials.
func (r *Repo) SavePendingCredentials(name, sshKey, sudoPassword string) error {
	key, password, err := r.encryptCredentials(name, sshKey, sudoPassword)
	if err != nil {
		return err
	}
	return r.updateState(
		name,
		func(s *hostState) {
			s.PendingSSHKey = key
			s.PendingSudoPassword = password
		},
	)
}

// CheckCredentials reports why the host's credentials couldn't be written,
// so it can be found before the host is changed.
func (r *Repo) CheckCredentials(name string) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	file := stateFile(name)
	for _, key := range []string{"ssh_key", "sudo_password", "rotated", "pending_ssh_key", "pending_sudo_password"} {
		if s, ok := r.sources[joinPath(name, key)]; ok && s.source != r.path(file) {
			return fmt.Errorf(
				"%s sets %s's %s, so its credentials can't be written to %s",
				s.source,
				name,
				key,
				r.path(file),
			)
		}
	}
	if len(r.recipients) == 0 {
		return errNoRecipients
	}
	return nil
}

// GeneratedValues are one role's !generated values on a host.
type GeneratedValues struct {
	// Name is the role's name with "/" replaced by "-", as its stack's is,
	// which its values are saved under.
	Name string
	// Generated are the values that were created rather than saved for the
	// host, by name. Repo.SaveGenerated must save them before they're used.
	Generated map[string]string
	// Unused are the names of the values saved for the role on the host
	// that it no longer uses, in order.
	Unused []string
}

// SaveGenerated encrypts the values the roles generated for the host into
// its state file. Values the host already has are kept as they are.
func (r *Repo) SaveGenerated(name string, stacks []GeneratedValues) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	values := map[string]map[string]Secret{}
	for _, s := range stacks {
		for key, plain := range s.Generated {
			secret, err := r.encryptSecret(plain)
			if err != nil {
				return err
			}
			if values[s.Name] == nil {
				values[s.Name] = map[string]Secret{}
			}
			values[s.Name][key] = secret
		}
	}
	if len(values) == 0 {
		return nil
	}
	return r.updateState(
		name,
		func(s *hostState) {
			for stack, secrets := range values {
				for key, secret := range secrets {
					if s.Generated == nil {
						s.Generated = map[string]map[string]Secret{}
					}
					if s.Generated[stack] == nil {
						s.Generated[stack] = map[string]Secret{}
					}
					if s.Generated[stack][key].IsZero() {
						s.Generated[stack][key] = secret
					}
				}
			}
		},
	)
}

// DropGenerated removes the named values saved for one of the host's stacks
// from its state file.
func (r *Repo) DropGenerated(name, stack string, keys []string) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	file := stateFile(name)
	for _, key := range keys {
		if s, ok := r.sources[joinPath(name, "generated", stack, key)]; ok && s.source != r.path(file) {
			return fmt.Errorf("%s sets %s's generated %s for %s, so it can't be removed", s.source, name, key, stack)
		}
	}
	return r.updateState(
		name,
		func(s *hostState) {
			for _, key := range keys {
				delete(s.Generated[stack], key)
			}
			if len(s.Generated[stack]) == 0 {
				delete(s.Generated, stack)
			}
		},
	)
}

// SaveOIDCClient records in the host's state file that sensible manages the
// OIDC client for it, with what it registered.
func (r *Repo) SaveOIDCClient(name, id string, saved SavedOIDCClient) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	return r.updateState(
		name,
		func(s *hostState) {
			if s.OIDCClients == nil {
				s.OIDCClients = map[string]SavedOIDCClient{}
			}
			s.OIDCClients[id] = saved
		},
	)
}

// DropOIDCClient removes the OIDC client from the host's state file.
func (r *Repo) DropOIDCClient(name, id string) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	file := stateFile(name)
	if s, ok := r.sources[joinPath(name, "oidc_clients", id)]; ok && s.source != r.path(file) {
		return fmt.Errorf("%s sets %s's oidc_clients %s, so it can't be removed", s.source, name, id)
	}
	return r.updateState(name, func(s *hostState) { delete(s.OIDCClients, id) })
}

// SaveOIDCAPI records in the host's state file that sensible manages the
// OIDC API with the identifier for it.
func (r *Repo) SaveOIDCAPI(name, id string) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	return r.updateState(
		name,
		func(s *hostState) {
			if !slices.Contains(s.OIDCAPIs, id) {
				s.OIDCAPIs = append(s.OIDCAPIs, id)
			}
		},
	)
}

// DropOIDCAPI removes the OIDC API from the host's state file.
func (r *Repo) DropOIDCAPI(name, id string) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	err := r.updateState(
		name,
		func(s *hostState) { s.OIDCAPIs = slices.DeleteFunc(s.OIDCAPIs, func(a string) bool { return a == id }) },
	)
	if err != nil {
		return err
	}
	if slices.Contains(r.inventory.Hosts[name].OIDCAPIs, id) {
		return fmt.Errorf(
			"another file in %s sets %s's oidc_apis %s, so it can't be removed",
			r.path("hosts.d"),
			name,
			id,
		)
	}
	return nil
}

// IgnoreLeftover records in the host's state file that the item the
// resource with the given ID lists as a leftover is meant to stay.
func (r *Repo) IgnoreLeftover(name, id, item string) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	return r.updateState(
		name,
		func(s *hostState) {
			if slices.Contains(s.Ignored[id], item) {
				return
			}
			if s.Ignored == nil {
				s.Ignored = map[string][]string{}
			}
			s.Ignored[id] = append(s.Ignored[id], item)
		},
	)
}

// AddHostKey adds a key to the host's host_keys in its state file.
func (r *Repo) AddHostKey(name string, key ssh.PublicKey) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	err := r.updateState(
		name,
		func(s *hostState) {
			s.HostKeys = append(s.HostKeys, HostKey{key})
		},
	)
	if err != nil {
		return fmt.Errorf(
			"%w; add the host key to %s by hand:\n  %s:\n    host_keys:\n      - %s",
			err,
			r.path("hosts.d", name+".yml"),
			name,
			HostKey{key},
		)
	}
	return nil
}

// ReplaceHostKeys makes key the only one in the host's host_keys in its state
// file. Keys another file in hosts.d sets are reported, as they're still
// accepted.
func (r *Repo) ReplaceHostKeys(name string, key ssh.PublicKey) error {
	if err := r.checkHost(name); err != nil {
		return err
	}
	pinned := []HostKey{
		{PublicKey: key},
	}
	if err := r.updateState(name, func(s *hostState) { s.HostKeys = pinned }); err != nil {
		return err
	}
	var others []string
	for _, k := range r.inventory.Hosts[name].HostKeys {
		if !bytes.Equal(k.Marshal(), key.Marshal()) {
			others = append(others, "\n  "+k.String())
		}
	}
	if len(others) > 0 {
		return fmt.Errorf(
			"another file in %s sets %s's host_keys, which are still accepted; remove them by hand:%s",
			r.path("hosts.d"),
			name,
			strings.Join(others, ""),
		)
	}
	return nil
}

// BootstrapKey is the key bootstrap binaries authorize on the hosts they set
// up, until bootstrap replaces it with the host's own.
type BootstrapKey struct {
	// PublicKey is its authorized_keys line, without options.
	PublicKey string `yaml:"public_key"`
	SSHKey    Secret `yaml:"ssh_key"`
}

// BootstrapKey is the repo's bootstrap key, which is zero until one is saved.
func (r *Repo) BootstrapKey() BootstrapKey {
	return r.bootstrapKey
}

// SaveBootstrapKey encrypts the private key into the bootstrap state file.
func (r *Repo) SaveBootstrapKey(publicKey, sshKey string) error {
	secret, err := r.encryptSecret(sshKey)
	if err != nil {
		return err
	}
	out := "# Managed by sensible. Local changes will be overwritten.\n" +
		"public_key: " + strconv.Quote(publicKey) + "\n" +
		"ssh_key: " + secret.yaml() + "\n"
	if err := file.Write(r.path(bootstrapStateFile), []byte(out), 0o600); err != nil {
		return err
	}
	r.bootstrapKey = BootstrapKey{PublicKey: publicKey, SSHKey: secret}
	return nil
}

func (r *Repo) encryptCredentials(name, sshKey, sudoPassword string) (Secret, Secret, error) {
	if err := r.CheckCredentials(name); err != nil {
		return Secret{}, Secret{}, err
	}
	key, err := r.encryptSecret(sshKey)
	if err != nil {
		return Secret{}, Secret{}, err
	}
	password, err := r.encryptSecret(sudoPassword)
	if err != nil {
		return Secret{}, Secret{}, err
	}
	return key, password, nil
}

const bootstrapStateFile = "bootstrap.state.yml"

func (r *Repo) readBootstrapKey() error {
	node, err := r.readLayer(bootstrapStateFile, true)
	if err != nil || node == nil {
		return err
	}
	if err := decode(r.keys.context(), node, &r.bootstrapKey); err != nil {
		return fmt.Errorf("%s: %w", r.path(bootstrapStateFile), err)
	}
	if r.bootstrapKey.PublicKey == "" || r.bootstrapKey.SSHKey.IsZero() {
		return fmt.Errorf("%s: needs public_key and ssh_key", r.path(bootstrapStateFile))
	}
	return nil
}

const dnsStateFile = "dns.state.yml"

func (r *Repo) readDNSState() error {
	node, err := r.readLayer(dnsStateFile, true)
	if err != nil || node == nil {
		return err
	}
	var state struct {
		Names map[string][]string `yaml:"names"`
	}
	if err := decode(r.keys.context(), node, &state); err != nil {
		return fmt.Errorf("%s: %w", r.path(dnsStateFile), err)
	}
	r.dnsState = state.Names
	return nil
}

// readHosts merges every file in hosts.d into the inventory. Each file is
// checked alone first, so errors name the file at fault, and no two files
// may set a value differently, so the order they're read in never matters.
func (r *Repo) readHosts() error {
	dir := r.path("hosts.d")
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	entries, err := readDir(dir)
	if err != nil {
		return err
	}
	var merged ast.Node
	sources := map[string]setBy{}
	for _, e := range entries {
		file := filepath.Join("hosts.d", e.Name())
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			return fmt.Errorf("%s: unexpected file; expected a .yml file", r.path(file))
		}
		node, err := r.readLayer(file, false)
		if err != nil {
			return err
		}
		if node == nil {
			continue
		}
		if tag := findTag(node, volumeTag); tag != nil {
			return fmt.Errorf("%s: %w", r.path(file), nodeError(tag, "!volume only works in roles, which own volumes"))
		}
		if err := checkHostVhosts(node); err != nil {
			return fmt.Errorf("%s: %w", r.path(file), err)
		}
		if err := decode(r.keys.context(), node, &map[string]HostEntry{}); err != nil {
			return fmt.Errorf("%s: %w", r.path(file), err)
		}
		if err := checkConflicts(r.path(file), node, sources); err != nil {
			return err
		}
		merged = mergeFragments(merged, node)
	}

	inv := Inventory{
		Hosts: map[string]HostEntry{},
	}
	if merged != nil {
		if err := decode(r.keys.context(), merged, &inv.Hosts); err != nil {
			return fmt.Errorf("merging %s: %w", dir, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(inv.Hosts)) {
		if err := checkTraits(inv.Hosts[name].Traits); err != nil {
			return fmt.Errorf("%s: %s: %w", dir, name, err)
		}
	}
	r.inventory = inv
	r.sources = sources
	return nil
}

// hostState is what sensible writes for a host.
type hostState struct {
	SSHKey              Secret                       `yaml:"ssh_key"`
	SudoPassword        Secret                       `yaml:"sudo_password"`
	Rotated             time.Time                    `yaml:"rotated"`
	PendingSSHKey       Secret                       `yaml:"pending_ssh_key"`
	PendingSudoPassword Secret                       `yaml:"pending_sudo_password"`
	HostKeys            []HostKey                    `yaml:"host_keys"`
	Generated           map[string]map[string]Secret `yaml:"generated"`
	Certs               map[string]savedCert         `yaml:"certs"`
	Ignored             map[string][]string          `yaml:"ignored"`
	OIDCClients         map[string]SavedOIDCClient   `yaml:"oidc_clients"`
	OIDCAPIs            []string                     `yaml:"oidc_apis"`
}

// write adds the state to a state file, under its host's key.
func (s hostState) write(out *strings.Builder) {
	if !s.SSHKey.IsZero() {
		out.WriteString("  ssh_key: " + indent(s.SSHKey.yaml(), "  ") + "\n")
	}
	if !s.SudoPassword.IsZero() {
		out.WriteString("  sudo_password: " + indent(s.SudoPassword.yaml(), "  ") + "\n")
	}
	if !s.Rotated.IsZero() {
		out.WriteString("  rotated: " + s.Rotated.UTC().Format(time.RFC3339) + "\n")
	}
	if !s.PendingSSHKey.IsZero() {
		out.WriteString("  pending_ssh_key: " + indent(s.PendingSSHKey.yaml(), "  ") + "\n")
	}
	if !s.PendingSudoPassword.IsZero() {
		out.WriteString("  pending_sudo_password: " + indent(s.PendingSudoPassword.yaml(), "  ") + "\n")
	}
	if len(s.HostKeys) > 0 {
		out.WriteString("  host_keys:\n")
		for _, k := range s.HostKeys {
			out.WriteString("    - " + k.String() + "\n")
		}
	}
	if len(s.Generated) > 0 {
		out.WriteString("  generated:\n")
		for _, stack := range slices.Sorted(maps.Keys(s.Generated)) {
			out.WriteString("    " + stack + ":\n")
			for _, key := range slices.Sorted(maps.Keys(s.Generated[stack])) {
				out.WriteString("      " + key + ": " + indent(s.Generated[stack][key].yaml(), "      ") + "\n")
			}
		}
	}
	if len(s.Certs) > 0 {
		out.WriteString("  certs:\n")
		for _, cert := range slices.Sorted(maps.Keys(s.Certs)) {
			out.WriteString("    " + cert + ":\n" + s.Certs[cert].yaml("      "))
		}
	}
	if len(s.Ignored) > 0 {
		out.WriteString("  ignored:\n")
		for _, id := range slices.Sorted(maps.Keys(s.Ignored)) {
			out.WriteString("    " + strconv.Quote(id) + ":\n")
			for _, item := range slices.Sorted(slices.Values(s.Ignored[id])) {
				out.WriteString("      - " + strconv.Quote(item) + "\n")
			}
		}
	}
	if len(s.OIDCClients) > 0 {
		out.WriteString("  oidc_clients:\n")
		for _, id := range slices.Sorted(maps.Keys(s.OIDCClients)) {
			out.WriteString("    " + strconv.Quote(id) + ": " + s.OIDCClients[id].yaml() + "\n")
		}
	}
	if len(s.OIDCAPIs) > 0 {
		out.WriteString("  oidc_apis:\n")
		for _, id := range slices.Sorted(slices.Values(s.OIDCAPIs)) {
			out.WriteString("    - " + strconv.Quote(id) + "\n")
		}
	}
}

func stateFile(host string) string {
	return filepath.Join("hosts.d", host+".state.yml")
}

// updateState rewrites the host's state file with change applied to what it
// holds now, then reloads the inventory.
func (r *Repo) updateState(name string, change func(*hostState)) error {
	stateName := stateFile(name)
	states := map[string]hostState{}
	node, err := r.readLayer(stateName, true)
	if err != nil {
		return err
	}
	if node != nil {
		if err := decode(r.keys.context(), node, &states); err != nil {
			return fmt.Errorf("%s: %w", r.path(stateName), err)
		}
	}
	s := states[name]
	change(&s)
	states[name] = s

	var out strings.Builder
	out.WriteString("# Written by sensible. Edit with care: comments and formatting aren't kept.\n")
	for _, host := range slices.Sorted(maps.Keys(states)) {
		out.WriteString(host + ":\n")
		states[host].write(&out)
	}

	if err := file.Write(r.path(stateName), []byte(out.String()), 0o600); err != nil {
		return err
	}
	return r.readHosts()
}

func indent(s, prefix string) string {
	return strings.ReplaceAll(s, "\n", "\n"+prefix)
}

// checkLayout rejects role files that would never be read, and roles hosts
// have that don't exist.
func (r *Repo) checkLayout() error {
	r.roles = map[string][]string{}
	r.variants = map[string][]roleVariant{}
	r.stacks = map[string]*stackDef{}
	r.volumes = map[string]map[string]Perms{}
	r.roleVhosts = map[string][]*ast.TagNode{}
	r.vhostFiles = map[*ast.TagNode]string{}
	r.params = map[string][]ast.Node{}
	r.rolePartials = map[string][]partialUse{}
	if err := r.readPartials(); err != nil {
		return err
	}
	entries, err := readDir(r.path("roles"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			return fmt.Errorf("%s: unexpected file; expected a role directory", r.path("roles", e.Name()))
		}
		if err := r.checkRole(e.Name(), true); err != nil {
			return err
		}
	}
	if err := r.checkStackNames(); err != nil {
		return err
	}

	for _, host := range slices.Sorted(maps.Keys(r.inventory.Hosts)) {
		roles := r.inventory.Hosts[host].Roles
		for _, role := range slices.Sorted(maps.Keys(roles)) {
			source := r.sources[joinPath(host, "roles", role)].source
			if _, ok := r.roles[role]; !ok {
				return fmt.Errorf("%s: %s has role %q, which isn't in %s", source, host, role, r.path("roles"))
			}
			if parent, _, ok := strings.Cut(role, "/"); ok {
				if _, ok := roles[parent]; ok {
					return fmt.Errorf(
						"%s: %s has role %q and its parent %q, which already includes it",
						source,
						host,
						role,
						parent,
					)
				}
			}
		}
	}
	return r.mapVhosts()
}

// checkRole records the role, its child roles and its stack. Only
// top-level roles may have children.
func (r *Repo) checkRole(role string, topLevel bool) error {
	dir := r.path("roles", role)
	entries, err := readDir(dir)
	if err != nil {
		return err
	}
	settings, err := r.readRoleSettings(role)
	if err != nil {
		return err
	}
	if len(settings.Children) > 0 && !topLevel {
		return fmt.Errorf("%s: children: roles nest one level deep", r.path("roles", role, "role.yml"))
	}
	if err := r.checkPartials(role, settings.Partials); err != nil {
		return err
	}

	isStack := slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == host.ComposeFile }) ||
		slices.ContainsFunc(r.rolePartials[role], func(u partialUse) bool { return u.def.hasCompose })
	covered, err := r.checkCompose(role, settings, isStack)
	if err != nil {
		return err
	}

	children, err := r.checkChildren(role, settings, covered)
	if err != nil {
		return err
	}

	hasBase, hasVariant := false, false
	for _, e := range entries {
		file := filepath.Join(dir, e.Name())
		switch {
		case covered[e.Name()] || slices.Contains(settings.Children, e.Name()):
		case e.Name() == sourcesDir && e.IsDir():
		case e.IsDir():
			return fmt.Errorf("%s: unexpected directory; list it in children, or in compose.files for a stack", file)
		case e.Name() == "role.yml":
			hasBase = true
		case e.Name() == host.ComposeFile:
		case isVariantFile(e.Name()):
			v, err := parseVariant(e.Name())
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			if v.os != "" {
				if err := r.checkOSVariantTailnet(filepath.Join("roles", role, e.Name())); err != nil {
					return err
				}
			}
			r.variants[role] = append(r.variants[role], v)
			hasVariant = true
		default:
			return fmt.Errorf(
				"%s: unexpected file; expected role.yml, a variant such as role.<os>.yml, %s, or a file in compose.files",
				file,
				host.ComposeFile,
			)
		}
	}
	// A stack needs no settings of its own, but OS variants need a base.
	if !hasBase && (hasVariant || !isStack) {
		return fmt.Errorf("%s: missing role.yml", dir)
	}
	if err := r.readRoleVhosts(role, entries); err != nil {
		return err
	}
	slices.SortStableFunc(r.variants[role], func(a, b roleVariant) int { return a.qualifiers() - b.qualifiers() })
	slices.Sort(children)
	r.roles[role] = children
	return nil
}

// checkChildren checks and records the role's child roles, returning their
// names. covered are the role directory's entries its stack's files cover.
func (r *Repo) checkChildren(role string, settings roleSettings, covered map[string]bool) ([]string, error) {
	if err := r.checkSourcesDir(role, settings, covered); err != nil {
		return nil, err
	}
	dir := r.path("roles", role)
	var children []string
	for _, name := range settings.Children {
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			return nil, fmt.Errorf("%s: children: invalid name %q", r.path("roles", role, "role.yml"), name)
		}
		if covered[name] {
			return nil, fmt.Errorf(
				"%s: %q is both a child role and in compose.files",
				r.path("roles", role, "role.yml"),
				name,
			)
		}
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.IsDir() {
			return nil, fmt.Errorf(
				"%s: children: %q isn't a directory in %s",
				r.path("roles", role, "role.yml"),
				name,
				dir,
			)
		}
		child := role + "/" + name
		if err := r.checkRole(child, false); err != nil {
			return nil, err
		}
		children = append(children, child)
	}
	return children, nil
}

// checkSourcesDir rejects other uses of the role's files directory.
func (r *Repo) checkSourcesDir(role string, settings roleSettings, covered map[string]bool) error {
	file := r.path("roles", role, "role.yml")
	switch {
	case slices.Contains(settings.Children, sourcesDir):
		return fmt.Errorf("%s: children: %q holds files' sources, so can't be a child role", file, sourcesDir)
	case covered[sourcesDir]:
		return fmt.Errorf("%s: %q holds files' sources, so can't be in compose.files", file, sourcesDir)
	default:
		return nil
	}
}

// checkCompose records the role's volumes and stack, returning the names of
// the role directory's entries its stack's files cover.
func (r *Repo) checkCompose(role string, settings roleSettings, isStack bool) (map[string]bool, error) {
	var volumes map[string]Perms
	if settings.Compose != nil {
		volumes = settings.Compose.Volumes
	}
	volumes, err := r.partialVolumes(role, volumes)
	if err != nil {
		return nil, err
	}
	if err := r.checkVolumes(role, volumes); err != nil {
		return nil, err
	}
	if isStack {
		return r.checkStack(role, settings)
	}
	if settings.Compose != nil && len(settings.Compose.Files) > 0 {
		return nil, fmt.Errorf(
			"%s: compose.files needs a %s, in the role or one of its partials",
			r.path("roles", role, "role.yml"),
			host.ComposeFile,
		)
	}
	hasEnv := settings.Compose != nil && !isNull(settings.Compose.Env.node)
	if hasEnv || slices.ContainsFunc(r.rolePartials[role], func(u partialUse) bool { return u.def.hasEnv }) {
		return nil, fmt.Errorf(
			"%s: compose.env needs a %s, in the role or one of its partials",
			r.path("roles", role, "role.yml"),
			host.ComposeFile,
		)
	}
	return map[string]bool{}, nil
}

func isVariantFile(name string) bool {
	return strings.HasPrefix(name, "role.") && strings.HasSuffix(name, ".yml") && name != "role.yml"
}

// readDir lists a directory without hidden files, returning nothing if it
// doesn't exist.
func readDir(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return slices.DeleteFunc(entries, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), ".") }), err
}

func (r *Repo) checkHost(name string) error {
	if _, ok := r.inventory.Hosts[name]; !ok {
		return fmt.Errorf("host %q isn't in %s", name, r.path("hosts.d"))
	}
	return nil
}

func (r *Repo) path(elem ...string) string {
	return filepath.Join(append([]string{r.dir}, elem...)...)
}

// readLayer parses a YAML file in the repo, returning a nil node if the file
// is empty, or if it doesn't exist and is optional.
func (r *Repo) readLayer(file string, optional bool) (ast.Node, error) {
	b, err := os.ReadFile(r.path(file))
	if optional && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseLayer(r.path(file), b)
}

// findTags returns every tag in node, in order, looking through anchors.
func findTags(node ast.Node, tag string) []*ast.TagNode {
	var found []*ast.TagNode
	switch n := node.(type) {
	case *ast.TagNode:
		if n.Start.Value == tag {
			return []*ast.TagNode{n}
		}
		return findTags(n.Value, tag)
	case *ast.AnchorNode:
		return findTags(n.Value, tag)
	case *ast.MappingNode:
		for _, mv := range n.Values {
			found = append(found, findTags(mv.Value, tag)...)
		}
	case *ast.MappingValueNode:
		return findTags(n.Value, tag)
	case *ast.SequenceNode:
		for _, item := range n.Values {
			found = append(found, findTags(item, tag)...)
		}
	default:
	}
	return found
}

func findTag(node ast.Node, tag string) ast.Node {
	switch n := node.(type) {
	case *ast.TagNode:
		if n.Start.Value == tag {
			return n
		}
		return findTag(n.Value, tag)
	case *ast.MappingNode:
		for _, mv := range n.Values {
			if found := findTag(mv.Value, tag); found != nil {
				return found
			}
		}
	case *ast.SequenceNode:
		for _, item := range n.Values {
			if found := findTag(item, tag); found != nil {
				return found
			}
		}
	default:
	}
	return nil
}

func decode(ctx context.Context, node ast.Node, v any) error {
	return yaml.NewDecoder(strings.NewReader(""), yaml.Strict()).DecodeFromNodeContext(ctx, node, v)
}
