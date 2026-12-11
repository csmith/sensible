package config

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

const (
	ageTag       = "!age"
	generatedTag = "!generated"
)

// Secret is an age-encrypted value, written in YAML as a scalar tagged !age.
// Plain scalars are rejected when loading.
type Secret struct {
	armored string
	keys    *keyring
}

// Reveal decrypts the secret, fetching the identity the first time any
// secret from the same Repo is revealed. In a Repo set to Preview, a secret
// that can't be decrypted reveals its Placeholder.
func (s Secret) Reveal() (string, error) {
	if s.IsZero() {
		return "", errors.New("secret is not set")
	}
	if s.keys == nil {
		return "", errors.New("secret was not loaded from a repo")
	}
	identity, err := s.keys.identity()
	if err != nil {
		if s.keys.preview {
			return s.Placeholder(), nil
		}
		return "", err
	}
	plain, err := s.decrypt(identity)
	if err != nil && s.keys.preview {
		s.keys.warn(fmt.Sprintf("%s: %v", s.Placeholder(), err))
		return s.Placeholder(), nil
	}
	return plain, err
}

// Placeholder stands in for the secret's value when it can't be decrypted.
// It's derived from the ciphertext, so it's the same wherever the secret is
// written and changes only when the secret is re-encrypted.
func (s Secret) Placeholder() string {
	ciphertext, err := io.ReadAll(armor.NewReader(strings.NewReader(s.armored)))
	if err != nil {
		ciphertext = []byte(s.armored)
	}
	sum := sha256.Sum256(ciphertext)
	return fmt.Sprintf("<age:%x>", sum[:4])
}

// placeholderValue matches every placeholder a preview reveals in place of a
// secret: a Secret's Placeholder, and an unsaved !generated value's.
var placeholderValue = regexp.MustCompile(`^<(?:age:[0-9a-f]{8}|generated:[A-Za-z0-9_-]+)>$`)

func generatedPlaceholder(name string) string { return "<generated:" + name + ">" }

// placeholder reports whether value stands in for a secret in a preview, so
// checks of the secret's value should skip it.
func (k *keyring) placeholder(value string) bool {
	return k != nil && k.preview && placeholderValue.MatchString(value)
}

func (s Secret) IsZero() bool { return s.armored == "" }

// UnmarshalYAML accepts a scalar tagged !age holding an armored age file.
func (s *Secret) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	if node.Type() == ast.NullType {
		*s = Secret{}
		return nil
	}
	tag, ok := node.(*ast.TagNode)
	if !ok || tag.Start.Value != ageTag {
		return nodeError(
			node,
			"secrets must be encrypted: replace the value with the output of `sensible secret encrypt`",
		)
	}
	var value string
	switch v := tag.Value.(type) {
	case *ast.StringNode:
		value = v.Value
	case *ast.LiteralNode:
		value = v.Value.Value
	}
	armored := strings.TrimSpace(value)
	if !strings.HasPrefix(armored, armor.Header) || !strings.HasSuffix(armored, armor.Footer) {
		return nodeError(node, "an !age value must be an ASCII-armored age file")
	}
	keys, _ := ctx.Value(keyringKey{}).(*keyring)
	*s = Secret{armored: armored + "\n", keys: keys}
	return nil
}

func (s Secret) decrypt(identity age.Identity) (string, error) {
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(s.armored)), identity)
	if err != nil {
		return "", fmt.Errorf("decrypting secret: %w", err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return "", fmt.Errorf("decrypting secret: %w", err)
	}
	return string(b), nil
}

// Value is a plain scalar, or a Secret.
type Value struct {
	plain  string
	secret Secret
}

func (v *Value) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	if tag, ok := node.(*ast.TagNode); ok && tag.Start.Value == ageTag {
		*v = Value{}
		return v.secret.UnmarshalYAML(ctx, node)
	}
	scalar, ok := node.(ast.ScalarNode)
	if !ok || node.Type() == ast.NullType || node.Type() == ast.TagType {
		return nodeError(node, "expected a scalar or an !age secret")
	}
	*v = Value{plain: scalarValue(scalar)}
	return nil
}

// FileValue is one of a templated file's values: a string, an !age secret,
// or a !generated value of the role that declares the file.
type FileValue struct {
	Value
	// generated is set for a !generated value, which is always secret.
	generated bool
}

// generatedKey holds the values of the !generated tags HostConfig resolved
// for files, by tag.
type generatedKey struct{}

func withGenerated(ctx context.Context, values map[*ast.TagNode]string) context.Context {
	return context.WithValue(ctx, generatedKey{}, values)
}

// UnmarshalYAML reads a !generated tag's value from ctx. Without the values
// there, as when one role file is checked alone, it only checks the tag.
func (v *FileValue) UnmarshalYAML(ctx context.Context, node ast.Node) error {
	tag, ok := node.(*ast.TagNode)
	if !ok || tag.Start.Value != generatedTag {
		*v = FileValue{}
		return v.Value.UnmarshalYAML(ctx, node)
	}
	*v = FileValue{generated: true}
	values, resolved := ctx.Value(generatedKey{}).(map[*ast.TagNode]string)
	if !resolved {
		_, _, err := parseGenerated(tag)
		return err
	}
	value, ok := values[tag]
	if !ok {
		return nodeError(tag, "!generated in a file's values must be in one of its role's files")
	}
	v.plain = value
	return nil
}

func (v FileValue) reveal() (string, bool, error) {
	value, secret, err := v.Value.reveal()
	return value, secret || v.generated, err
}

func (v Value) reveal() (value string, secret bool, err error) {
	if v.secret.IsZero() {
		return v.plain, false, nil
	}
	value, err = v.secret.Reveal()
	return value, true, err
}

var (
	generatedName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	generatedRef  = regexp.MustCompile(`^([A-Za-z0-9_-]+)(?: +([0-9]+))?$`)
)

// generatedLength is how long a !generated value is when its tag doesn't ask
// for more: the length of rand.Text.
const generatedLength = 26

// parseGenerated reads a !generated tag's name and the length it asks for,
// which is zero when it doesn't give one.
func parseGenerated(tag *ast.TagNode) (string, int, error) {
	v, ok := tag.Value.(*ast.StringNode)
	var m []string
	if ok {
		m = generatedRef.FindStringSubmatch(v.Value)
	}
	if m == nil {
		return "", 0, nodeError(
			tag,
			"!generated needs a name of letters, digits, \"-\" and \"_\", and optionally a length after a space",
		)
	}
	if m[2] == "" {
		return m[1], 0, nil
	}
	length, err := strconv.Atoi(m[2])
	if err != nil || length < 1 || length > 1024 {
		return "", 0, nodeError(tag, "a !generated length must be from 1 to 1024")
	}
	return m[1], length, nil
}

// generator gives the values of a stack's !generated tags on one host:
// those saved in the host's state, and new ones for names it hasn't saved.
type generator struct {
	saved  map[string]Secret
	values map[string]string
	// lengths are the lengths the tags asked for, by name.
	lengths map[string]int
	// keys is the Repo's keyring. In a preview, names that aren't saved get
	// a placeholder instead of a new value.
	keys *keyring
	// created are the new values, which must be saved before they're used.
	created map[string]string
	// reuse are new values to give the names in it rather than generating
	// them.
	reuse map[string]string
}

func (g *generator) value(tag *ast.TagNode) (string, error) {
	name, length, err := parseGenerated(tag)
	if err != nil {
		return "", err
	}
	if value, ok := g.values[name]; ok {
		if g.lengths[name] != length {
			return "", nodeError(tag, fmt.Sprintf("generated value %s is used with different lengths", name))
		}
		return value, nil
	}
	if g.values == nil {
		g.values = map[string]string{}
		g.lengths = map[string]int{}
	}
	g.lengths[name] = length
	if s, ok := g.saved[name]; ok {
		value, err := s.Reveal()
		if err != nil {
			return "", nodeError(tag, fmt.Sprintf("generated value %s: %v", name, err))
		}
		if !g.keys.placeholder(value) && len(value) < length {
			return "", nodeError(
				tag,
				fmt.Sprintf(
					"generated value %s is saved with %d characters, fewer than the %d asked for; use a new name to generate another",
					name,
					len(value),
					length,
				),
			)
		}
		g.values[name] = value
		return value, nil
	}
	if v, ok := g.reuse[name]; ok {
		if g.created == nil {
			g.created = map[string]string{}
		}
		g.values[name], g.created[name] = v, v
		return v, nil
	}
	if g.keys.preview {
		g.values[name] = generatedPlaceholder(name)
		return g.values[name], nil
	}
	if g.created == nil {
		g.created = map[string]string{}
	}
	g.values[name] = generate(length)
	g.created[name] = g.values[name]
	return g.values[name], nil
}

// generate makes a random value of length characters, or of
// generatedLength if that's longer.
func generate(length int) string {
	length = max(length, generatedLength)
	var b strings.Builder
	for b.Len() < length {
		b.WriteString(rand.Text())
	}
	return b.String()[:length]
}

func nodeError(node ast.Node, msg string) error {
	pos := node.GetToken().Position
	return fmt.Errorf("[%d:%d] %s", pos.Line, pos.Column, msg)
}

// Encrypt encrypts plaintext to the inventory's recipients, returning the
// YAML text for a !age scalar.
func (r *Repo) Encrypt(plaintext string) (string, error) {
	s, err := r.encryptSecret(plaintext)
	if err != nil {
		return "", err
	}
	return s.yaml(), nil
}

// EncryptFile encrypts plaintext to the inventory's recipients, returning an
// ASCII-armored age file.
func (r *Repo) EncryptFile(plaintext string) (string, error) {
	s, err := r.encryptSecret(plaintext)
	return s.armored, err
}

// DecryptFile decrypts an ASCII-armored age file, as EncryptFile returns.
func (r *Repo) DecryptFile(armored string) (string, error) {
	secret, err := parseArmored(armored)
	if err != nil {
		return "", err
	}
	secret.keys = r.keys
	return secret.Reveal()
}

var errNoRecipients = errors.New("no secrets.recipients in sensible.yml")

func (r *Repo) encryptSecret(plaintext string) (Secret, error) {
	if len(r.recipients) == 0 {
		return Secret{}, errNoRecipients
	}
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, r.recipients...)
	if err != nil {
		return Secret{}, err
	}
	if _, err := io.WriteString(w, plaintext); err != nil {
		return Secret{}, err
	}
	if err := w.Close(); err != nil {
		return Secret{}, err
	}
	if err := a.Close(); err != nil {
		return Secret{}, err
	}
	return Secret{armored: buf.String(), keys: r.keys}, nil
}

// Rekey re-encrypts every secret in the configuration directory to
// sensible.yml's recipients, decrypting them with identity, or with
// CommandIdentity if it's nil. That's the !age values in YAML files, outside
// roles' files directories, and .age files, whatever the names of the
// directories in roles and partials. Only the secrets' text changes.
// If any secret can't be re-encrypted, no file is changed. It returns the
// files it rewrote, relative to dir.
func Rekey(dir string, identity IdentitySource) ([]string, error) {
	r, err := OpenSettings(dir)
	if err != nil {
		return nil, err
	}
	if len(r.recipients) == 0 {
		return nil, errNoRecipients
	}
	if identity == nil {
		identity = r.CommandIdentity()
	}
	r.keys.source = identity
	if err := r.LoadIdentity(); err != nil {
		return nil, err
	}

	type rewrite struct {
		rel     string
		content []byte
	}
	var rewrites []rewrite
	var errs []error
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if path != dir && strings.HasPrefix(d.Name(), ".") && !inRoleOrPartial(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		var content []byte
		var fileErrs []error
		switch {
		case strings.HasSuffix(rel, ageSuffix):
			content, fileErrs = r.rekeyArmored(path)
		case (strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml")) &&
			!slices.Contains(strings.Split(filepath.Dir(rel), string(filepath.Separator)), sourcesDir):
			content, fileErrs = r.rekeyYAML(path)
		default:
			return nil
		}
		errs = append(errs, fileErrs...)
		if content != nil {
			rewrites = append(rewrites, rewrite{rel, content})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("no secrets were changed:\n%w", errors.Join(errs...))
	}

	var written []string
	for _, f := range rewrites {
		if err := os.WriteFile(filepath.Join(dir, f.rel), f.content, 0o600); err != nil {
			return written, err
		}
		written = append(written, f.rel)
	}
	return written, nil
}

// inRoleOrPartial reports whether rel is inside a role's or partial's
// directory, where sources can be hidden files.
func inRoleOrPartial(rel string) bool {
	parts := strings.Split(rel, string(filepath.Separator))
	return len(parts) > 2 && (parts[0] == "roles" || parts[0] == "partials") && !strings.HasPrefix(parts[1], ".")
}

func (r *Repo) rekeyArmored(path string) ([]byte, []error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, []error{err}
	}
	secret, err := parseArmored(string(b))
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", path, err)}
	}
	rekeyed, err := r.rekeySecret(secret)
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", path, err)}
	}
	return []byte(rekeyed), nil
}

// rekeyYAML re-encrypts a YAML file's !age values, returning its new content,
// or nil if it has none. Each value's armored lines are replaced where they
// are, keeping their indentation, so the rest of the file is unchanged. That
// needs each value to be a block scalar, as `sensible secret encrypt` prints.
func (r *Repo) rekeyYAML(path string) ([]byte, []error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, []error{err}
	}
	if !bytes.Contains(b, []byte(ageTag)) {
		return nil, nil
	}
	parsed, err := parser.ParseBytes(b, 0)
	if err != nil {
		return nil, []error{fmt.Errorf("%s: %w", path, err)}
	}
	var tags []*ast.TagNode
	for _, doc := range parsed.Docs {
		tags = append(tags, findTags(doc.Body, ageTag)...)
	}
	if len(tags) == 0 {
		return nil, nil
	}

	var errs []error
	rekeyed := map[string]string{}
	for _, tag := range tags {
		literal, ok := tag.Value.(*ast.LiteralNode)
		if !ok {
			errs = append(
				errs,
				fmt.Errorf("%s: %w", path, nodeError(tag, "only an !age value written as a | block can be rekeyed")),
			)
			continue
		}
		secret, err := parseArmored(literal.Value.Value)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, nodeError(tag, err.Error())))
			continue
		}
		key := normalizeArmor(secret.armored)
		if _, ok := rekeyed[key]; ok {
			continue
		}
		if rekeyed[key], err = r.rekeySecret(secret); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, nodeError(tag, err.Error())))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}

	var out strings.Builder
	found := map[string]bool{}
	lines := strings.SplitAfter(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		end := armorEnd(lines, i)
		if end < 0 {
			out.WriteString(lines[i])
			continue
		}
		block := lines[i : end+1]
		i = end
		key := normalizeArmor(strings.Join(block, ""))
		replacement, ok := rekeyed[key]
		if !ok {
			out.WriteString(strings.Join(block, ""))
			continue
		}
		found[key] = true
		if !strings.HasSuffix(block[len(block)-1], "\n") {
			replacement = strings.TrimSuffix(replacement, "\n")
		}
		indent := block[0][:strings.Index(block[0], armor.Header)]
		for line := range strings.Lines(replacement) {
			out.WriteString(indent + line)
		}
	}
	if len(found) != len(rekeyed) {
		return nil, []error{fmt.Errorf("%s: couldn't find every !age value's text to replace", path)}
	}
	return []byte(out.String()), nil
}

// rekeySecret decrypts the secret and encrypts its value again to the
// recipients, returning the armored result.
func (r *Repo) rekeySecret(s Secret) (string, error) {
	s.keys = r.keys
	plain, err := s.Reveal()
	if err != nil {
		return "", err
	}
	rekeyed, err := r.encryptSecret(plain)
	return rekeyed.armored, err
}

// armorEnd returns the index of the line ending the armored block that
// starts at lines[start], or -1 if no block starts there.
func armorEnd(lines []string, start int) int {
	if strings.TrimSpace(lines[start]) != armor.Header {
		return -1
	}
	for i := start + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == armor.Footer {
			return i
		}
	}
	return -1
}

func normalizeArmor(s string) string {
	var out strings.Builder
	for line := range strings.Lines(strings.TrimSpace(s)) {
		out.WriteString(strings.TrimSpace(line) + "\n")
	}
	return out.String()
}

func (s Secret) yaml() string {
	var out strings.Builder
	out.WriteString(ageTag + " |")
	for line := range strings.Lines(s.armored) {
		out.WriteString("\n  " + strings.TrimRight(line, "\n"))
	}
	return out.String()
}

// LoadIdentity fetches the identity now, rather than when the first secret
// is revealed.
func (r *Repo) LoadIdentity() error {
	_, err := r.keys.identity()
	return err
}

// Preview makes secrets that can't be decrypted, and unsaved !generated
// values, render as placeholders. warn is told why secrets can't be.
func (r *Repo) Preview(warn func(string)) {
	r.keys.preview = true
	r.keys.notify = warn
}

// keyring fetches a Repo's identity once, when the first secret is revealed.
type keyring struct {
	source  IdentitySource
	preview bool
	notify  func(string)

	mu      sync.Mutex
	fetched bool
	id      age.Identity
	err     error
	warned  map[string]bool
}

func (k *keyring) warn(msg string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.warnLocked(msg)
}

func (k *keyring) warnLocked(msg string) {
	if k.notify == nil || k.warned[msg] {
		return
	}
	if k.warned == nil {
		k.warned = map[string]bool{}
	}
	k.warned[msg] = true
	k.notify(msg)
}

type keyringKey struct{}

func (k *keyring) context() context.Context {
	return context.WithValue(context.Background(), keyringKey{}, k)
}

func (k *keyring) identity() (age.Identity, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.fetched {
		k.fetched = true
		k.id, k.err = k.source()
		if k.err != nil {
			k.err = fmt.Errorf("fetching age identity: %w", k.err)
			if k.preview {
				k.warnLocked(k.err.Error() + "; secrets are shown as placeholders")
			}
		}
	}
	return k.id, k.err
}

// IdentitySource provides the age identity used to decrypt secrets. A Repo
// calls it at most once, and only if a secret is revealed.
type IdentitySource func() (age.Identity, error)

// CommandIdentity runs sensible.yml's secrets.identity_command and parses its
// output as an age identity.
func (r *Repo) CommandIdentity() IdentitySource {
	if len(r.identityCommand) == 0 {
		return func() (age.Identity, error) {
			return nil, errors.New("no secrets.identity_command in sensible.yml")
		}
	}
	return commandIdentity(r.identityCommand[0], r.identityCommand[1:]...)
}

func commandIdentity(name string, args ...string) IdentitySource {
	return func() (age.Identity, error) {
		// The command gets no terminal, as the caller may be drawing on it.
		// Anything it needs to ask must be asked some other way, such as a
		// desktop prompt.
		cmd := exec.CommandContext(context.Background(), name, args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			if msg := strings.TrimSpace(stderr.String()); msg != "" {
				return nil, fmt.Errorf("running %s: %w: %s", name, err, msg)
			}
			return nil, fmt.Errorf("running %s: %w", name, err)
		}
		ids, err := age.ParseIdentities(bytes.NewReader(out))
		if err != nil {
			return nil, fmt.Errorf("parsing output of %s: %w", name, err)
		}
		if len(ids) != 1 {
			return nil, fmt.Errorf("expected one identity from %s, got %d", name, len(ids))
		}
		return ids[0], nil
	}
}

func (r *Repo) readSettings() error {
	type settingsFile struct {
		Secrets struct {
			// Recipients are age public keys; secrets are encrypted to all of them.
			Recipients []string `yaml:"recipients"`
			// IdentityCommand prints the age identity, e.g. [op, read, op://...].
			IdentityCommand []string `yaml:"identity_command"`
		} `yaml:"secrets"`
		DNS     DNSSettings     `yaml:"dns"`
		OIDC    OIDCSettings    `yaml:"oidc"`
		Tailnet TailnetSettings `yaml:"tailnet"`
		// CAs are the certificate authorities that certs may name.
		CAs []string `yaml:"cas"`
	}

	file := r.path("sensible.yml")
	node, err := r.readLayer("sensible.yml", true)
	if err != nil || node == nil {
		return err
	}
	var s settingsFile
	if err := decode(r.keys.context(), node, &s); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if len(s.Secrets.Recipients) > 0 {
		r.recipients, err = age.ParseRecipients(strings.NewReader(strings.Join(s.Secrets.Recipients, "\n")))
		if err != nil {
			return fmt.Errorf("%s: secrets.recipients: %w", file, err)
		}
	}
	r.identityCommand = s.Secrets.IdentityCommand
	if err := s.DNS.check(); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for i, rec := range s.DNS.Vhosts {
		s.DNS.Vhosts[i].Type = strings.ToUpper(rec.Type)
	}
	r.dns = s.DNS
	if err := s.OIDC.check(); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	s.OIDC.PocketID.URL = strings.TrimSuffix(s.OIDC.PocketID.URL, "/")
	r.oidc = s.OIDC
	if err := s.Tailnet.check(); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	r.tailnet = s.Tailnet
	for _, id := range s.CAs {
		if !generatedName.MatchString(id) {
			return fmt.Errorf("%s: cas: %q must be letters, digits, \"-\" and \"_\"", file, id)
		}
	}
	r.caNames = s.CAs
	return nil
}
