package config

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRekey_movesToAndFromHybridKeys(t *testing.T) {
	oldID, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	other, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	dir := t.TempDir()
	files := map[string]string{
		"sensible.yml": "secrets:\n  recipients: [" + pqID.Recipient().String() + "]\n",
		"hosts.d/hosts.yml": "alpha:\n  # The key\n  password: " +
			encryptedYAML(t, "hunter2", oldID.Recipient(), "    ") +
			"\n  # trailing\n  files:\n    - path: /etc/a\n      content: " +
			encryptedYAML(t, "first", oldID.Recipient(), "        ") + "\n" +
			"    - path: /etc/b\n      content: " + encryptedYAML(t, "first", oldID.Recipient(), "        ") + "\n" +
			"beta: {}\n",
		"hosts.d/alpha.state.yml": "alpha:\n  generated:\n    app:\n      db: " +
			encryptedYAML(t, "generated", oldID.Recipient(), "        "),
		"roles/app/app.env.age":                   encryptedArmor(t, "A=1\n", oldID.Recipient()),
		"roles/app/.env.age":                      encryptedArmor(t, "B=2\n", oldID.Recipient()),
		"roles/app/files/halloy/.passwd/soju.age": encryptedArmor(t, "soju", oldID.Recipient()),
		// Sources aren't configuration, so their !age values aren't sensible's.
		"roles/app/files/other.yml": "x: " + encryptedYAML(t, "theirs", other.Recipient()) + "\n",
		".git/config.yml":           "x: " + encryptedYAML(t, "theirs", other.Recipient()) + "\n",
		".secrets/theirs.age":       encryptedArmor(t, "theirs", other.Recipient()),
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}

	written, err := Rekey(dir, func() (age.Identity, error) { return oldID, nil })
	require.NoError(t, err)
	assert.ElementsMatch(
		t,
		[]string{
			"hosts.d/hosts.yml",
			"hosts.d/alpha.state.yml",
			"roles/app/app.env.age",
			"roles/app/.env.age",
			"roles/app/files/halloy/.passwd/soju.age",
		},
		written,
	)

	plaintexts := map[string][]string{
		"hosts.d/hosts.yml":                       {"hunter2", "first", "first"},
		"hosts.d/alpha.state.yml":                 {"generated"},
		"roles/app/app.env.age":                   {"A=1\n"},
		"roles/app/.env.age":                      {"B=2\n"},
		"roles/app/files/halloy/.passwd/soju.age": {"soju"},
	}
	for name, want := range plaintexts {
		content := readFile(t, dir, name)
		assert.Equal(t, withoutArmor(files[name]), withoutArmor(content), name)
		assert.Equal(t, want, decryptAll(t, content, pqID), name)
	}
	for _, name := range []string{"roles/app/files/other.yml", ".git/config.yml", ".secrets/theirs.age"} {
		assert.Equal(t, files[name], readFile(t, dir, name), name)
	}

	// And back off the hybrid key, using it as the identity.
	settings := "secrets:\n  recipients: [" + oldID.Recipient().String() + "]\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sensible.yml"), []byte(settings), 0o644))
	_, err = Rekey(dir, func() (age.Identity, error) { return pqID, nil })
	require.NoError(t, err)
	for name, want := range plaintexts {
		assert.Equal(t, want, decryptAll(t, readFile(t, dir, name), oldID), name)
	}
}

func TestRekey_changesNothingIfASecretCantBeDecrypted(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	other, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	dir := t.TempDir()
	files := map[string]string{
		"sensible.yml":      "secrets:\n  recipients: [" + id.Recipient().String() + "]\n",
		"hosts.d/hosts.yml": "alpha:\n  password: " + encryptedYAML(t, "mine", id.Recipient(), "    ") + "\n",
		"hosts.d/beta.yml":  "beta:\n  password: " + encryptedYAML(t, "theirs", other.Recipient(), "    ") + "\n",
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}

	_, err = Rekey(dir, func() (age.Identity, error) { return id, nil })
	require.Error(t, err)
	assert.Contains(t, err.Error(), filepath.Join(dir, "hosts.d/beta.yml")+": [2:13]")
	for name, content := range files {
		assert.Equal(t, content, readFile(t, dir, name), name)
	}
}

func TestRekey_rejectsSecretsItCantRewriteInPlace(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	armored := strings.TrimSpace(encryptedArmor(t, "value", id.Recipient()))
	dir := t.TempDir()
	require.NoError(
		t,
		os.WriteFile(
			filepath.Join(dir, "sensible.yml"),
			[]byte("secrets:\n  recipients: ["+id.Recipient().String()+"]\n"),
			0o644,
		),
	)
	require.NoError(
		t,
		os.WriteFile(
			filepath.Join(dir, "hosts.yml"),
			[]byte("x: !age \""+strings.ReplaceAll(armored, "\n", `\n`)+"\"\n"),
			0o644,
		),
	)

	_, err = Rekey(dir, func() (age.Identity, error) { return id, nil })
	assert.ErrorContains(t, err, "only an !age value written as a | block can be rekeyed")
}

func encryptedArmor(t *testing.T, plaintext string, recipient age.Recipient) string {
	t.Helper()
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, recipient)
	require.NoError(t, err)
	_, err = io.WriteString(w, plaintext)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, a.Close())
	return buf.String()
}

// encryptedYAML returns an !age block for plaintext, with its lines indented
// by indent, or two spaces.
func encryptedYAML(t *testing.T, plaintext string, recipient age.Recipient, indent ...string) string {
	t.Helper()
	prefix := "  "
	if len(indent) > 0 {
		prefix = indent[0]
	}
	var out strings.Builder
	out.WriteString("!age |")
	for line := range strings.Lines(encryptedArmor(t, plaintext, recipient)) {
		out.WriteString("\n" + prefix + strings.TrimRight(line, "\n"))
	}
	return out.String()
}

var armorBlock = regexp.MustCompile(`(?s)-----BEGIN AGE ENCRYPTED FILE-----.*?-----END AGE ENCRYPTED FILE-----`)

func withoutArmor(s string) string {
	return armorBlock.ReplaceAllString(s, "<armor>")
}

func decryptAll(t *testing.T, content string, id age.Identity) []string {
	t.Helper()
	blocks := armorBlock.FindAllString(content, -1)
	plaintexts := make([]string, 0, len(blocks))
	for _, block := range blocks {
		r, err := age.Decrypt(armor.NewReader(strings.NewReader(normalizeArmor(block))), id)
		require.NoError(t, err)
		b, err := io.ReadAll(r)
		require.NoError(t, err)
		plaintexts = append(plaintexts, string(b))
	}
	return plaintexts
}

func readFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	return string(b)
}
