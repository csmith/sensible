# Files

## Files

`files` writes files as given. Each has an absolute `path`, and either
`content` or a `source` in the `files` directory of the role or partial that
declares it, which may be binary. A source ending in `.age` is an age file from
`sensible secret encrypt --raw`, and is decrypted. `content` can be an `!age`
value. `owner`, `group` and `mode` default to root, root and 0644, or 0640 when
the file is encrypted, and missing parent directories are created as root:root
0755. Two roles can't write the same path.

```yaml
# roles/zram/role.yml
packages:
  install: [zram-generator]

files:
  - path: /etc/systemd/zram-generator.conf
    content: |
      [zram0]
  - path: /usr/local/bin/tool
    source: tool
    mode: 0755
```

A file with `symlink` instead of `content` or `source` is a symlink to that
target, replacing any regular file already at the path. It takes no `owner`,
`group` or `mode`.

```yaml
# roles/resolved/role.yml
services:
  systemd-resolved.service: enabled

files:
  - path: /etc/resolv.conf
    symlink: /run/systemd/resolve/stub-resolv.conf
```

Units in a file's `reload` or `restart` are reloaded or restarted when it's
created or changed, including when a regular file becomes a symlink, but not
when it's already as given. Each unit is acted on once, after the host's
other changes, however many files or [certificates](certificates.md) name it,
and a unit in both lists is only restarted. A unit that isn't running is
started instead. One that isn't installed fails, and like any that fails, it's
tried again on the next apply.

```yaml
# roles/resolved/role.yml
files:
  - path: /etc/resolv.conf
    symlink: /run/systemd/resolve/stub-resolv.conf
    restart: [tailscaled.service]
  - path: /etc/systemd/resolved.conf.d/fallback-dns.conf
    source: resolved/fallback-dns.conf
    restart: [systemd-resolved.service]
```

Once nothing declares a file, prune offers to remove it, or to forget it to
keep it, unless it's been changed since it was written, in which case
sensible forgets it by itself.

### Changes made on the host

Some files are also changed on the host, such as an app's config edited
from its own UI. Set `accept_remote: true` on such a file and, once it's
been changed on the host since sensible last wrote it, apply shows how the
two differ and asks what to do:

- `t` takes the host's version, writing it over the file's `source` for you
  to review and commit;
- `o` overwrites it with the config's version, as usual;
- `l`, or just Enter, leaves it as it is for this run.

The questions come before the plan is confirmed, and hosts whose answers
change their plans are planned again. With `--yes`, or without a terminal
to ask on, the file is left as it is, with a warning in the plan. A file
that's already on the host when sensible first writes it counts as changed.

`accept_remote` needs a `source` that isn't encrypted, as there would be
nowhere to write the host's version of `content`.

```yaml
# roles/desktop/role.yml
files:
  - path: /home/chris/.config/app/config.json
    source: app.json
    owner: chris
    accept_remote: true
```

### Templates

A file with `template: true` is a Go
[`text/template`](https://pkg.go.dev/text/template), which is how several
roles can contribute to one file. Roles give pieces of text under `snippets`,
by name, and a host file can add its own. `snippets "name"` in a template is
that name's list: the roles' in role name order, then the host's. It's empty
when nothing gives any, and the file is still written. `.Host` is the host's
name in `hosts.d`, `.Hostname` the hostname its [`hostname`](system.md)
setting gives it, and `.Traits.<name>` one of its
[traits](configuration.md#variants), which must be declared.

```yaml
# roles/desktop/role.yml
snippets:
  startup-apps: [tile-windows]
files:
  - path: /home/chris/.config/startup/config.yml
    source: startup.yml.tmpl
    owner: chris
    template: true
```

```yaml
# roles/desktop-dev/role.yml
snippets:
  startup-apps: [gtodo, control]
```

```yaml
# hosts.d/penderghast.yml
penderghast:
  roles: {desktop: , desktop-dev: }
  snippets:
    startup-apps: [steam]
```

```text
# roles/desktop/files/startup.yml.tmpl
{{range snippets "startup-apps"}}- {{printf "%q" .}}
{{end}}
```

A templated file's `values` are its own, as `.Values.<name>`. Each is text,
an `!age` secret or a [`!generated`](secrets.md#generated-values) value of
the role that declares the file, shared with the role's other uses of the
name, such as its OIDC client's `secret`. A file with a secret value is
treated as encrypted: its mode defaults to 0640, and its content is left out
of diffs.

```yaml
# roles/tration/role.yml
oidc_clients:
  tration:
    callback_urls: [http://localhost:8400/callback]
    secret: !generated client_secret
files:
  - path: /home/chris/.config/tration/secrets.env
    source: secrets.env.tmpl
    template: true
    owner: chris
    mode: 0600
    values:
      client_secret: !generated client_secret
      session_key: !generated session_key 32
```

```text
# roles/tration/files/secrets.env.tmpl
OIDC_CLIENT_SECRET={{ .Values.client_secret }}
SESSION_KEY={{ .Values.session_key }}
```

`render` shows a templated file as it's rendered. A template can't use
`accept_remote`, as the host's version can't be written back into it.

## Directories

`directories` makes directories, before any files are written. Each has an
absolute `path`, and `owner`, `group` and `mode` default to root, root and
0755. Missing parents are created as root:root 0755. Roles can declare the
same directory only with the same ownership and mode.

```yaml
# roles/app/role.yml
directories:
  - path: /srv/app
  - path: /srv/app/uploads
    owner: www-data
    mode: 0750
```

Once nothing declares a directory, prune offers to remove it, but only while
it's empty.

## Checkouts

`checkouts` keeps git repositories checked out at a commit. Each has an
absolute `path`, the `repo` it's cloned from, a full `commit` hash, and an
`owner`, root by default, who runs git and owns a new checkout. It's a
shallow clone of that one commit, and local changes are discarded when the
commit changes. git is installed for it. Roles can declare the same checkout
only with the same settings.

```yaml
# roles/shell/role.yml
checkouts:
  - path: /usr/share/oh-my-zsh
    repo: https://github.com/ohmyzsh/ohmyzsh.git
    commit: 17a2b4c3a5855524ad4772a17ada0dc474e2fdf3
```

Once nothing declares a checkout, prune offers to remove it.

## Leftovers

Apply warns about what sensible finds but didn't put there, such as files in
directories it manages, and about what it put there that nothing declares any
more, and prune offers to remove them. See
[Running sensible](running.md#prune). `leftovers` acknowledges those expected
on many hosts. What's under `ignore` is never warned about or pruned. What's
under `external` is managed some other way: it's never pruned, but apply
warns if it's missing. Paths are absolute, and paths and package names can be
globs.

```yaml
# roles/base/role.yml
leftovers:
  ignore:
    paths: [/etc/sudoers.d/README]
  external:
    paths: [/usr/local/bin/tool]
    packages: [tool-git]
```

For a leftover on one host, answer `i` or `f` when prune asks about it instead.
