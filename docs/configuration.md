# Configuration

sensible reads a directory of YAML. A host picks roles, roles say what to
configure, and the roles a host has are merged into one configuration for it.

## Layout

```text
sensible.yml              Settings: secret recipients, DNS, OIDC and CAs
hosts.d/*.yml             Hosts and the roles they have
hosts.d/<host>.state.yml  Written by sensible: credentials, host keys and other state
ca.state.yml              Written by sensible: the certificate authorities
dns.state.yml             Written by sensible: the DNS names it manages
bootstrap.state.yml       Written by sensible: the key bootstrap binaries authorize
roles/<name>/role.yml     What a role configures
roles/<name>/role.arch.yml, role.amd-gpu.yml, ...
                          Additions for some hosts (optional)
roles/<name>/docker-compose.yml
                          Makes the role a Compose stack (optional)
roles/<name>/files/       Sources for the role's files (optional)
roles/<name>/<child>/     Child roles (optional)
partials/<name>/          Pieces of configuration shared between roles
```

Files and directories starting with `.` are ignored. Anything else that
sensible doesn't expect, such as a stray file in `roles/`, is an error, so
typos in file names are caught.

## sensible.yml

Everything in `sensible.yml` is optional. It holds the settings that aren't
about one host: `secrets` ([Secrets](secrets.md)), `dns` ([DNS](dns.md)),
`oidc` ([OIDC](oidc.md)) and `cas` ([Certificates](certificates.md)).

## Hosts

Every `.yml` file in `hosts.d` is merged into one inventory. A host can be
spread across files, but no two files may set the same value differently, so
the order they're read in never matters.

```yaml
# hosts.d/web1.yml
web1:
  address: web1.example.com:2222
  dns_name: web1.example.com
  host_keys:
    - ssh-ed25519 AAAA...
  roles:
    base:
    tailscale:
      settings:
        accept-routes: true
```

- `address` is where to reach the host, optionally with a port. The machine
  sensible runs on is reached over loopback instead, so it can leave this out.
- `dns_name` gets the host A and AAAA records. See [DNS](dns.md).
- `host_keys` are the host's SSH public keys, which connections must match.
  Bootstrap saves the key it accepts, so this is only written by hand to pin
  a key in advance.
- `roles` are the host's roles, each with the parameters the host sets.
- `traits` say what the host is, such as `gpu: amd`, for roles'
  [variants](#variants) to match.
- `snippets` add to its roles' snippets. See [Files](files.md#templates).

Bootstrap writes the host's credentials to `hosts.d/<host>.state.yml`, and
later runs add other state to it: generated secrets, issued certificates,
ignored leftovers, and the OIDC clients sensible manages for the host. It's
rewritten whole, so comments in it aren't kept, and it has the same shape as
a hand-written host file.

## Roles

A role's `role.yml` holds the settings it configures, grouped by module.
Each module is documented on its own page:

- [Accounts and access](accounts.md): `users`, `sudoers`, `sshd`,
  `ssh_known_hosts`, `pam_rssh`, `xfconf` and `dconf`
- [Software](software.md): `packages`, `apt_repos`, `pacman_repos`, `aur`,
  `docker` and `tailscale`
- [System](system.md): `hostname`, `timezone`, `locale`, `keyboard`, `ntp`,
  `quiet_login`, `vim`, `services`, `user_services`, `jobs`, `firewall` and
  `remove`
- [Files](files.md): `files`, `snippets`, `directories`, `checkouts` and
  `leftovers`
- [Compose stacks](stacks.md): the role's `docker-compose.yml`, `compose`,
  `migrations` and `first_start`
- [Backups](backups.md): `backups` and `restic`
- [Certificates](certificates.md): `certs`
- [OIDC](oidc.md): `oidc_clients` and `oidc_apis`
- [Tailnet](tailnet.md): `tailnet_grants` and `tailnet_nodes`

A module named without settings is still turned on:

```yaml
# roles/editor/role.yml
vim:
```

### Parameters

A role declares its parameters, with defaults, under `params`, and uses them
with `!param`. A host sets them under the role in `hosts.d`:

```yaml
# roles/tailscale/role.yml
params:
  settings:
    ssh: true
    accept-routes: false

tailscale:
  settings: !param settings
```

```yaml
# hosts.d/web1.yml
web1:
  roles:
    tailscale:
      settings:
        accept-routes: true
```

A mapping the host sets is merged over the default, so `ssh` keeps its
value above. A list the host sets replaces the default. Setting a parameter
the role doesn't declare is an error, and a `!param` whose value is null drops
the key or list item it's in.

### Variants

A variant is a role file merged over `role.yml` on some hosts, for the parts
that differ between them. `role.debian.yml` and `role.arch.yml` apply on
hosts of that OS family, which covers Ubuntu under `debian`:

```yaml
# roles/zsh/role.arch.yml
aur:
  packages: [autojump-rs-bin]
```

```yaml
# roles/zsh/role.debian.yml
packages:
  install: [autojump]
```

`role.<value>-<trait>.yml` applies on hosts whose `traits` give the trait
that value, and `other` stands for any value none of the role's variants
name. A host with a role that has variants for a trait must declare it.

```yaml
# hosts.d/ardor.yml
ardor:
  traits:
    gpu: intel
  roles:
    desktop-dev:
```

```yaml
# roles/desktop-dev/role.amd-gpu.yml
packages:
  install: [ollama-rocm]
```

```yaml
# roles/desktop-dev/role.other-gpu.yml
packages:
  install: [ollama]
```

Qualifiers combine, and a variant applies when they all match:
`role.arch.amd-gpu.yml` is for Arch hosts with an AMD GPU. Variants merge in
order of how many qualifiers they have, then by name. Trait names are lower
case letters, digits and `_`, and values can also have `-`.

### Children

A role can group others, which live in directories inside it and are listed
under `children`. A host with the parent gets every child, without
parameters, and can't list a child it already has through its parent. Roles
nest one level deep.

```yaml
# roles/media/role.yml
children: [jellyfin, sonarr]
```

A child is named `parent/child`, so its stack is `parent-child`, and it can
mount the parent's volumes. See [Compose stacks](stacks.md).

### Dependencies

A host's resources are applied in a fixed order by kind, whichever role
declares them. `depends_on` lists roles that must be fully applied before any
of a role's resources are touched, and `ready_when` is a command that must
succeed, after a role's resources are applied, before the role counts as
fully applied. Any restarts and reloads that are due, such as those the role's
`files` ask for, happen before the wait. The command runs as root with
`sh -c`, and can use placeholders.

Bringing up a new laptop, say, whose package repository is only reachable
over Tailscale, and whose Tailscale settings need it logged in:

```yaml
# roles/vpn/role.yml
tailscale:
ready_when: tailscale status --peers=false
```

```yaml
# roles/vpn-settings/role.yml
depends_on: [vpn]
tailscale:
  settings: {accept-routes: true}
```

```yaml
# roles/tailet/role.yml
depends_on: [vpn]
pacman_repos:
  tailet:
    servers: [https://tailet.example.ts.net/$arch]
packages:
  install: [tailet-tools]
```

The plan shows `vpn`'s changes, and a `ready vpn` change if it isn't ready
yet. The resources of the roles that depend on it, that can't be checked
until it's ready, show as deferred. Apply installs Tailscale, then shows what
it's waiting for, `… waiting for vpn: tailscale status --peers=false`, and
checks again every few seconds until someone logs in, with `tailscale up`.
Then it checks and applies the rest. Once every dependency is met, a host
plans and applies at once, as if there were none.

Roles are applied in phases: the roles with nothing to wait for first, then
the roles that depend only on those, and so on. Each phase applies what the
roles so far declare, but anything that more than one phase adds to, such as
a merged setting, is only applied once every role is, as is anything that
removes what isn't declared. A child depends on what its parent does, and
depending on a parent depends on its children too. A variant's `depends_on`
adds to `role.yml`'s, and its `ready_when` replaces it. Depending on a role
the host doesn't have, or roles depending on each other, is an error.

### Placeholders

A role's own files can use `{host}`, the host's name in `hosts.d`,
`{hostname}`, the hostname its [`hostname`](system.md) setting gives it, and
`{stack}`, the role's stack name, e.g. `TASK_QUEUE: queue-{host}`. Renaming a
host, or changing its hostname, changes every file that uses them, so what
uses them is deployed again. A `!vhost` can't use `{hostname}`. Write
`{{host}}` for the text itself. Quote a value that's only a placeholder, or
YAML reads it as a mapping.

### Sources

A role's `files/` directory holds the sources of its `files` entries and the
logos of its OIDC clients. A partial's `files/` does the same for the
partial's.

## Partials

Settings and compose fragments that several roles share go in `partials/`,
which roles include with arguments. See [Partials](partials.md).

## Merging

A host's roles are merged in name order, but the order never matters: two
roles setting the same value differently is an error, which names both. The
order roles are applied in is set by [dependencies](#dependencies).
Mappings merge key by key, and lists concatenate, with duplicates dropped
where they'd be meaningless. The exceptions are commands, such as a job's,
which are single values. The same goes for a role over its partials, and for
the files in `hosts.d`.

To replace a value rather than merge with it, tag it `!replace`:

```yaml
# roles/web/role.yml
partials:
  - {partial: postgres}

compose:
  env:
    POSTGRES_ARGS: !replace "-c shared_buffers=1GB"
```

A variant isn't checked against `role.yml`: it's merged over it, so a value
it sets wins. Variants that apply to the same host are checked against each
other.

## Tags

sensible adds a few YAML tags. Each is described where it's used:

| Tag          | Use                                                                 |
|--------------|---------------------------------------------------------------------|
| `!param`     | A role parameter's value                                            |
| `!replace`   | Replace what's beneath instead of merging                           |
| `!age`       | An encrypted secret ([Secrets](secrets.md))                         |
| `!generated` | A random value made once per host ([Secrets](secrets.md))           |
| `!volume`    | The path of a volume ([Compose stacks](stacks.md))                  |
| `!cert`      | The path of a certificate's file ([Certificates](certificates.md))  |
| `!vhost`     | Domain names that a host serves ([DNS](dns.md))                     |

`!generated` and `!cert` only work in a stack's compose file, its
`compose.env` and a migration's `on`, where they're resolved. `!generated`
also works in an OIDC client's `secret` and a file's `values`. Anywhere else
they'd be read as text.
