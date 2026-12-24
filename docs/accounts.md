# Accounts and access

## The sensible account

Bootstrap creates a `sensible` system account on each host, whose home,
`/var/lib/sensible`, is owned by root, and whose shell is `/bin/sh`. Its SSH
key, in `/etc/ssh/authorized_keys/sensible`, is restricted to a forced command
that runs the agent through sudo, and `/etc/sudoers.d/sensible` allows that
command alone. sshd takes no other keys or certificates for the account, even
if its global settings name an `AuthorizedKeysCommand` or `TrustedUserCAKeys`.
Apply keeps all of this in place, so nothing else can remove it, and the
`sshd` module rejects settings that would shut the account out.

Logins that don't go through sshd's keys, such as Tailscale SSH, aren't
covered by this, so they shouldn't be allowed to log in as `sensible`.

## Users

`users` manages accounts. Each may have `groups`, which it's added to but
never removed from, a `home`, which defaults to `/home/<name>` or `/root`,
and a `shell`. New accounts get a home directory; changing `home` doesn't move
an existing one, and an empty `shell` leaves the account's alone.

```yaml
# roles/base/role.yml
users:
  chris:
    groups: [docker, wheel]
    shell: /usr/bin/zsh
  deploy:
    home: /srv/deploy
```

Accounts sensible creates are marked as its own. Once nothing declares one,
apply warns about it, and prune offers to remove it, along with its home if
it owns it, or to forget it, which takes the mark off.

## Sudoers

`sudoers` writes files in `/etc/sudoers.d`, each a list of lines, validated
with `visudo` before they're put in place. Roles can add lines to the same
file.

```yaml
# roles/base/role.yml
sudoers:
  chris:
    - chris ALL=(ALL:ALL) ALL
```

A file in `/etc/sudoers.d` that sensible wrote and nothing declares any more
is removed. Files from elsewhere are warned about, and left for prune.

## SSH daemon

`sshd` installs and enables sshd, and writes its `settings` to a drop-in in
`/etc/ssh/sshd_config.d`, which the distributions' `sshd_config` includes
before setting anything itself, so they take precedence. The configuration
is checked with `sshd -t` before it replaces the old one, and sshd is reloaded
when it changes. Where sshd listens is kept in a drop-in of its own, as
changing it restarts the socket that starts sshd on hosts that have one.

```yaml
# roles/sshd/role.yml
sshd:
  settings:
    PermitRootLogin: "no"
    PasswordAuthentication: "no"
    Port: 22
  authorized_keys:
    chris:
      - ssh-ed25519 AAAA...
```

`authorized_keys` writes each user's `~/.ssh/authorized_keys` as given,
replacing whatever was there. `AllowUsers`, `AllowGroups`, `DenyUsers` and
`DenyGroups` must admit the `sensible` account, or sensible couldn't reach the
host, so settings that wouldn't are rejected.

A setting that sshd takes more than once may be given a list, with each value
written as its own line. These are `Port`, `ListenAddress`, `AcceptEnv`,
`AllowUsers`, `AllowGroups`, `DenyUsers`, `DenyGroups`, `HostKey`,
`HostCertificate` and `Subsystem`. Lists from several roles are combined. Any
other setting takes one value, as sshd ignores all but the first.

### Host key

`manage_host_key: true` gives sshd a single host key that sensible generates
on the host, in place of the ones the installer made. It's ECDSA P-384, like
sensible's other SSH keys, and its private half never leaves the host. It
can't be combined with a `HostKey` setting.

```yaml
# roles/sshd/role.yml
sshd:
  manage_host_key: true
```

The next apply generates the key at `/etc/ssh/ssh_host_sensible_key` and
moves the host's pin to it the way `repin` moves a pin: the new key is pinned
beside the old, sshd is switched to offer only it, and the old pin goes once
a connection checked against the new key alone works. Then the installer's
keys, the other `ssh_host_*_key` files in `/etc/ssh`, are removed. Arch's
`sshdgenkeys` unit, which would make them again at boot, is masked. A run
that stops part way leaves the host reachable with what's pinned, and the
next apply finishes the move.

`sensible repin --new-key web1` replaces the key with a fresh one, moving the
pin in the same way. A run that stops part way can be run again, and picks up
the key it had generated. The host's [SSHFP records](dns.md#ssh-host-keys)
follow at the next apply.

Turning the setting off, or removing the whole `sshd` block, leaves sshd
offering the key it has, as it's the one pinned and the installer's keys are
gone.

### Over Tailscale SSH

With Tailscale SSH on, tailscaled answers port 22 on the host's tailnet
address in place of sshd, and lets in only who the tailnet's SSH policy
names. sensible never logs in through it. It takes over port 22 alone, so
have sshd listen on a second port as well, and give that port in the host's
`address`:

```yaml
# roles/sshd/role.yml
sshd:
  settings:
    Port: [22, 2222]
```

```yaml
# hosts.d/web1.yml
web1:
  address: web1.tailnet-name.ts.net:2222
```

sensible then reaches sshd itself over the tailnet, with its own key and the
host's pinned host key, and Tailscale SSH keeps port 22 and its policy.

A new host that's only reachable over the tailnet needs the second port open
before it's bootstrapped, as bootstrap connects to `address` too. Log in
through Tailscale SSH and write the file sensible will manage:

```sh
printf 'Port 22\nPort 2222\n' > /etc/ssh/sshd_config.d/10-sensible-listen.conf
systemctl reload ssh   # sshd on Arch
# Where a socket starts sshd, as on Ubuntu, restart that instead:
# systemctl daemon-reload && systemctl restart ssh.socket
```

Then bootstrap with `--user` as usual. The first apply replaces the file with
its own, giving the same ports.

On Arch, pacman leaves the package's `sshd_config` as a `.pacnew` when the
installed one has been changed. Only the package's includes `sshd_config.d`,
so sensible installs the `.pacnew` in its place.

## Known hosts

`ssh_known_hosts: true` writes `/etc/ssh/ssh_known_hosts` from the host keys
sensible has pinned, so ssh on the host trusts the other hosts without asking,
and keeps working when their keys are replaced. OpenSSH reads the file
alongside each user's own `known_hosts`.

```yaml
# roles/desktop/role.yml
ssh_known_hosts: true
```

Every host in the inventory with pinned `host_keys` is listed, the host itself
included, under the host part of its `address` and under its `dns_name`. Both
take the port from `address`, as that's the one sensible checks the key on:
another port may be answered by something else, such as Tailscale SSH.

When an apply moves hosts to new keys, as turning on `sshd.manage_host_key`
does, the files on the hosts in the run leave those hosts out until the moves
are done, then are written again with the keys they end up pinned to. A host
whose move stops part way is listed with every key it's still pinned to.
Files on hosts left out of the run, and every file after `sensible repin`,
follow at those hosts' next apply.

Once the setting is turned off, apply warns about the file and `sensible
prune` offers to remove it.

## Sudo with SSH keys

`pam_rssh` lets sudo authenticate with a key in the user's forwarded SSH
agent instead of a password. The keys that may go in `/etc/sudoers.keys`, and
sudo is told to keep `SSH_AUTH_SOCK`.

```yaml
# roles/base/role.yml
pam_rssh:
  keys:
    - ssh-ed25519 AAAA...
```

On Debian and Ubuntu, the module is installed from pam_rssh's release
packages, for the releases and architectures it publishes them for. On Arch,
it's built from the AUR. Removing `pam_rssh` takes the line out of PAM's sudo
configuration, so sudo goes back to asking for a password.

## Xfce settings

`xfconf` sets single Xfce settings for a user, leaving the rest of the
channel as it is. Each has a `user`, a `channel`, a `property` path and a
`type`, which is one of `string`, `bool`, `int`, `uint`, `int64`, `uint64`
and `double`, and its `value`. A property shows as a change when its value
or type differs.

A `value` written as a list sets an array, each item having the setting's
`type`. A list of one item is still an array, which differs from a single
value of the same type, and an array shows as a change when its items, their
order or their types differ. Setting an array leaves the properties below it
as they are.

```yaml
# roles/desktop/role.yml
xfconf:
  - user: chris
    channel: xfce4-keyboard-shortcuts
    property: /commands/custom/Super_L
    type: string
    value: /usr/bin/glauncher
  - user: chris
    channel: xfce4-panel
    property: /panels/panel-1/plugin-ids
    type: int
    value: [23, 25, 2]
```

While the user is logged in, Xfce holds its settings in memory, so the
setting is given to their session, as `xfconf-query` would, and takes effect
at once. Otherwise it's written into the channel's file under
`~/.config/xfce4/xfconf/xfce-perchannel-xml`, for their next login. Once no
role sets a property, it's left as it is with a warning, and prune offers to
reset it to Xfce's default.

## dconf settings

`dconf` sets single dconf keys for a user, such as GNOME and other GLib
applications' settings, leaving the rest of their database as it is. Each has
a `user`, a `key` path and a `value`, which is a GVariant in text form, as
`dconf write` takes it. Strings need their own quotes inside the YAML.

```yaml
# roles/desktop/role.yml
dconf:
  - user: chris
    key: /org/gnome/desktop/interface/color-scheme
    value: "'prefer-dark'"
  - user: chris
    key: /org/gnome/desktop/input-sources/sources
    value: "[('xkb', 'gb')]"
```

A key shows as a change when its value differs from what `dconf read` gives.
Values are compared by what they mean, so quotes, spacing and how numbers are
written don't matter, but type annotations such as `uint32` must be written
where `dconf read` prints them.

While the user is logged in, the key is set through their session, so it
takes effect at once. Otherwise it's written to their database, under
`~/.config/dconf`, for their next login. sensible installs dconf, and the
D-Bus tools it needs when the user isn't logged in. Once no role sets a key,
it's left as it is with a warning, and prune offers to reset it to its
default.
