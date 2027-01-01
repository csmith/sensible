# Changelog

## Unreleased

### Stronger SSH keys

- Bootstrap makes ECDSA P-384 keys instead of Ed25519; `--rotate` moves a
  host over, and `bootstrap-binary --new-key` replaces the bootstrap key
- New hosts are pinned to a host key off 256-bit curves where they have one,
  and `sensible repin` moves existing hosts to one
- `sshd.manage_host_key` replaces the installer's host keys with a single
  P-384 key sensible generates, and `sensible repin --new-key` replaces it
- `dns.sshfp` publishes SSHFP records for each host's keys
- `ssh_known_hosts` writes the keys sensible pins for every host to
  `/etc/ssh/ssh_known_hosts`, including keys hosts move to in the same apply

### Tailnet

- `tailnet` in `sensible.yml` keeps a Tailscale tailnet's grants and IP sets,
  leaving the rest of its policy file as written
- Roles declare grants with `tailnet_grants`, naming nodes by machine name,
  and the nodes they bring onto the tailnet with `tailnet_nodes`
- Named nodes have key expiry turned off, unsigned nodes are reported for
  tailnet lock, and prune offers nodes nothing names

### Other changes

- `xfconf` settings can set arrays, by giving a list as the `value`
- Add `dconf`, to set single dconf keys for a user, such as GNOME settings
- Add `sensible secret rekey`, to re-encrypt every secret to new recipients
- Pocket ID can be told which client metadata documents to accept, and APIs
  can grant access to every client registered with one
- Hosts that share an OIDC client can be applied one at a time
- `sensible render` shows each host's OIDC clients and APIs
- Prune can remove every leftover under a directory at once, by answering `d`
- `files` can `reload` or `restart` systemd units when they change
- Add `keyboard`, to set an Arch host's keyboard layout
- Roles can depend on other roles with `depends_on`, and wait until they're
  ready with `ready_when`
- `first_start` runs a command when a stack's service starts for the first
  time, and shows its output at the end of the run
- Prune labels its choices, lists grouped leftovers before asking, and keeps
  what sensible put on a host by forgetting it (`f`) rather than ignoring it
- Prune asks about unused generated secrets by name, such as
  `app.db_password`, without warning about volumes
- Hosts that don't answer are given up on after 10 seconds, and each host's
  connection result shows as soon as it's known

### Bug fixes

- Fix migrations being recorded when their stack fails to come up, repeating
  when their value is corrected part way, and blocking hosts whose child
  stacks are applied in different phases
- The plan says when forgetting a migration deletes files it saved

## v1.0.0 - 2026-11-29

_Initial release_