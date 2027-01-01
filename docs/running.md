# Running sensible

```sh
sensible bootstrap web1 --user root   # Set up a new host for management
sensible bootstrap-binary -o FILE     # Make a binary that sets up new machines
sensible apply web1                   # Show the changes for a host and apply them
sensible apply                        # The same, for all hosts
sensible apply web1 --update-packages # Update all its packages first
sensible prune web1                   # Offer to remove what a host has left over
sensible repin web1                   # Pin a host to its strongest host key
sensible repin --new-key web1         # Replace a host's managed host key
sensible render web1                  # Show everything a host should have
sensible facts web1                   # Show what the agent reports about a host
```

Run `sensible -h` for every command and flag. Flags can go anywhere on the
command line, and each can also be set as an environment variable with the
`SENSIBLE_` prefix, e.g. `SENSIBLE_CONFIG` for `--config`. `--debug` shows
what the agents say on stderr.

Only run one command at a time on a configuration, and don't change its files,
such as by pulling, while one is running. sensible doesn't check for either.

## How a run works

The controller, the `sensible` command, connects to each host over SSH as the
`sensible` account, whose forced command runs the agent under sudo. The agent
is the same binary, run as `sensible agent`; if the one on the host isn't the
build the controller carries, it's upgraded first. The agent reports the
host's facts, such as its OS family and release, and the controller turns the
host's configuration and facts into an ordered list of resources: files,
packages, services, stacks and so on.

The agent checks each resource and reports what would change, which is shown
as the plan:

```text
> Resolving changes on web1
  ~ file /etc/ssh/sshd_config.d/10-sensible.conf
    --- /etc/ssh/sshd_config.d/10-sensible.conf
    +++ /etc/ssh/sshd_config.d/10-sensible.conf
    @@ -2,3 +2,4 @@
    +MaxAuthTries 4
    ↻ then reload ssh
  ? package tailscale  deferred
  ! volumes /srv/volumes
    /srv/volumes/old-stack
    no role declares these; run `sensible prune` to remove them once they're not needed
  ✓ 41 unchanged
```

- `~` is a change, with a diff of what it does. `↻ then` shows a handler the
  change triggers, such as reloading a service, which runs once after the
  host's other changes.
- `?` is deferred: it depends on an earlier change, such as a package from a
  repository that isn't added yet, or a role that isn't
  [fully applied](configuration.md#dependencies), so it's checked again during
  apply.
- `!` is a warning about something apply won't change, such as leftovers for
  prune, something `leftovers.external` expects that's missing, or a host that
  needs a reboot.
- `✗` is a resource that couldn't be checked. The rest of the host's plan is
  still shown, but clean-ups that remove what nothing declares are skipped, as
  they can't tell what's declared.

Before asking to confirm, apply asks about each file marked
`accept_remote` that's been changed on its host, and plans the host again
if the answer changes it. See [Files](files.md#changes-made-on-the-host).

Once confirmed, or straight away with `--yes`, the hosts are applied in
parallel, stopping at the first failure on each. Changes that aren't bound to
one host, such as DNS records, OIDC clients and the tailnet, are applied after
the hosts. A
host that couldn't be planned is treated like one outside the run, so only the
changes that depend on it are held back. A handler that fails, or a stack whose files changed but which
couldn't be recreated, is remembered on the host and done on the next apply.

Every file sensible writes starts with `# Managed by sensible.`, where the
format allows a comment, so it can tell its own files from others. The agent
keeps its own records under `/var/lib/sensible`, and logs what it does to
syslog as `sensible-agent`.

## Bootstrap

```sh
sensible bootstrap web1 --user root
sensible bootstrap web1 --user chris --host-key SHA256:...
sensible bootstrap web1 --rotate
```

Bootstrap connects as `--user`, root or an account with sudo, using the SSH
agent's keys or a password it asks for. On the host it creates the `sensible`
system account, installs the agent at `/usr/local/libexec/sensible-agent`,
and writes the sshd and sudoers configuration that lets the account run it,
and nothing else. It then connects the normal way to prove that works, and
saves the account's key and sudo password, encrypted, in
`hosts.d/<host>.state.yml`. The key is ECDSA P-384, rather than one on a
256-bit curve such as Ed25519.

A host with no `host_keys` yet is asked about the key it presents, for
checking against the provider's console. `--host-key` gives the expected
SHA256 fingerprint instead, for scripts. The accepted key is saved to the
state file, and every later connection must match it.

The key it asks for is the host's strongest: P-384 or P-521, then RSA of at
least 3072 bits, ahead of Ed25519 and P-256, which are on 256-bit curves, and
shorter RSA keys last. sshd's default keys include RSA 3072, so most hosts are
pinned to that. The machine sensible runs on is pinned the same way, from the
keys in `/etc/ssh`.

`--rotate` replaces a host's credentials. Without `--user`, it works through
the host's existing access: it authorizes the new key alongside the old one,
sets the new password, connects with them, saves them, and only then drops
the old key. A host whose access has broken can be bootstrapped again with
`--user --rotate`, as the setup is repeatable. Keys saved by older versions,
which were Ed25519, keep working until they're rotated; `--rotate` moves a
host to a P-384 key.

New credentials are saved as `pending_ssh_key` and `pending_sudo_password`
before the host is given them, so a bootstrap that stops part way doesn't
lock sensible out. Connections try them when the current ones are rejected,
and save them as current once they work.

The machine sensible runs on is bootstrapped without `--user`, with sudo
directly. It installs and starts sshd if it's missing, as that's how it's
reached afterwards, over loopback. A host counts as this machine when its
name in `hosts.d` is the machine's hostname.

### From install media

A new physical machine can be set up without logging in to it first, using a
bootstrap binary kept on the install media:

```sh
sensible bootstrap-binary -o /mnt/usb/sensible-bootstrap
sensible bootstrap-binary -o /mnt/usb/sensible-bootstrap-arm64 --arch arm64
```

The binary is the agent with the public half of the repo's bootstrap key
embedded. The first build makes the key, a P-384 one, and saves it,
encrypted, in `bootstrap.state.yml`. Nothing in the binary is specific to a
host, so build it once and use it for every machine; building it again gives
the same file.

`--new-key` replaces the bootstrap key, such as an Ed25519 one made by an
older version. Binaries built before then, and machines they've set up but
that haven't been bootstrapped yet, no longer work with the controller:
rebuild the binaries, and run the new one on such machines again.

After installing the OS, run the binary as root on the new machine. It sets
the machine up as bootstrap does, installing and starting sshd if it's
missing, but authorizes the bootstrap key, and sudo needs no password, as the
account's password is locked. It finishes by printing the machine's host key
fingerprints and the command to run on the controller:

```sh
sensible bootstrap web1 --bootstrap-key --host-key SHA256:...
```

That connects with the bootstrap key, checking the host key as bootstrap
always does, then rotates to the host's own key and sudo password the way
`--rotate` does, and only then drops the bootstrap key. Afterwards the host is
like any other, and the bootstrap key no longer gets in. A run that stops part
way can be run again, as with `--rotate`; if it stopped after saving the new
credentials, the next apply drops the bootstrap key.

### Moving to a stronger host key

Hosts pinned by older versions are usually pinned to their Ed25519 key.
`sensible repin [hosts...]` moves the named hosts, or every host, to the
strongest key they have. The agent reads the host's keys from `/etc/ssh` over
a connection checked against the current pin, and the new key replaces the
old only once a connection checked against it works. A host whose strongest
key is still on a 256-bit curve is left as it is. Host keys written by hand in
`hosts.d` are still accepted, so `repin` lists any to remove.

`sensible repin --new-key <hosts...>` replaces the host key that
`sshd.manage_host_key` gives each named host with a fresh one, moving the
pin with the same care. See [Host key](accounts.md#host-key).

## Apply

`sensible apply [hosts...]` plans the named hosts, or every host, and applies
the plan once confirmed. It exits with an error if anything failed.

`--update-packages` runs `pacman -Syu` or `apt-get full-upgrade` before
anything else, which fixes installs failing with a 404 from a stale package
index. It never reboots, but says when a host needs to.

## Prune

Apply warns about what sensible finds but didn't put there, such as files in
directories it manages, and about what it put there that nothing declares any
more, such as packages it installed, a stack's volumes or an account.
Prune lists those leftovers and asks about each:

```text
Remove /srv/volumes/old-stack from web1? [y=yes, n=no (default), i=ignore, p=preview, d=directory]
```

Answering `p` shows what's at a path, or which dependencies go with a package,
before asking again. For a group, prune lists the items before asking. An
`also removes:` line names dependencies that go with the package above it;
those dependencies count toward the number listed in the question. Use `e`
to ask about each package separately or `p` to show the list again.

When more of the host's leftovers are in the same directory as a path, or in
one above it, `d` lists those directories and how many pending removals are
under each:

```text
  1  /etc/app/conf.d/  3 pending removals
  2  /etc/app/  5 pending removals
  3  /etc/  6 pending removals
Remove the leftovers under which directory on web1? [1-3, b=back (default)]
```

Picking one answers `y` for this path and any others under that directory
that prune hasn't asked about yet, for this run only. Nothing else in the
directory is removed.

To keep a leftover, and stop apply and prune mentioning it again:

- For something sensible only knows it put there by its own record, such as
  a file it wrote, an account it created or an OIDC client, prune offers `f`
  instead of `i`. Answering `f` forgets it: sensible drops its record, leaving
  the thing itself as it is and no longer sensible's.
- For anything else, answering `i` adds it under `ignored` in the host's
  `hosts.d/<host>.state.yml`. Delete the entry there to see it again. For
  leftovers expected on many hosts, see [`leftovers`](files.md#leftovers).

A host with changes still to apply is skipped, as its leftovers may change
once they're applied. Generated secrets a role no longer uses are offered
too, and those of a role the host no longer has once its stack's volumes are
gone.

## Render and facts

`sensible render [hosts...]` prints everything a host should have, as apply
would make it, without changing anything: each file with its content and
ownership, and every other resource on a line, followed by the host's [OIDC
clients and APIs](oidc.md), with each client's secret shown as a placeholder.
`--json` prints them as JSON instead.

Render connects to the hosts for their facts. `--facts <file>` reads them
from a file as `sensible facts` prints them, so a configuration can be
rendered without reaching the hosts, or without the age identity, in which
case secrets are shown as placeholders:

```sh
sensible facts > facts.json
sensible render --facts facts.json web1
```

## Shell completion

The Arch package installs completions for bash and zsh, which complete
commands, flags, host names and the paths `secret show` takes. From a source
build, they're in `completions/`.
