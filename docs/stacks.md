# Compose stacks

A role with a `docker-compose.yml`, in the role or one of its
[partials](partials.md), is a stack: a Docker Compose project deployed to
`/srv/compose/<stack>` on each host that has the role. The stack's name is the
role's, with `/` replaced by `-` for child roles, and it's also the project's
name, so the compose file's `name` must match or be left out. The host needs
the [`docker`](software.md#docker) module.

```text
roles/app/
  role.yml             Volumes, extra files, environment and the usual settings
  docker-compose.yml   The compose file
  app.conf             Copied alongside it, if listed in compose.files
```

A stack is brought up with `docker compose up` and is in sync when every
service has its containers running. Whenever one of its files changes, the
whole stack is recreated. Stacks nothing declares any more are taken down and
their directories removed; their volumes are kept, and warned about for prune.

## Tags in the compose file

The compose file is written to the host with its comments kept and these tags
replaced:

- `!param name` is a role parameter's value.
- `!age` and `!generated name` are secrets. See [Secrets](secrets.md).
- `!volume name` is the path of one of the role's volumes, below.
- `!cert name/tls.crt` is the path of a certificate's file. See
  [Certificates](certificates.md).
- `!vhost example.com` is a domain name the host serves. See [DNS](dns.md).

`{host}`, `{hostname}` and `{stack}` work too, as in the rest of the role.

```yaml
# roles/app/docker-compose.yml
services:
  app:
    image: ghcr.io/example/app:1.2
    environment:
      APP_HOST: !vhost app.example.com
      DB_PASSWORD: !generated db_password
      WORKERS: !param workers
    volumes:
      - !volume data:/data
      - !cert app/tls.crt:/tls/cert.pem:ro
  db:
    image: postgres:17
    environment:
      POSTGRES_PASSWORD: !generated db_password
    volumes:
      - !volume database:/var/lib/postgresql/data
```

## Volumes

`compose.volumes` declares directories for the stack's data, made at
`/srv/volumes/<stack>/<name>`, each with an optional `owner`, `group` and
`mode`. sensible manages the directory but never what's in it. A compose file
mounts one with `!volume name`, followed by the rest of the mount, and a child
role mounts its parent's with `!volume ../name`.

```yaml
# roles/app/role.yml
compose:
  volumes:
    data:
    database: {owner: 999, group: 999, mode: 0700}
```

Bind mounts of anything else under `/srv/compose`, such as `./data`, are
rejected, as sensible removes what it doesn't put there. This includes named
volumes that bind a device there. Variables from `compose.env` are filled in
before the check, but mounts using other variables aren't checked. Volume
directories nothing declares any more are warned about, and prune offers to
remove them.

## Files and environment

`compose.files` lists files and directories in the role to copy into the
stack's directory, for the compose file to mount. Each is a path, or a
mapping with `path`, `owner`, `group`, `mode` and `template`; files default to
root:docker 0640. A file ending in `.age` is decrypted and written without the
suffix. With `template: true`, each file is rendered as a
[template](files.md#templates), with the same snippets and fields as
top-level files, so roles can contribute to a file the stack reads. The stack
is recreated when its rendered content changes.

`compose.env` is written as the stack's `.env`, so the compose file can use
its variables. Values can be plain or secrets, and can hold the tags above.
Partials can set `compose.env` too, and the role can only change what they set
with `!replace`.

```yaml
# roles/app/role.yml
compose:
  files:
    - app.conf
    - {path: certs, owner: app, mode: 0600}
    - {path: patterns.conf, template: true}
  env:
    APP_VERSION: "1.2"
    SMTP_PASSWORD: !age ...
```

## Migrations

`migrations` run commands around a stack's recreate when a value changes,
such as a database's major version or a password. Each has `on`, the value to
watch, and `before`, `after` or both. The first apply that has a migration and
brings the stack up only records the value, as there's nothing to migrate
from, so a migration has to be deployed before the change it handles. Until
an apply has done that, nothing is recorded and changing the value runs
nothing. That includes a migration added to a stack that's been running for
years, if the apply that adds it can't bring the stack up.

```yaml
# roles/app/role.yml
compose:
  volumes:
    database-16: {owner: 999, group: 999, mode: 0700}
    database-17: {owner: 999, group: 999, mode: 0700}
migrations:
  postgres-major:
    on: "17"
    before:
      - sh
      - -ec
      - |
        docker compose stop app
        docker compose exec -T db pg_dumpall -U postgres --clean --if-exists > "$MIGRATION_DIR/dump.sql"
    after:
      - sh
      - -ec
      - |
        docker compose stop app
        docker compose exec -T db psql -U postgres < "$MIGRATION_DIR/dump.sql"
        docker compose start app
```

This moves the stack above to a new major version of PostgreSQL, whose image
and `!volume` change along with `on`. Each major version needs a data
directory of its own, as it can't read another's, which also keeps the old
data until the new version is known to work. Everything that writes to the
database is stopped before the dump is taken, and stays stopped if the stack
then can't be recreated, as writes made after the dump would be lost when it's
restored. The database itself is left running, so `before` can be retried.

`before` runs ahead of the stack's files being changed, and the stack is then
recreated. `after` runs once it's up, and is retried on its own if it fails.
Both run in the stack's directory with the variables from its `.env`, and
`$MIGRATION_DIR` is a directory kept from the start of `before` until `after`
succeeds. What happens after a failure depends on whether `before` had
succeeded:

- If `before` fails or is interrupted, the stack's files haven't changed, but
  anything `before` stopped stays stopped. The next apply runs it again with
  an empty `$MIGRATION_DIR`, even if it had finished but that couldn't be
  recorded, so it mustn't destroy, or take offline, what it would need to read
  again. To give up instead, revert `on` along with the rest of the change:
  the next apply recreates the stack as it was, and runs neither command.
- Once `before` has succeeded, the migration is pending until `after` does.
  `before` isn't run again, even if `on` changes, such as to correct an image
  tag that couldn't be pulled. `after` runs against whatever the stack now
  has, and that value is recorded. Reverting `on` doesn't cancel it: `after`
  still runs, against the old version.

`on` can be an `!age` or
`!generated` secret, which is then hidden from plans and records, but the
commands can't hold secrets; they read them from `compose.env`'s variables
instead. Names are letters, digits, `-`, `_` and `.`.

A parent role without a stack of its own can have migrations too, such as one
that hands its volumes to a new owner. Its `before` runs ahead of any of its
children's stacks being changed, all of which are then recreated, and its
`after` runs once they're all up. It only runs on hosts with the parent role,
not those with just one of its children. There's no stack directory or `.env`,
so its commands run in `/` with only `$MIGRATION_DIR` added to the
environment, and `docker compose` needs `-p <child stack>` to reach a child's
stack. Its `on` can't be `!generated`, as there's no stack to save it for.

```yaml
# roles/media/role.yml
children: [jellyfin, sonarr]
compose:
  volumes:
    library: {owner: 1000, group: 1000}
migrations:
  library-owner:
    on: "1000:1000"
    before: [chown, -R, -h, "1000:1000", !volume library]
```

When a host's roles [depend on each other](configuration.md#dependencies),
`after` waits for the phase that brings up the last of the children's stacks.

Migrations can come from partials as well. One that nothing declares any more,
including under its old name if it's renamed, is forgotten once everything
else has applied, along with anything in its `$MIGRATION_DIR`. If it's
pending, `after` never runs and what `before` saved is deleted, which the plan
points out, so finish a migration before removing or renaming it.

## First-start actions

`first_start` runs a command once the stack is up, when bringing it up
started one of its services for the first time, and shows what the command
printed at the end of the run, after every host's results. It suits a
service that logs something you need to act on when it's new, such as a
login link. Each action has `service`, a service in the stack's compose file,
and `run`, the command.

```yaml
# roles/app/role.yml
first_start:
  login-link:
    service: app
    run: [sh, -c, "timeout 60 docker compose logs -f app | grep -m1 -o 'https://login\\.example\\.com/[^ ]*'"]
```

An action runs when its service had no container before the stack was
brought up: on a new stack, or when the service is added to a stack that's
already running. A service whose container already exists never runs its
actions, even when the stack is recreated or the action is new. Nothing
records that an action has run, so if the service's container goes, such as
when the stack is taken down by hand, its actions run again the next time
it's brought up, and they should be harmless to repeat.

The plan shows the actions that will run with the stack's changes. Like a
migration's `after`, an action runs in the stack's directory with the
variables from its `.env`, its command can't hold secrets, and if it fails it
runs again on the next apply. Names are letters, digits, `-`, `_` and `.`.
Actions can come from partials too, using their placeholders.
