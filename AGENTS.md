# AGENTS.md

sensible is a Go tool that configures Linux hosts. A controller reads YAML
config, plans each host's resources, and sends them to an agent on the host
over SSH (the same binary, run as `sensible agent`). The README introduces it
and `docs/` explains how it's used.

## Layout

- `cmd/sensible`: CLI wiring only.
- `internal/config`: reads the config directory, including roles, partials,
  stacks and secrets, and merges it per host.
- `internal/features`: turns a host's config and facts into resources.
- `internal/host`: the agent, including resource implementations and the
  controller-agent protocol.
- `internal/run`: the controller, including bootstrap, planning, transports and
  agent builds.
- `docs`: user documentation, one page per subject area.
- `test/containers`: disposable Debian and Arch hosts to try changes against.

## Checks

```sh
go test ./...
go vet ./...
make            # Builds ./sensible with embedded agents
```

Tests don't need the agents to be generated, but a binary used against real
hosts does. A plain `go build` skips `go generate`, so it embeds whatever is in
`internal/run/agents`: nothing on a fresh checkout, or possibly stale agents.

To exercise a change on real hosts, follow the instructions at the top of
`test/containers/up.sh`. It needs a Docker daemon that allows `--privileged`.

## Rules

- Bump `host.ProtocolVersion` whenever a message or resource changes. `Hello`
  and `Upgrade` must never change shape, so any controller can upgrade any agent.
- Keep `completions/` in step with the commands and flags in `cmd/sensible`.
- Keep `docs/` in step with config fields, features and commands: a change to
  what users write or run changes the page that covers it.
- Features must handle both Debian and Arch hosts.
- Running sensible in parallel on one configuration, or changing its files
  during a run, isn't supported. Don't add code to handle it, or raise issues
  about it.
