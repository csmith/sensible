# Tailnet

sensible can keep a tailnet's grants and IP sets, and look after its nodes,
so a role deploying a service also says what can reach it. The provider is
set in `sensible.yml`, with its settings under its name. Tailscale is
supported, through an OAuth client with the `policy_file` and `devices:core`
scopes, both with write access. `tailnet` defaults to the OAuth client's own.

```yaml
# sensible.yml
tailnet:
  provider: tailscale
  tailscale:
    oauth_client_id: kExample
    oauth_client_secret: !age ...   # From `sensible secret encrypt`
    tailnet: example.ts.net
```

The policy is worked out from every host's roles, whichever hosts are in the
run, so OS variants such as `role.arch.yml` can't declare grants or nodes.

## Grants

`tailnet_grants`, in a role or partial, is keyed by what's being reached, with
what may reach it in `from`, and the ports in `ip`, application capabilities
in `app`, or both, as a Tailscale grant has them.

```yaml
# roles/app/role.yml
tailnet_grants:
  db:
    - ip: ["tcp:5432"]
      from: [app]
  app:
    - app:
        tailscale.com/cap/relay: [{}]
      from: ["tag:relay"]
```

A target or source made only of letters, digits and hyphens is a node, by its
machine name on the tailnet. It goes into the policy as the node's addresses,
each with the node's name in a comment beside it. Anything else is the policy
file's own syntax and goes in as written, such as `ipset:servers`, `tag:ci`,
`autogroup:member`, a user, `*` or an address.

Entries for the same target with the same `ip` and `app`, from any role on any
host, become one grant listing all their sources. So the role of a service
that calls another can add itself to the other's grant, next to the
[`oidc_apis`](oidc.md#apis) entry that lets it get tokens.

`tailnet.grants` in `sensible.yml` takes the same, for grants no role owns:

```yaml
# sensible.yml
tailnet:
  grants:
    "*":
      - ip: ["*"]
        from: ["ipset:personal"]
```

## IP sets

`tailnet.ipsets` in `sensible.yml` names sets of nodes, addresses, prefixes
and other IP sets, which grants use as `ipset:<name>`. It's also where devices
sensible doesn't deploy, such as a phone, are named.

```yaml
# sensible.yml
tailnet:
  ipsets:
    personal: [phone, laptop]
    trusted: ["ipset:personal", 192.0.2.0/24]
```

## Nodes

`tailnet_nodes`, in a role or partial, names the nodes it brings onto the
tailnet: a host running Tailscale, or a service that joins as a node of its
own. `ipset` adds the node to an IP set, alongside its other members.

```yaml
# roles/app/role.yml
tailnet_nodes:
  "app-{host}":
    ipset: services
```

Every node named in `tailnet_nodes` or an IP set has its key expiry turned
off once it's on the tailnet. If tailnet lock hasn't accepted its signature,
apply says so, with the `tailscale lock sign` command to run.

A declared node that hasn't joined yet, such as a service that hasn't started,
is shown as waiting, and what names it leaves it out. Once hosts are applied,
the nodes are listed again, so one that joined during the apply is added
straight away; otherwise it's added on a later apply. Naming a node that's
neither declared nor on the tailnet is an error, and nothing is changed.

Apply warns about nodes on the tailnet that the configuration doesn't name.
Prune offers to remove each, or to ignore it, which records it in
`tailnet.state.yml`. A node a role declared and none does now is offered too,
to remove from the tailnet or to forget.

## The policy file

sensible owns the policy file's `grants` and `ipsets`, and only those that
something is declared for. The rest of the file, comments and formatting
included, is left as it is. The plan shows each section's change against the
live policy, so an edit made in the admin console shows as something apply
would undo. A section that means the same as what's declared is left as
written.

The new policy is checked with Tailscale's validation first, and only saved
if the policy hasn't changed since the plan read it. If it has, apply fails
and can be run again.
