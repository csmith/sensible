# DNS

sensible can keep the records for its hosts, and for the names they serve, in
a DNS provider. The provider is set in `sensible.yml`, with its settings under
its name. MyDNSHost is supported.

```yaml
# sensible.yml
dns:
  provider: mydnshost
  mydnshost:
    auth_user: !age ...   # From `sensible secret encrypt`
    auth_key: !age ...
  vhosts:
    - type: CNAME
      content: "{host}"
```

## Host names

A host with a `dns_name` in `hosts.d` gets A and AAAA records for the default
addresses its agent reports. Records of a family the host reports no address
for are left alone, as are TTLs.

```yaml
# hosts.d/web1.yml
web1:
  address: 203.0.113.10
  dns_name: web1.example.com
```

## SSH host keys

With `sshfp: true`, a host with a `dns_name` also gets an SSHFP record, with a
SHA-256 fingerprint, for each host key its sshd offers, and any other SSHFP
records at its name are removed. Keys of a type SSHFP has no number for are
left out. SSH clients only trust these records when the zone is signed with
DNSSEC.

```yaml
# sensible.yml
dns:
  provider: mydnshost
  sshfp: true
```

When an apply moves a host to the key `sshd.manage_host_key` gives it, its
records are planned and applied once the move has worked. `sensible repin
--new-key` doesn't change DNS, so the next apply brings the records in line.
Turning the setting off removes the records sensible made.

## Virtual hosts

A role marks the domain names that a host serves with `!vhost`, in its files, its
compose file, its parameters' defaults or the arguments it gives partials. The
tag is replaced by its text, so it goes where the name would be written
anyway. Several names are separated by commas or spaces.

```yaml
# roles/app/docker-compose.yml
services:
  proxy:
    environment:
      HOSTNAME: !vhost app.example.com
```

```yaml
# hosts.d/web1.yml
web1:
  dns_name: web1.example.com
  roles:
    blog:
      domain: !vhost "blog.example.com, www.blog.example.com"
```

With `dns.vhosts`, each vhost gets those records for every host serving it,
with `{host}` replaced by the host's `dns_name`, and its other A, AAAA and
CNAME records are removed. A host that serves vhosts needs a `dns_name`, and a
vhost can't be a host's `dns_name`, as both would set its address records.

A vhost in a zone the account doesn't have, or can't change, is left alone
with a warning. A host name in one is an error.

## Retired names

sensible remembers each host name and vhost it has set records for in
`dns.state.yml`, in the configuration directory, with the record types it
manages there. Once no host in `hosts.d` has the name as its `dns_name` or
serves it as a vhost, those records are removed and the name is forgotten.
Types it doesn't manage there, such as MX, are left alone.

This only depends on the configuration, not on which hosts are in the run: a
name a host outside the run still has isn't removed, and a name nothing has
any more is removed whichever hosts are run. A retired name in a zone the
account doesn't have, or can't change, is left alone with a warning, and
remembered until it can be removed. While a host sets a role parameter the role
doesn't declare, its vhosts can't all be worked out, so retired names are left
alone, with a warning, until that's fixed.

Names retired before sensible kept `dns.state.yml` aren't in it, so their
records have to be removed by hand.

## When changes are made

DNS changes are planned from every host's configuration once the hosts in the
run have been planned, and shown with the rest of the plan. They're applied
after the hosts, even if a host in the run couldn't be planned: its own name
is only changed if it could be reached, and its vhosts still get the records
for every host serving them, as both come from its facts and the inventory
rather than its plan.
