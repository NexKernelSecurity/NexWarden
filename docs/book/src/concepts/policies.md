# Policies

A policy is a YAML file that says which connections each program may make.

```yaml
apiVersion: nexwarden/v1
kind: Policy
metadata:
  name: web-01
defaultAction: deny                 # programs no rule selects
rules:
  - name: webapp
    selector: { unit: webapp.service, user: webapp }
    network:
      - { protocol: tcp, cidr: 10.0.2.10/32, ports: [5432] }
      - { protocol: tcp, dns: api.stripe.com, ports: [443] }
```

## How it decides

For a connection from a process with identity *I*:

1. The rules whose **selector** matches *I* cover it. If none does,
   `defaultAction` applies (`allow`, `audit` or `deny`).
2. If at least one rule covers it, the connection is allowed when **any**
   permission of those rules matches it, and denied otherwise.

There are no deny rules and no rule order: permissions only add. A program the
policy covers can do exactly what its rules list. Two consequences:

- `defaultAction: deny` turns the policy into an allow-list for the whole host.
- `defaultAction: allow` restricts only the programs the policy names, which is
  how you start with one service ([Example policies](../examples.md)).

A permission matches on direction, protocol, peer (`cidr:` or `dns:`) and
ports. An `action: audit` rule allows its traffic but flags it, so you can mark
connections you want to review without breaking them.

## Where policies come from

You rarely write one from scratch:

1. In learn mode, the agent aggregates connections per identity into flows.
2. `nexwarden policy generate` writes a minimal, commented policy from them.
3. You review it, `policy lint` and `policy diff` it, and install it with
   `policy apply`.

Larger setups compose policies from **rule packs** (`kind: RulePack`, pulled in
with `include:`). NexWarden ships packs for eight industrial protocols in
`policies/packs/ot/`.

## How it reaches the kernel

The agent compiles the policy into kernel lookup tables, one set of entries per
identity it has seen. There are two banks: the new policy is written into the
inactive one, then a single write switches banks. A connection is decided by the
old policy or the new one, never by a mix. A policy that fails to load or compile
leaves the previous one in place.

Every applied version is kept (the last 10), with who applied it and its hash,
and `nexwarden policy rollback` returns to the previous one. With
`policy.trusted_keys`, only policies signed with minisign are accepted.

## Further reading

- [Writing policies](../POLICY.md): the format, DNS names, the rollout, signing.
- [Policy reference](../reference/policy.md): every field, generated from the
  schema.
- [OT/ICS guide](../OT-SAFETY.md): guards for industrial protocols and Modbus
  function codes.
