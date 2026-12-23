---
title: Integration architecture and wire model
order: 11
product: wyrwood
relationships:
  references:
    - operator-interface
    - agent-controller-protocol
    - operational-events
---

Wyrwood exposes two separate SSH-authenticated programmatic boundaries and a
set of JSON Schema contracts for configuration, policies, protocol messages, and
operational events.

## Two SSH subsystems

Both programmatic protocols run over the controller's SSH listener (`ssh.listen`
in [Configuration reference](configuration.md)), authenticated strictly by SSH
public keys with host-key fingerprint pinning, but they are completely isolated:

- **Agent-controller subsystem (`wyrwood`, protocol version 2):** connects each
  host agent to the controller using newline-delimited JSON messages up to 1 MiB
  with unknown fields rejected. The SSH username is the agent's hostname. See
  [Agent-controller protocol reference](agent-controller-protocol-reference.md).
- **Operator subsystem (`wyrwood-operator`, protocol version 1):** connects
  automation scripts and Go programs via
  `github.com/wyrd-company/wyrwood/operator` and the `wyrwood` operator CLI
  commands. The SSH username starts with `operator:<label>`, which cannot
  collide with an agent hostname. Operator keys have their own approval table
  and grant model; neither key kind can act as the other. See
  [Go operator package reference](operator-go-reference.md).

A standalone JSON Schema specification for the `wyrwood-operator` wire messages
is tracked in
[wyrd-company/wyrwood#169](https://github.com/wyrd-company/wyrwood/issues/169).
Until that specification lands, the Go `operator` package is the authoritative
public client contract.

## Grant boundaries and least privilege

An operator key's grant names three lists: **Agents**, **Policies**, and
**Actions** (`read`, `bind`, `policy-write`).

- A binding that selects any policy outside the key's policy list is outside the
  grant; the key cannot read, change, or remove it.
- A key with `policy-write` cannot edit a policy that is currently selected by a
  binding outside its grant.
- Grants can only be created or edited in the controller web interface. An
  operator key cannot widen its own grant, and grant edits take effect on the
  next request even on an open SSH connection.
- Combining `bind` and `policy-write` lets a key author OpenBao HCL and bind
  containers to it inside the controller's OpenBao namespace; treat that
  combination as namespace-wide authority.

## Redaction and audit guarantees

Every public contract enforces strict secret isolation:

- Neither SSH subsystem ever carries an OpenBao token, an unwrapped AppRole
  secret identifier, a private key, an observed container environment value, or
  a secret value.
- Controller-to-agent `credential` messages carry only a short-lived
  response-wrapped secret identifier (TTL at most 5 minutes), and the agent
  reports back only the resulting token accessor for revocation.
- Operational events (see
  [Operational events reference](operational-events-reference.md)) use closed
  categorical vocabularies with no raw upstream error text, request bodies,
  secret paths, or credentials. Changes made by an operator key record the
  subject as `key:<label>`.

## Schema identity and upgrade compatibility

Each published JSON Schema carries a stable `$id` URI under
`https://wyrd.foo/wyrwood/schemas/` and rejects unknown fields
(`additionalProperties: false`). Both the agent-controller protocol and daemon
control JSON projections are versioned and unnegotiated; upgrades follow the
stopped rollout in [Install and upgrade Wyrwood](install.md#upgrade-order).
