---
title: Integrate scripts and programs
order: 10
product: wyrwood
relationships:
  references:
    - operator-interface
    - command-line-interface
    - agent-controller-protocol
    - operational-events
---

Use these guides when automating Wyrwood from scripts or Go programs. For the
complete Go API and CLI flags, see
[Go operator package reference](operator-go-reference.md) and
[Command-line reference](cli-reference.md).

## Script policies and bindings with the CLI

Every operator command is a thin wrapper over the `operator` Go package and
supports `--output json` for machine-readable output.

1. Present a key and wait for approval on **Operator keys** in the web
   interface:

   ```bash
   wyrwood operator login ssh://<controller-host>:2222 --label sample-script
   ```

   Replace `<controller-host>` with your controller's SSH hostname. Exit status
   `5` means the key is pending, rejected, or revoked.

2. Put policies and bind containers idempotently:

   ```bash
   wyrwood policy put sample-policy --file policy.hcl
   wyrwood bind --agent sample-host \
     --key 'devcontainer:/workspaces/sample|.devcontainer/devcontainer.json' \
     --policy sample-policy --access-group 1000 --output json
   ```

   Repeating `bind` with the same selection returns the existing binding. A
   `bind` with a different selection exits with status `10` and changes nothing.

3. Check readiness before starting a workload:

   ```bash
   wyrwood binding list --agent sample-host --output json
   ```

   Wait until `status.readiness` is `"ready"` (or `"waiting"` with a prepared
   directory for a `name` binding before the container starts).

4. Remove a binding safely:

   ```bash
   wyrwood unbind --agent sample-host \
     --key 'devcontainer:/workspaces/sample|.devcontainer/devcontainer.json'
   ```

   `unbind` succeeds even when the binding is already absent.

Key exit statuses for scripts: `5` (not approved), `8` (outside grant), `9`
(not found), and `10` (bound to a different selection). See
[Command-line reference](cli-reference.md#exit-statuses) for the full table.

## Select one key from an SSH agent

To avoid storing a private key file on disk, select one key from the running SSH
agent (`SSH_AUTH_SOCK`) by its SHA256 fingerprint, public key, or comment.

From the CLI:

```bash
wyrwood operator login ssh://<controller-host>:2222 \
  --agent-key SHA256:<key-fingerprint> --label ci-deployer
```

Replace `<controller-host>` with the controller hostname and
`<key-fingerprint>` with the key's SHA256 fingerprint.

From Go:

```go
agentConn, closer, err := operator.DialAgent(os.Getenv("SSH_AUTH_SOCK"))
if err != nil {
    return err
}
defer closer.Close()

signer, err := operator.SelectAgentKey(agentConn, "SHA256:<key-fingerprint>")
if err != nil {
    return err
}
client, err := operator.Dial(ctx, operator.Config{
    URL:     "ssh://<controller-host>:2222",
    Signer:  signer,
    HostKey: "SHA256:<controller-host-key>",
    Label:   "sample-tool",
})
if errors.Is(err, operator.ErrNotApproved) {
    // Key is recorded as pending; approve it on the Operator keys screen.
}
```

Only the selected key is offered during SSH authentication, so unrelated keys in
the agent are never recorded as pending. An OpenBao Transit key served through a
container's `ssh-agent.sock` can be used as the signer.

## Change a binding without restarting the container

The CLI `bind` command refuses to overwrite a different selection. Use
`ChangeBinding` in the Go `operator` package to update policies, settings, or
per-binding values in place while keeping the consumer directory and sockets
intact.

1. Read the current binding (requires `ActionRead`):

   ```go
   binding, err := client.GetBinding(ctx, "b-sample")
   if err != nil {
       return err
   }
   ```

2. Copy its `Settings` and submit `ChangeBinding` with the binding's current
   `Revision` (requires `ActionBind` covering the existing binding and all newly
   selected policies):

   ```go
   updated, err := client.ChangeBinding(ctx, operator.BindingChange{
       ID:       binding.ID,
       Revision: binding.Revision,
       Policies: append(binding.Policies, "sample-extra"),
       Settings: binding.Settings,
   })
   if errors.Is(err, operator.ErrRevisionDiffers) {
       // Another edit landed first. Read the binding again before retrying.
   }
   if errors.Is(err, operator.ErrPending) {
       // Saved with a new revision while OpenBao was unavailable.
       // Read the binding again and resubmit with the new revision.
   }
   ```

`Settings` replaces the binding's settings as a whole, so always start from the
returned `binding.Settings`. When the change succeeds, the controller revokes
the old token and delivers a fresh assignment without restarting the container.

## Validate protocol and event payloads against schemas

Use the published JSON Schemas when building tooling that reads or writes
Wyrwood messages or operational events:

- Register both
  [policy.schema.json](schemas/policy.schema.json) and
  [agent-controller-message.schema.json](schemas/agent-controller-message.schema.json)
  by their `$id` before validating agent-controller messages, because
  `#/$defs/effective/properties/ssh` references the policy schema.
- For lines of the `wyrwood-operator` subsystem, register
  [operator-message.schema.json](schemas/operator-message.schema.json) with both
  schemas above, which it imports. A response does not name its operation, so
  validate each line against the definition of the operation you sent:
  `#/$defs/bind-request` for the request and `#/$defs/bind-response` for its
  answer, or `#/$defs/error-response` when the answer has an `error`. The schema
  describes the controller of the same release. In a client, ignore a response
  field that you do not know, and treat an unknown error code as `failed`.
- Validate operational events against
  [operational-event.schema.json](schemas/operational-event.schema.json) (sample
  record: [operational-event.json](examples/operational-event.json)).
- Validate policy documents against
  [policy.schema.json](schemas/policy.schema.json) (sample document:
  [policy.json](examples/policy.json)).
