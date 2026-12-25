---
title: Integrate scripts and programs
order: 10
product: wyrwood
relationships:
  references:
    - operator-interface
    - operator-protocol
    - command-line-interface
    - agent-controller-protocol
    - operational-events
---

Use these guides when automating Wyrwood from scripts or programs. For the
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

   To prepare a dev container or a Compose service before it exists, add
   `--directory <directory-name>` and mount
   `<consumers root>/<directory-name>` in the container. See
   [Bind a container before it exists](operations.md#bind-a-container-before-it-exists).

3. Check readiness before starting a workload:

   ```bash
   wyrwood binding list --agent sample-host --output json
   ```

   Wait until `status.readiness` is `"ready"` (or `"waiting"` with a prepared
   directory for a binding that names its directory, before the container
   starts).

4. Remove a binding safely:

   ```bash
   wyrwood unbind --agent sample-host \
     --key 'devcontainer:/workspaces/sample|.devcontainer/devcontainer.json'
   ```

   `unbind` succeeds even when the binding is already absent.

Key exit statuses for scripts: `5` (not approved), `8` (outside grant), `9`
(not found), and `10` (bound to a different selection or directory name). See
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

## Write a client in another language

A Go program uses the `operator` package. Any other program needs an SSH client
library and the
[operator message schema](schemas/operator-message.schema.json).

1. Connect to the controller's SSH listener with public-key authentication and the
   username `operator:<label>`. A label is 1 to 64 letters, digits, `.`, `_`, and
   `-`, and starts with a letter or digit. Compare the SHA256 fingerprint of the
   host key with a pinned one, and stop when it differs.

2. An authentication failure means that the key is unknown, pending, rejected, or
   revoked: the controller does not say which. An unknown key is then listed as
   pending on **Operator keys**, where an operator approves it.

3. Open the `wyrwood-operator` SSH subsystem. Send one JSON object per line, and
   read one line for each, in the same order:

   ```json
   {"version":1,"operation":"policy-get","body":{"name":"sample-policy"}}
   ```

   `whoami` and `policy-list` take no `body`. Keep a request line under 1 MiB,
   since a longer one ends the session with no answer, and accept a response line
   of up to 16 MiB. Wait longer than 15 seconds for an answer: a request can wait
   for another change. The controller closes a connection with no traffic for 10
   minutes.

4. Read `body` on success and `error` on failure. Decide on `error.code`, not on
   `error.message`:

   | Code | Meaning | What to do |
   | --- | --- | --- |
   | `not-approved` | The key was revoked. The session ends. | Present a new key. |
   | `outside-grant` | The key's grant does not cover the request. | Ask an operator to change the grant. |
   | `not-found` | The policy, binding, or approved agent does not exist. | Create or approve it. |
   | `binding-differs` | The container key is bound to another selection or directory name. | Change the binding, or unbind it first. |
   | `revision-differs` | The binding changed after you read it. | Read it again and decide again. |
   | `invalid` | The request or its content is refused. `part` can name the part. | Correct the request. |
   | `pending` | The change is saved, and OpenBao has not applied it. | See below. |
   | `failed` | The controller could not do the request. | Try again later. |

5. After `pending`, finish the change:

   - Send the same `bind` again.
   - For a `binding-change`, read the binding and send the change with the new
     `revision`.
   - After a `policy-put`, the policy is saved, and sending it again does not apply
     it to the bindings that hold it. A binding has `applied` false until the
     controller applies it, which it does when it issues the binding's next
     credential. To apply it at once, send the binding's own selection with `bind`.

Send every required field that the schema names. The controller does not report
each one that is missing: a `policy-put` without `hcl` replaces the policy source
with an empty one.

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
