# Changelog

## 0.7.4

### Fixes

- Building against the Wyrwood Go operator package now requires Go 1.27.5 or later.

## 0.7.3

### Features

- `wyrwood bind --directory NAME` and `BindRequest.Directory` in the Go `operator` package give a consumer directory name to a dev container or Compose key, as **Bind by typed key** does in the web interface. The agent then prepares the directory and its sockets before the container exists, so the first start of a container that a script sets up finds working sockets. A binding returns its `directory`. A bind without a directory name works as before. A bind that names a directory the binding does not have fails with exit status 10. Upgrade the controller before you use the option: an earlier controller refuses it. An agent also reports a container again when a binding moves it to another directory, so **Container setup** names the new directory at once and not only after the next container event.

## 0.7.2

### Fixes

- Wyrwood enables case-sensitive subject aliases on new OpenBao admin OIDC mounts with OpenBao 2.7.3 and later. Rerunning setup preserves the existing mount’s alias setting.

## 0.7.1

### Features

- A program can now change an existing binding's policies and settings, including
  the values its policies read, over the operator protocol, with `ChangeBinding`
  in the `operator` package. The change applies at once, as an edit in the web
  interface does: the container's old token is revoked, the container reads with
  the new selection without a restart, and its consumer directory and sockets stay
  in place. The change names the binding's revision: when another change came
  first, it fails with `ErrRevisionDiffers` and changes nothing. It needs the Bind
  action and a grant that covers the binding and every policy it selects. Before,
  a program had to unbind and bind again, which took the container's sockets away
  in between. The event history now lists each policy of a binding change as the
  binding held it before and after, and the operator key approval form says that
  Bind also changes bindings.
- An operator can now edit an approved operator key's grant. **Edit grant** beside
  the key on **Operator keys** opens its agents, policies, and actions, with **What
  this key can do** updating as you change them. **Validate** checks the grant
  without saving it, and **Save** applies it. The key keeps its fingerprint and
  label, and its next request uses the new grant, also on a connection that is
  already open, so letting a tool bind one more policy is one edit: no new key,
  configuration change, restart, or revocation. A save made after another edit of
  the same key is refused and changes nothing.

  A policy's new **Operator keys** tab, on **Create policy** and **Edit policy**,
  lists each approved key with its actions. Checking a key gives it the policy,
  and clearing it takes the policy away, when the policy is saved. The key's
  actions do not change, so its Read, Bind, and Policy write then reach the
  policy. A key that holds all policies shows checked and is not changed there.

  Each edit is recorded with who made it, when, and the old and new grant: the
  event history has one `operator-key-grant-changed` event per entry of the grant,
  and **Events** shows the edit as one row whose **Old and new grant** compares
  them. Only the web interface changes a grant; a key cannot change its own. The
  approval form no longer says that a grant cannot be changed.

  The operational event schema gains the `operator-key-grant-changed` operation
  and the `new-agent`, `action`, and `new-action` fields. Existing operations and
  fields are unchanged; a 0.7.0 controller refuses an event log that holds the
  new operation, so going back after a grant edit needs the event log from before
  the upgrade.

### Fixes

- For a binding keyed by a Compose service, **Container setup** examples now
  match the key. The Compose fragment sets the project name and service from the
  key and omits `container_name`; the `docker run` example supplies matching
  Compose project and service labels. Anyone who copied either example for such
  a binding before 0.7.1 should copy it again, because the container it made is
  not governed by the binding.

## 0.7.0

### Breaking

- The controller database moves to schema 5, and the controller sends a binding's `directory` in the policy set. A 0.6.1 controller refuses a schema 5 database at startup and leaves it unchanged, and a 0.6.1 agent closes the session when it receives a binding with a `directory`, so mixed versions do not stay connected. Use the stopped rollout: stop every agent, back up the controller state directory, upgrade the controller, upgrade every agent while it is stopped, then start the agents. Going back needs that backup.

### Features

- A container can now be bound by a key that is not `name` before it exists. On
  **Add binding**, **Bind by typed key** opens a bind screen where you choose an
  approved agent, type a `devcontainer`, `compose`, or `name` key, and, for a key
  other than `name`, a directory name. The agent creates that consumer directory
  and its sockets right away, so a container created with that key and a mount of
  the directory finds working sockets on its first start and reads its secrets
  through `vault.sock`. Every container the binding governs uses the directory,
  also when its name differs; the token follows the container as for a `name`
  binding. A directory name is required when no agent reports a container with the
  key. It uses the rule a container name follows, and another binding on the same
  agent cannot use it. The binding screen shows it. `wyrwood bind` takes no
  directory name and binds as before.

  The controller moves its database to schema 5 when it starts, keeping every
  binding as it was. A 0.6.1 controller refuses a schema 5 database and leaves it
  unchanged, so going back needs the state directory backed up before the
  upgrade. A policy set now carries the directory name of such a binding, which a
  0.6.1 agent rejects: stop all agents, back up the controller state, upgrade the
  controller, then upgrade the agents.
- When you approve an operator key, you now choose its agents and policies from
  lists of the approved agents and the stored policies, or select all agents or
  all policies. You can still type a name that does not exist yet, such as a
  policy the key will create. Before you approve, the form states what the key can
  and cannot do with each action, on which agents and policies, and that the grant
  cannot be changed after approval. Before, you typed each name, and the form did
  not show what the grant allowed.

### Fixes

- **OpenBao keys** and the policy editor list Transit keys again after a key is imported into the Transit mount. OpenBao then lists an `import/` directory beside the keys, and the controller tried to read it as a key, so both pages showed no Transit key and said OpenBao did not answer. A key that cannot be read no longer empties the list: the page names that key and the failure, such as permission refused, and lists the others. "OpenBao did not answer" now shows only when OpenBao did not answer; a refused list says permission refused.
- Sign-in now works with an identity provider whose key set also holds an
  elliptic-curve key on a curve Wyrwood cannot use, or an RSA key larger than it
  accepts. Wyrwood ignores such a key and verifies with the other keys. Before,
  the whole key set failed to load, and sign-in failed.
- Below 792 pixels wide, the web interface shows the navigation as a bar with a **Menu** button, so the page heading, its actions, and the policy editor's tabs start in the first screen on a phone. The tabs of the policy editor and the binding editor stay in one row that you scroll sideways; an edge with more tabs beyond it fades, and a tab you focus or select scrolls into view. **Menu** shows every destination with its pending count, the OpenBao status, **Report an issue**, and **Account**. Escape closes it.
- When you rename a policy to its current name, the policy page now says that the name did not change. Before, the page opened with no message. The rename still changes nothing.

## 0.6.1

### Fixes

- The controller image now builds. 0.6.0 has no controller image, because the image build did not copy the public `operator` package. Its archives, DEB and RPM packages, and Go module are not affected. To run the controller from the image, use this version.

## 0.6.0

### Breaking

- The controller database moves to schema 4, and agents send a new `binding-status` message. A 0.5.x controller refuses a schema 4 database at startup and closes the session of an agent that sends the message, so mixed versions do not stay connected. Use the stopped rollout: stop every agent, back up the controller state directory, upgrade the controller, upgrade every agent while it is stopped, then start the agents. Going back needs that backup.

### Features

- The Status tab of a binding's screen now shows whether the binding is ready: **Ready**, **Waiting**, **Failed**, or **Unknown**, with the reasons, each consumer directory with its applied access group and listening sockets, and the last login or renewal error. A `name` binding shows its directory before its container exists, so a wrong access group is visible with no look at the host. Readiness comes only from the connected agent, so a removed container cannot read as conforming. The agent reports this in a new `binding-status` message, which an older controller rejects: stop all agents, upgrade the controller, then upgrade the agents.
- A `name` binding now has its consumer directory and sockets before its container exists, so the container's first start finds working sockets. They stay when the container is removed and return after an agent restart, also when Docker is not running yet. The agent holds a token only while a container has that name: it gets one when the container is first observed, also in the `created` state, and revokes it when the container is removed. Until then, requests to `vault.sock` answer with status 503 and the error `no-token`. After an upgrade, a stored `Not reported` name binding gets its directory and sockets on its agent. Bindings on other keys behave as before.
- The agent now starts a bound container after a host reboot, once its sockets are ready. Docker's own start fails on the missing consumer directory and does not retry. The agent acts only on an exited container with a restart policy whose recorded error names that directory as missing. The Engine proxy now permits container start on every host, so a compromised agent can start any stopped container. Stop, remove, and create still need `allow-recreate`. A `-v` bind does not get this recovery; use `--mount type=bind`.
- Scripts and programs can now manage policies and bindings over SSH. `wyrwood operator login` presents a key, from a generated file or as one selected key of an SSH agent, and an operator approves it on the new **Operator keys** screen with a grant: allowed agents, allowed policy names, and the actions `read`, `bind`, and `policy-write`. `wyrwood policy put|get|list`, `wyrwood bind`, `wyrwood binding list|get`, and `wyrwood unbind` act inside that grant, and each is safe to repeat. Events name the key as `key:<label>`, and revocation from the web interface takes effect at the key's next request. An operator key has its own SSH subsystem and approval list, so it cannot act as an agent, and an agent key cannot act as an operator. Go programs use the new public package `github.com/wyrd-company/wyrwood/operator`. The controller moves its database to schema 4 when it starts.
- One policy can now apply to many bindings with a different path for each. Write `{{binding.name}}` in a path stanza, for example `path "kv/data/sample/{{binding.slug}}"`, and each binding sets its own value on the binding screen. The preview shows the path with the value. A value holds only letters, digits, underscores, and hyphens, so it cannot reach another binding's path. A binding with no value for a placeholder is refused when you save it, and so is a policy edit that would leave one without a value. OpenBao evaluates these paths through identity templating, so this needs no new OpenBao policy for each container and no new controller permission.

## 0.5.0

### Breaking

- Controller state moves to schema 3, and a policy created under a name used before has a new OpenBao policy, `wyrwood-<name>--<number>`. A token that outlived the earlier policy has no access to the new one, and creating a policy under a used name stays supported. The controller migrates its database at startup: every row stays, existing policies keep `wyrwood-<name>`, existing assignments keep their identity, and live tokens stay valid. A 0.4.x controller refuses a schema 3 database at startup, so back up the state directory before upgrading. Agents and the controller upgrade together, as the stopped rollout requires: a 0.4.x agent rejects the assignment field that names a reused policy.

### Features

- The Containers page is now the Bindings page at `/bindings`. It lists every stored binding, including one whose container the agent no longer reports, which is marked `Not reported`. **Add binding** opens a screen that lists reported containers with no binding, so that every reported container stays visible. Links to `/containers` redirect to `/bindings` and keep their agent filter, text filter, and sort. A container selected by a former link is not kept.
- Add a Report an issue link to the sidebar foot of the web interface. It opens the GitHub new-issue form in a new tab and sends no data about your site.
- Move binding controls from a side panel to separate full-width screens: `/bindings/new` to bind a container and `/bindings/{id}` to change a binding. A failed create or change stays on the same screen with its message and the values you entered.
- Add explicit row actions and split the long policy and binding screens into tabs. Binding rows have an Edit action and inventory rows an Add binding action, with the container links kept. The policy and binding screens have their actions at the top, and a form submits every field from any tab. Binding screens show a live summary of their decisions. A refused save selects the tab that holds the problem when one tab owns it, and a required field on a hidden tab is shown and focused.
- Delete a policy from its page, through a confirm screen that names the policy and its OpenBao policy. Delete removes both, and is refused while any binding selects the policy, including a binding marked `Not reported` or on an agent that is not approved. The screen lists each binding that blocks the delete. The operational event schema gains the `policy-deleted` operation, recorded with the outcome, policy, and operator. Existing operations and fields are unchanged; a 0.4.x controller refuses a log that holds the new operation.
- A saved policy's page has a **Bindings** tab that lists every binding that selects it, with the container, agent, key, and state, and a link to the binding. A binding whose container is gone stays listed, marked `Not reported`. The header states the number of bindings and agents.
- Rename a policy from its page, including a policy that bindings select. The screen states how many bindings are affected, and each gets a fresh credential with its token lifetime unchanged. The policy keeps its document and bindings and moves to an OpenBao policy for the new name, and the controller removes the old OpenBao policy once every binding has moved, retrying without a client or a restart while that work is pending. A later policy under the old name is a different policy, and a token of the renamed one has no access to it. The operational event schema gains the `policy-renamed` operation and a `new-policy` field. Existing operations and fields are unchanged; a 0.4.x controller refuses a log that holds the new operation.

### Fixes

- Show the label on the New policy button at rest, and keep text readable on
  every link styled as a button.

## 0.4.1

### Features

- Show effective controller settings in a read-only web admin page with operator authorization and an explicit projection that excludes credentials and credential-file paths.
- Run the shared host agent inside the controller with opt-in local-agent configuration, retaining standalone enrollment, approval, Engine isolation, and local status commands. Join recreate workers and drain admitted operator requests before releasing durable state during shutdown.
- Choose binding access groups from the running agent’s reported process groups,
  reject known unassignable selections on the server, and explain unknown reports,
  host restarts, owner-only access, and container application group retention.

### Fixes

- Build the controller interface with pnpm 12 while preserving locked dependency versions.
- Update the controller SSH server to the supported Charm SSH and Wish modules, including authentication and connection handling fixes.
- Publish the user documentation from docs/user in the wyrd.foo v2 format, with a products map, structured install entries, highlights, the web interface screenshots as product media, and the product logo and favicon.
- Keep controller image builds working with Node.js 26 by installing Corepack explicitly.
- Keep Renovate updates for the OpenBao ACL parser on HCL 1 to preserve policy
  syntax compatibility and avoid adding an unused HCL 2 module.

## 0.4.0

### Features

- Show containers across all approved agents by default, with agent and text filters, sorting, and disconnected last-report state.
- Show copyable container mount and environment setup from the agent report and effective binding contract.
- Manage fixed token lookup and retirement grants and control actual agent renewal with a policy setting. Keep container renewal local and return real token metadata without revealing the credential.

### Fixes

- Submit package releases with the publisher action that accepts AUR service files and lifecycle hooks.
- Publish the account menu and version status screenshots with the wyrd.foo docs.
- Document a stopped controller-first upgrade procedure and include the container setup screenshot in published documentation.

## 0.3.0

### Features

- Add graphical policy paths with KV metadata browsing, identity toggles, environment controls, and duration pickers while preserving raw HCL.
- Add a separate CLI provisioning flow for OIDC secret admins on selected OpenBao KV v2 mounts, with namespace UI links in the sidebar and policy editor.
- Warn in the policy editor when HCL reaches outside configured mounts, with a shared catalog of expected secret engines.
- Add per-identity not-forwardable SSH policy selectors and refuse signing after a verified forwarding session bind.
- Add a separate Engine proxy to enforce the host recreate permission.
- Allow container bindings to select multiple policies and preview effective HCL, SSH identities, and contract requirements. Token TTL, access group, and enforcement belong to each binding. Binding tokens omit the implicit default policy; authors supply self-operation grants.
- Show controller and agent build versions, flag older agents, and add opt-in release checks with configurable interval and timeout. Agents that omit their version remain supported.

### Fixes

- Run repository checks and OpenBao-backed tests on pull requests and pushes to main.
- Report socket-access failure when a container user cannot be verified as a member of the policy access group.
- Migrate the controller web interface to React with shadcn/ui and Tailwind v4, embedded in the executable and container image.
- Turn the sidebar account element into an accessible menu with Security and sign out.
- Treat an overlapping token self-revocation as successful when OpenBao confirms the token cannot authenticate.

## 0.2.3

### Fixes

- Report non-conforming contracts when consumer sockets are unavailable or the container user cannot reach owner-only sockets.
- Document access-group setup and show group assignment failures in the web interface and agent container listing.
- Preserve consumer mount directories across manual container recreation so replacement containers receive their sockets.

## 0.2.2

### Fixes

- Enable the agent service at boot when starting package or archive installations; stopping the service preserves boot startup.
- Report OpenBao reachability correctly when a namespace is configured.
- Replace the placeholder concentric-circle mark with the Wyrwood tree emblem across the web interface: light and dark SVG variants in the app palette, an adaptive SVG favicon, a multi-size favicon.ico, and an Apple touch icon.

## 0.2.1

### Fixes

- Document a dedicated OpenBao namespace as the supported controller deployment, so that a compromised controller or operator can grant nothing outside Wyrwood's namespace. The controller's own policy and AppRole are named outside the `wyrwood-` prefix, and binding AppRoles accept only their own managed policy.

## 0.2.0

### Features

- Split Wyrwood into a controller and an agent. The controller owns policy, serves a web interface that operators sign in to through OpenID Connect with group-based admission, and manages OpenBao policies and AppRoles. The agent watches Docker Engine, binds containers to policy, and publishes a per-container vault socket and ssh-agent socket. Keys and secrets live in OpenBao; the host SSH-agent upstream, fingerprint allowlists, and terminal interface are removed.
