---
title: Getting started
order: 1
product: wyrwood
relationships:
  references:
    - command-line-interface
    - policy
    - container-contract
---

In this tutorial, we enroll one host agent, seed a sample secret and Transit
key in OpenBao, start a synthetic container, write one policy, bind the
container, and verify both `vault.sock` and `ssh-agent.sock` inside it. Use the
controller web interface for policy and binding changes; run the host and
container commands where indicated. For background on how the controller,
agent, and sockets fit together, see [How Wyrwood works](overview.md).

The recording below walks through enrolling an agent, creating a policy,
binding a container in the web interface, and running secret and SSH checks
inside the container:

![Wyrwood web interface and command-line workflow recording](assets/demo.gif)

## Seed OpenBao and start a test container

First, we create one synthetic KV secret and one Ed25519 Transit key in the
controller's OpenBao namespace (`wyrwood`) using an OpenBao administrator token:

```bash
export BAO_NAMESPACE=wyrwood
bao kv put kv/teams/teal/example value=teal-example-value
bao write -f transit/keys/teal-github type=ed25519
```

Expected output confirms the secret version and key creation:

```text
======= Secret Path =======
kv/data/teams/teal/example

======= Metadata =======
Key                Value
---                -----
version            1
```

Now, on the Docker host we will enroll, we build a minimal container image that
includes only the `bao` and `ssh-add` clients (with no stored credentials) and
start a synthetic container named `app`:

```bash
mkdir -p ~/wyrwood-tutorial && cd ~/wyrwood-tutorial
cat > Dockerfile <<'DOCKER'
FROM openbao/openbao:2.7.4
USER root
RUN apk add --no-cache openssh-client
DOCKER
docker build -t wyrwood-tutorial:local .
docker run -d --name app --entrypoint sleep wyrwood-tutorial:local infinity
```

Expected output prints the new container ID. We will bind this `app` container
once the host agent is approved.

## Enroll the agent

On the host, point the agent at the controller. The command generates the
agent's key pair, prints its fingerprint, and shows the controller's host-key
fingerprint for you to accept.

```bash
sudo wyrwood agent login ssh://controller.example.internal:2222
sudo wyrwood agent service start
```

Sign in to the controller's web interface through your identity provider,
open **Agents**, and approve the pending key after comparing its fingerprint
with the one the login command printed. The host's containers appear once
the agent reports in. For a controller that also runs its local agent, follow
[Controller with a local agent](install.md#controller-with-a-local-agent) to
enroll and approve that host; do not start a separate agent daemon.

![Agents page with one key pending approval](assets/web-agents.png)

## Write a policy

Open **Policies → New policy** and enter a name, such as `teal`.
Use **Graphical paths** to add paths and select their capabilities, or
**Raw HCL** to paste the example below. Select the SSH identities and keep
the default contract for this example. Choose **Save and validate** and check
that OpenBao accepts the policy. A policy has three parts:

1. The OpenBao policy, in HCL. For example, read access to one KV path and
   signing with one Transit key. Use **Agent token renewal** to control
   automatic renewal. Wyrwood supplies the lifecycle grants:

   ```hcl
   path "kv/data/teams/teal/*" {
     capabilities = ["read"]
   }
   path "transit/sign/teal-github" {
     capabilities = ["update"]
   }
   path "transit/keys/teal-github" {
     capabilities = ["read"]
   }
   ```

2. The SSH identities the agent socket should offer. Name the Transit key
   `teal-github`. Name an SSH-engine role if a host you reach trusts the
   OpenBao CA.

3. The contract. The default mounts the consumer directory at `/run/wyrwood`
   and sets `SSH_AUTH_SOCK` and `VAULT_ADDR` to the sockets inside it.

When binding, choose **Access group** from the groups reported by the running
host agent. The container processes must retain that numeric GID as a primary
or supplementary group. A capable agent also offers a custom numeric GID.
See [Access group](policies-and-contracts.md#access-group) for stale reports and
host group changes. Leave binding enforcement at `report` unless you want one
recreate with the mount applied on first bind. Preview the effective policy
before saving. TTL, access group, and enforcement are binding settings.

An access group is effectively required for non-root containers running as
another UID than the agent. Without it, the agent owns the directory (`0700`)
and sockets (`0600`); with it, their modes are `0750` and `0660`.

On each host, add the agent user to the chosen group and restart the agent.
For access group 1000:

```bash
getent group 1000
sudo usermod -aG <host-group-name> wyrwood
sudo systemctl restart wyrwood-agent
```

Replace `<host-group-name>` with the host group name for GID 1000. Create a
host group with that GID first if none exists. Use a separate group from
`docker`; the agent has no direct Docker access. Members of the access group
who can reach these sockets can use the
binding's OpenBao and SSH permissions. See
[Access group](policies-and-contracts.md#access-group).

After you bind a container, the policy's **Bindings** tab lists the binding. A
binding stays on that list, marked `Not reported`, when its
container no longer exists, so you can see what a policy change affects.

![Policy editor with a saved policy](assets/web-policy.png)

![The Bindings tab of a saved policy](assets/web-policy-bindings.png)

## Bind a container

Open **Bindings** and select **Add binding**. The screen lists the reported
containers that have no binding.

![Reported containers with no binding](assets/web-add-binding.png)

To bind a container before its agent reports it, select **Bind by typed key**
and give its key and directory name. See
[Bind a container before it exists](operations.md#bind-a-container-before-it-exists).

Select **Add binding** on the container's row. Its bind screen opens, with
its actions at the top and a summary of what you are about to save. Select one
or more policies on **Key and policies**, and change any defaults on **Settings**.
Use **Preview effective policy** to inspect the combined policy, then
**Bind policies** to save. You do not need to open every tab. If the controller
refuses the binding, the same screen shows why, selects the tab that holds the
problem, and keeps what you entered. The
controller binds by the most stable key the container offers and shows which
one it used. The agent creates the container's consumer directory, obtains
its OpenBao token, and checks the contract.

![Binding policies to a container](assets/web-bind.png)

![Binding settings on their own tab](assets/web-bind-settings.png)

A container created without the mount is reported as non-conforming. Either
add the mount and environment to the container's definition and recreate it
yourself, or set the binding's enforcement to `recreate` and bind again. A
recreate stops, removes, and creates the container once. Anything outside a
mount or volume is discarded, and an attached editor session reconnects.

For a manual recreate, use this order:

1. Bind the existing container and wait for the agent to create
   `/run/wyrwood/containers/<container-name>` on the host. Use the container's
   Docker name for this path, including when the binding uses a label key.
2. Add the mount and environment variables to the replacement definition.
   Use `--mount type=bind` so Docker fails if the source directory is absent.
3. Remove the old container and create the replacement with the same Docker
   name and binding key. Keep the Docker name even when the binding uses a
   label key: the consumer directory is named after the container. The agent
   keeps that directory through the gap and restores its sockets when the
   replacement receives its binding.

For example, replace our `app` container using the same `wyrwood-tutorial:local`
image with the mounted consumer directory and socket environment variables:

```bash
docker rm -f app
docker run -d --name app \
  --mount type=bind,src=/run/wyrwood/containers/app,dst=/run/wyrwood \
  -e SSH_AUTH_SOCK=/run/wyrwood/ssh-agent.sock \
  -e VAULT_ADDR=unix:///run/wyrwood/vault.sock \
  --entrypoint sleep wyrwood-tutorial:local infinity
```

Keep the image, other mounts, labels, and options your application needs.
Avoid `-v` for this mount: Docker creates a missing source as root, and the
agent rejects directories owned by another user.

If Docker has already created a root-owned source, stop the container before
repairing it. Check that the directory is empty, then replace it with one owned
by the agent service user. For the default service configuration without an
access group:

```bash
docker stop app
sudo rmdir /run/wyrwood/containers/app
sudo install -d -o wyrwood -g wyrwood -m 0700 /run/wyrwood/containers/app
docker start app
```

Stop if `rmdir` fails; do not recursively delete the directory. The agent applies
its configured access group when it opens the repaired directory. Repair before
starting the container so its bind mount refers to the new directory.

![A bound container that conforms to its contract](assets/web-binding.png)

**Bindings** then shows the binding's state in the list. Select **Edit** on the
row to return to this screen.

![The bindings list with a binding and its container](assets/web-bindings.png)

For a devcontainer named `app`, set the Docker name explicitly so rebuilds
reuse its consumer directory. Use the existing container's Docker name in both
`runArgs` and the mount source, and choose a name unique on that Docker host:

```json
{
  "runArgs": ["--name", "app"],
  "mounts": [
    "source=/run/wyrwood/containers/app,target=/run/wyrwood,type=bind"
  ],
  "containerEnv": {
    "SSH_AUTH_SOCK": "/run/wyrwood/ssh-agent.sock",
    "VAULT_ADDR": "unix:///run/wyrwood/vault.sock"
  }
}
```

## Use the sockets

Now we run commands inside `app` to verify that both sockets work with no token
or private key stored in the container:

```bash
docker exec app bao kv get kv/teams/teal/example
docker exec app ssh-add -L
```

Expected output for the secret read and SSH identity list:

```text
======= Secret Path =======
kv/data/teams/teal/example

==== Data ====
Key      Value
---      -----
value    teal-example-value
```

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... teal-github
```

The first command carries the container's token through `vault.sock` without
the container ever seeing it. The second lists the `teal-github` Transit key
through `ssh-agent.sock`; any SSH client or `git` push inside the container
using this key has OpenBao produce the signature.

## What we built and where to go next

We enrolled a host agent, saved a policy with OpenBao and SSH grants, bound a
container, and verified live secret and signing requests through its mounted
socket directory.

Next steps:

- Use [Operate Wyrwood](operations.md) for daily operations, policy renames and
  deletes, operator keys, and OpenBao namespace admin access.
- Read [Policies, bindings, and contracts](policies-and-contracts.md) to
  understand policy composition, per-binding values, and token lifetimes.
- Consult [Configuration reference](configuration.md) and
  [Command-line reference](cli-reference.md) when scripting or tuning settings.
