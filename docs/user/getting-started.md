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

## Prerequisites

Before starting this lesson, make sure we have:

- A running Wyrwood controller and an OpenBao `wyrwood` namespace with the `kv`
  (v2) and `transit` secret engines enabled (see
  [Install and upgrade Wyrwood](install.md#controller)).
- The `bao` CLI pointed at that OpenBao server (`BAO_ADDR`) and authenticated
  with an administrator token (`BAO_TOKEN`).
- A Linux host running Docker Engine with the Wyrwood agent package installed,
  or with the release executable installed and
  `sudo wyrwood agent service install` completed so the `wyrwood-agent` unit
  exists (see [Install and upgrade Wyrwood](install.md#agent)).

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

On the host, we point the agent at the controller. The command generates the
agent's key pair, prints its fingerprint, and asks us to accept the
controller's host-key fingerprint:

```bash
sudo wyrwood agent login ssh://controller.example.internal:2222
```

Now we sign in to the controller's web interface through our identity provider,
open **Agents**, compare the fingerprint with what `agent login` printed, and
approve the pending key.

![Agents page with one key pending approval](assets/web-agents.png)

After approval, we start the host agent service so it connects and reports our
`app` container:

```bash
sudo wyrwood agent service start
```

For a controller that runs its own local agent, see
[Controller with a local agent](install.md#controller-with-a-local-agent).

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

3. The contract. We keep the default, which mounts the consumer directory at
   `/run/wyrwood` and sets `SSH_AUTH_SOCK` and `VAULT_ADDR` to the sockets
   inside it.

After we bind `app`, the policy's **Bindings** tab lists the binding so we can
see what a policy change affects.

![Policy editor with a saved policy](assets/web-policy.png)

![The Bindings tab of a saved policy](assets/web-policy-bindings.png)

## Bind the container

Now we open **Bindings** and select **Add binding**. The screen lists the
reported containers that have no binding, including `app`.

![Reported containers with no binding](assets/web-add-binding.png)

We select **Add binding** on the `app` row. On **Key and policies**, we select
`teal`. On **Settings**, we leave **Access group** at owner-only (our
tutorial container runs as root) and **Enforcement** at `report`. We select
**Preview effective policy** to inspect the combined policy, then **Bind
policies** to save. The agent creates `/run/wyrwood/containers/app` on the
host, obtains the container's OpenBao token, and checks the contract.

For non-root containers that need a host access group, see
[Configure the access group](install.md#configure-the-access-group) and
[Access group](policies-and-contracts.md#access-group). For pre-binding a
container before it exists, see
[Bind a container before it exists](operations.md#bind-a-container-before-it-exists).

![Binding policies to a container](assets/web-bind.png)

![Binding settings on their own tab](assets/web-bind-settings.png)

Because `app` was started without the socket mount, Wyrwood reports it as
non-conforming. Now we recreate `app` manually with `--mount type=bind` and the
socket environment variables, keeping the same Docker name (`app`) and image
(`wyrwood-tutorial:local`). For automatic single-shot recreation, see
[Contract enforcement](policies-and-contracts.md#contract-enforcement).

```bash
docker rm -f app
docker run -d --name app \
  --mount type=bind,src=/run/wyrwood/containers/app,dst=/run/wyrwood \
  -e SSH_AUTH_SOCK=/run/wyrwood/ssh-agent.sock \
  -e VAULT_ADDR=unix:///run/wyrwood/vault.sock \
  --entrypoint sleep wyrwood-tutorial:local infinity
```

Use `--mount type=bind` rather than `-v` so Docker fails instead of creating a
root-owned source directory if the agent has not created it yet. Once `app`
starts, the agent restores its sockets and reports the binding as conforming.

![A bound container that conforms to its contract](assets/web-binding.png)

**Bindings** then shows the binding's state in the list. Select **Edit** on the
row to return to this screen.

![The bindings list with a binding and its container](assets/web-bindings.png)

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
