---
title: How Wyrwood works
order: 4
product: wyrwood
relationships:
  references:
    - wyrwood
    - controller
    - agent
---

Wyrwood delivers OpenBao-backed secrets and signing to containers through a per-container directory of Unix sockets. A container holds no token, no key, and no secret file.

The controller's **web interface is the primary interface**. Sign in through your identity provider to approve agents, manage policies, bind containers, and inspect events. The CLI enrolls and operates each host's agent and provides diagnostics for automation. Start with the illustrated [Getting started](getting-started.md) tutorial, then use [Operate Wyrwood](operations.md) for daily tasks and [Command-line reference](cli-reference.md) for command flags and exit statuses.

![Wyrwood web interface and command-line demo](assets/demo.gif)

Wyrwood has two parts:

- The **controller** runs once per site as a container. It owns policy, serves a web interface, and holds the only OpenBao credential that can write policies and AppRoles.
- The **agent** runs on each Linux host with Docker Engine. It enrolls with the controller over SSH, reports every container, and publishes each bound container's sockets. The controller can also run this agent in its own process on a Linux host; see [Controller with a local agent](install.md#controller-with-a-local-agent).

A **policy** defines OpenBao access rules, the SSH identities the socket offers, and reusable container requirements. The container contract describes the socket directory mount target and environment variables.

A **binding** attaches one or more policies to a container key on an agent. Wyrwood tries devcontainer labels first, then Compose labels, then the container name. The controller combines the selected policies into an effective policy. The binding owns settings such as the access group, token lifetimes, and whether the agent reports a mismatch or recreates the container once. The controller creates one OpenBao AppRole per binding and hands the agent a role and a wrapped secret. The agent logs in, keeps the token in memory, and renews it when a selected policy enables agent token renewal.

Inside the container, the mounted directory holds two sockets:

- `vault.sock` speaks the OpenBao API. The agent replaces whatever credential the client sends with the container's own token. A tool that insists on logging in first receives a placeholder and proceeds.
- `ssh-agent.sock` is a standard SSH agent. Its identities are OpenBao Transit keys and OpenBao SSH-engine certificates named by the effective policy. Every signature is produced by OpenBao.

Mounting the directory rather than a socket file keeps a replaced socket visible inside a running container. Removing a key or path from the policy takes effect on the next request without a restart.

Wyrwood retains only bounded, categorical operational events. They contain no tokens, secret values, signatures, payloads, paths, or raw upstream errors.

The agent supports Linux hosts with Docker Engine. The controller runs anywhere a container can reach OpenBao and accept SSH connections from agents. For policy composition, access groups, and OpenBao namespace isolation, see [Policies, bindings, and contracts](policies-and-contracts.md). For programmatic integrations and schemas, see [Integration architecture and wire model](integration-model.md).
