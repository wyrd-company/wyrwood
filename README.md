---
relationships:
  references:
    - wyrwood
    - controller
    - agent
    - command-line-interface
---

# Wyrwood

A proxy agent for ssh

[![CI](https://github.com/wyrd-company/wyrwood/actions/workflows/ci.yml/badge.svg)](https://github.com/wyrd-company/wyrwood/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/wyrd-company/wyrwood)](https://github.com/wyrd-company/wyrwood/releases) [Documentation](https://wyrd.foo/docs/wyrwood/)

Wyrwood delivers OpenBao-backed secrets and SSH signing to Docker containers through Unix sockets. Use secrets and sign with SSH keys without storing OpenBao tokens, private keys, or secret files inside the container.

![An operator enrolls a host, grants policy to a container, and checks secrets and SSH identities from inside it](docs/user/assets/demo.gif)

## Features

- Approve agents and manage policies for several Docker hosts from one controller's web interface.
- Give a bound container a `vault.sock` for OpenBao API requests and an `ssh-agent.sock` for signing with OpenBao Transit keys or SSH certificates.
- Control which containers receive which policies. Updated policy applies on the next request.
- Automate administrative work with the CLI or the Go `operator` package using a scoped operator key.

## Installation

Use Docker to pull the controller image.

```sh
docker pull ghcr.io/wyrd-company/wyrwood:latest
```

Install the Linux agent on each Docker host. For APT and RPM, first add the [Wyrd package repository](docs/user/install.md#agent).

| Channel | Command |
| --- | --- |
| Debian or Ubuntu | `sudo apt install wyrwood` |
| Fedora or another RPM-based distribution | `sudo dnf install wyrwood` |
| Arch User Repository | `paru -S wyrwood-bin` |

The [product releases](https://github.com/wyrd-company/wyrwood/releases) also carry standalone DEB and RPM packages and Linux archives for `amd64` and `arm64`. After downloading a package for your architecture, install it with `sudo apt install ./wyrwood_*.deb` or `sudo dnf install ./wyrwood_*.rpm`. If you downloaded an archive, follow the [archive instructions](docs/user/install.md#release-archive) to verify and extract it, then install the binary and its systemd units.

```sh
sudo install -m 0755 wyrwood /usr/local/bin/wyrwood
sudo wyrwood agent service install
```

For Go programs that automate the controller, add the [operator package](https://pkg.go.dev/github.com/wyrd-company/wyrwood/operator) to your module.

```sh
go get github.com/wyrd-company/wyrwood/operator@latest
```

## Prerequisites

- Linux with Docker Engine for the agent, and a container runtime for the controller image.
- An OpenBao server and an OpenID Connect provider for the controller. The [installation guide](docs/user/install.md#controller) covers the OpenBao AppRole, OIDC application, and controller configuration.

## Quickstart

Start the controller and install the agent using the [installation guide](docs/user/install.md). Follow the [Getting started tutorial](docs/user/getting-started.md) to enroll the agent, start the example container `app`, and bind it to the `teal` policy. The tutorial seeds a sample secret and signing key and configures `app` to use its mounted sockets.

From the Docker host, use the clients inside `app` to read the sample secret and list the signing identities.

```sh
docker exec app bao kv get kv/teams/teal/example
docker exec app ssh-add -L
```

Look for the value `teal-example-value` and the public identity for `teal-github`.

## Credits

- [OpenBao](https://openbao.org/) supplies secret storage, policy, and signing.
- [Docker Engine](https://docs.docker.com/engine/) supplies container identity, mounts, and lifecycle events.
- The controller UI uses [React](https://react.dev/), [Tailwind CSS](https://tailwindcss.com/), and components adapted from [shadcn/ui](https://ui.shadcn.com/).
