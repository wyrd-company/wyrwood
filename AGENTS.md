# Wyrwood

Wyrwood delivers OpenBao-backed secrets and signing to Docker containers through Unix sockets. A controller owns site policy and a host agent applies that policy to bound containers.

## Why this exists

- Give containers access to the secrets and signing they need without distributing credentials to workloads or their images.

## Outcomes

- An operator can manage container access from one controller across Docker hosts at a site.
- A bound container uses standard OpenBao and SSH agent clients through its own Unix sockets. OpenBao tokens, private keys, and secret files stay outside the container.
- Each binding scopes requests to the container’s policy, and policy changes apply on the next request.

## Glossary

- [Controller](docs/terms/controller.yml) owns policy at one site.
- [Agent](docs/terms/agent.yml) applies bindings on one Docker host.
- [Operator](docs/terms/operator.yml) administers a Wyrwood site.
- [Operator key](docs/terms/operator-key.yml) gives a program scoped administration access.
- [Policy](docs/terms/policy.yml) defines OpenBao access, offered SSH identities, and container requirements.
- [Container contract](docs/terms/container-contract.yml) describes the required mount target and environment variables.
- [Binding](docs/terms/binding.yml) attaches one or more policies and their binding settings to a container key on an agent.
- [Container key](docs/terms/container-key.yml) selects a container across recreation.
- [Consumer directory](docs/terms/consumer-directory.yml) exposes the bound sockets inside a container.

## Orient

```tree
.
├── operator/                 # Published Go client for administrative automation.
├── internal/
│   ├── controller/           # Policy, enrollment, and controller state.
│   ├── agent/                # Host reconciliation and container bindings.
│   ├── engineproxy/          # Filtering boundary in front of Docker Engine.
│   └── web/frontend/        # React application embedded in the Go binary.
├── packaging/                # Agent and Engine proxy services and package hooks.
└── .intentional/             # Wyrwood and published documentation release units.
```

- Run `task check` before pushing. Use [CONTRIBUTING.md](CONTRIBUTING.md) for setup, focused checks, and releases.
- The workflows and actions recorded in [`.toha.json`](.toha.json) come from the [`release-chain` template](https://github.com/wyrd-company/intentional-release/tree/main/templates/release-chain). Change them by applying the template again with Toha. Regenerate published schemas and references with `task docs:generate` from their canonical sources, and let Intentional write the changelogs.

## Thar be Dragons

- Run screenshot recording and the boot integration gate on a disposable Linux host. The recorder uses fixed host paths, ports, and container names. The boot gate restarts Docker Engine and stops its containers.
