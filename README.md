---
relationships:
  references:
    - wyrwood
    - controller
    - agent
    - command-line-interface
---

# Wyrwood

Wyrwood delivers OpenBao-backed secrets and signing to containers through a
per-container directory of Unix sockets. A container holds no token, no key,
and no secret file.

A **controller** runs once per site as a container. It owns policy, serves a
web interface, and holds the runtime OpenBao credential that writes policies
and AppRoles. An **agent** runs on each Linux host with Docker Engine. It
enrolls with the controller over SSH, reports every container, binds
containers to policy, and publishes each bound container's sockets. The
controller can also run this agent runtime on its Linux host with
`local-agent.enabled`; see [Controller with a local agent](docs/user/install.md#controller-with-a-local-agent).

Inside a bound container the mounted directory holds `vault.sock`, an OpenBao
API endpoint that carries the container's own token on every request, and
`ssh-agent.sock`, a standard SSH agent whose identities are OpenBao Transit
keys and SSH-engine certificates. Policy changes take effect on the next
request. Private keys never exist on the host or in the container.

## Quick start

Run the controller. The image runs as user 65532, so the secret files must
be readable by that user; [Installation](docs/user/install.md) shows the
configuration and how to prepare them.

```console
docker run -d --name wyrwood-controller \
  -p 127.0.0.1:8080:8080 -p 2222:2222 \
  -v wyrwood-state:/var/lib/wyrwood \
  -v ./controller.yml:/etc/wyrwood/controller.yml:ro \
  -v ./secret-id:/run/secrets/openbao-secret-id:ro \
  -v ./oidc-client-secret:/run/secrets/oidc-client-secret:ro \
  ghcr.io/wyrd-company/wyrwood:latest
```

Enroll a host:

```console
sudo apt install wyrwood
sudo wyrwood agent login ssh://controller.example.internal:2222
sudo systemctl enable --now wyrwood-agent
```

Sign in to the controller's web interface through your identity provider.
Use **Agents** to approve the agent, **Policies** to create a policy, and
**Bindings** to add a binding for a container. The web interface is the primary
interface; host CLI commands handle enrollment, service control, and diagnostics.
See the [illustrated guide](docs/user/getting-started.md).
Inside the container:

```console
bao kv get kv/teams/teal/example
ssh-add -L
```

The [documentation](docs/user/overview.md) covers installation, policies and
contracts, and operations.

The web admin **Settings** page shows effective controller settings in a
read-only view. Credentials and credential-file paths are omitted.

## Project direction

The [concept](docs/concepts/wyrwood.yml) defines the product. The
[controller](docs/technical-designs/controller.yml) and
[agent](docs/technical-designs/agent.yml) designs define the architecture,
with the [container contract](docs/technical-designs/container-contract.yml),
[vault socket proxy](docs/technical-designs/vault-socket-proxy.yml), and
[ssh-agent endpoint](docs/technical-designs/ssh-agent-endpoint.yml) designs
covering each delivery path. Decisions live in `docs/decisions` and risks in
`docs/risks`.

## Development

Builds require Go, Node.js 26, Corepack, and Task. Install Corepack with
`npm install --global corepack` and run `corepack enable`. Corepack uses the pnpm
version declared in `internal/web/frontend/package.json`. `task build` installs
from the frozen frontend lockfile and builds the interface for embedding in
`wyrwood`. The executable and controller image need no Node.js runtime or
external UI files. Generated frontend assets are not committed.

pnpm 12 owns the lockfile format, including its package-manager document.
Keep its generated format; frozen installs validate the dependency graph.

The interface sources are in `internal/web/frontend`. They use React,
TypeScript, shadcn/ui components, Tailwind v4, and Vite. `task check` checks
frontend types, formatting, and component tests alongside the Go gates.
`task test` builds a test-only React renderer so the Go workflow tests inspect
the same components that run in the browser. Set `WYRWOOD_BAO` to a `bao`
binary to run OpenBao-backed tests; those tests skip when it is unavailable.
After editing the UI, run `task build` and restart the controller. For
continuous asset builds, run `corepack pnpm run watch` in
`internal/web/frontend`, then rebuild and restart the Go controller to embed
each result.

```console
task check
task test
task build
```

Pull requests and pushes to `main` run `task ci`. This runs `task check` with
uncached, verbose tests and fails when OpenBao or real-engine prerequisites
are missing. CI installs OpenBao and pulls the test image. For local runs,
set `WYRWOOD_BAO` to a `bao` executable and `WYRWOOD_TEST_IMAGE` to a local
container image. `task test` permits prerequisite skips for development.

Pull requests and pushes to `main` also run the docs publisher check, which
`task docs:publisher` runs locally. It checks `docs/user/docs.yml` with the
`wyrd.foo` publisher at the commit that `.github/workflows/publish-docs.yml`
pins, through the publisher's `validate` command in offline mode. A schema
error, such as more than six product highlights, fails the check. Offline mode
reads local tags and no GitHub Release, so a release tag that does not exist
yet is a warning, and release preparation passes. The check needs no token or
secret. It needs network access, Node.js 26, and Corepack. When Renovate
updates the publisher pin, the check moves with it.

The [screenshot maintenance guide](docs/demo/README.md) describes `task
docs:screenshots`, the real demo stack, and the freshness check run by
`task docs:check`. Refresh the screenshots when changing a documented UI flow.

## Releases

Intentional is the only version and release mechanism. Record a change with
`intentional add`, and release with `intentional plan`, `apply`, and `tag`.
Release tags are bare SemVer values. A pushed stable tag runs the package
publisher compatibility preflight, publishes the GitHub release, submits the
package manifest to `repo.wyrd.foo`, and publishes the controller image to
`ghcr.io/wyrd-company/wyrwood` with the workflow's own token. Package
submission uses these product-repository secrets:

- `REPO_WYRD_FOO_PUBLISHER_APP_ID`
- `REPO_WYRD_FOO_PUBLISHER_PRIVATE_KEY`

Go requires a `v` prefix on a module version, and Intentional templates refuse
one. After `intentional tag`, create the Go alias on the same commit and push
it with the release tags:

```bash
git tag -a "v$VERSION" -m "Go module alias for wyrwood $VERSION" "$VERSION^{commit}"
```

The alias starts no workflow: the Release and image workflows match only bare
SemVer tags.

The docs unit can tag the same commit (`wyrwood-docs@<version>`), so the
Release workflow builds the release tag by name. To rebuild a release, run
Release by hand with the `tag` input; then run `Publish to wyrd.foo` with
that tag as `ref`, because only tag-push release runs trigger docs publishing.

The `Publish to wyrd.foo` workflow publishes `docs/user/` through the
`wyrd.foo` reusable workflow. It runs when the Release workflow succeeds for a
code tag, so the GitHub Release it reads exists, and when a `wyrwood-docs@*`
tag is pushed. A plain push to `main` does not publish. To publish an existing
tag or commit again, dispatch it with that `ref`. Documentation publishing
uses these separate secrets:

- `WYRD_TOOLS_DOCS_PUBLISHER_APP_ID`
- `WYRD_TOOLS_DOCS_PUBLISHER_PRIVATE_KEY`

Binding access groups come from the running agent’s process groups. See
[access group configuration](docs/user/policies-and-contracts.md#access-group)
for host restart requirements and container application group retention.
