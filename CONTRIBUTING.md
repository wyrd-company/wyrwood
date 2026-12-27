# Contributing to Wyrwood

## Reporting an issue

Use [GitHub Issues](https://github.com/wyrd-company/wyrwood/issues) to report a bug or propose a change. Include the Wyrwood version, the affected component, and the expected and observed result. For bugs, include reproduction steps and sanitized logs. Keep tokens, key material, and secret values out of reports.

## Setting up

Open a clone of the repository in its [development container](.devcontainer/devcontainer.json). It installs the tools pinned in `task setup` and enables the Git hooks. The development container uses the host Docker engine for image builds. Run agent demos and tests that start or restart a real engine on a disposable Linux host.

For a native setup, install the Go version declared in [`go.mod`](go.mod), Node.js 26, npm, Python 3 with `venv`, and Docker with Buildx. Put `$(go env GOPATH)/bin` and `$HOME/.local/bin` on your `PATH` before running setup.

```sh
go run github.com/go-task/task/v3/cmd/task@v3.52.0 setup
```

Corepack selects the version of pnpm pinned in the [frontend package](internal/web/frontend/package.json). The production build embeds the generated frontend in the executable. `task dev CONTROLLER_CONFIG=/absolute/path/to/controller.yml` rebuilds and restarts a local controller as Go or frontend sources change. Use a controller configuration pointed at development OpenBao and OIDC services.

## Making a change

Create a topic branch from `main` and use [Conventional Commits](https://www.conventionalcommits.org/) for commits and pull request titles. Describe the reason for the change, what affects a user, and how you verified it in the pull request. Submit it for review after the local checks pass.

Start with the [product concept](docs/concepts/wyrwood.yml) and the [designs](docs/technical-designs/) when changing the controller, agent, or socket contracts. Use `task docs:generate` after changing schemas, commands, or the exported Go operator API. Follow the [screenshot maintenance guide](docs/demo/README.md) when the media check reports stale screenshot inputs.

## Checking a change

```sh
task check
```

`task check` runs the repository checks, the documentation publisher validation, and the controller image smoke check. The publisher check runs offline with respect to GitHub releases, but needs network access to fetch the pinned publisher and its dependencies.

To run a focused Go test, pass its package and any flags to `task test:go`.

```sh
task test:go -- ./operator -run Test
```

Set `WYRWOOD_BAO` to an OpenBao binary and `WYRWOOD_TEST_IMAGE` to a local container image to enable the integration cases that use them. The local test suite allows missing prerequisites. CI runs the repository checks with `task ci`, which requires both and runs uncached, verbose tests. Use `task lint` to check without rewriting files and `task format` to apply the formatters.

For changes to host permissions or packaging, run `task test:engine-proxy:root`. It uses passwordless `sudo` to exercise separate Linux users. Run `task test:integration:linux` as root for the real Docker, OpenBao, dev container, and SSH integration gate. Run `task test:integration:boot` as root to check boot recovery. Use a disposable Linux host for these gates. The boot gate restarts Docker Engine and stops its containers.

## Releases

Install the [Intentional CLI](https://intentional.foo/docs/cli/install/), then record a user-visible change with `task intent:add -- --release-unit wyrwood:patch --message "Describe the change"`. Target the `wyrwood` release unit for product changes and `wyrwood-docs` for changes to the published user documentation. The [Intentional Release chain](https://intentional.foo/docs/release/release-chain/) explains how intents are cut on `main` and how the tested artifacts are published. For retries and abandonment, see [Recover a standalone release](https://intentional.foo/docs/release/recover-standalone/). The release-chain workflow and action files are managed by [Toha](.toha.json).

Product releases use a bare SemVer tag and publish GitHub release artifacts and the controller image at `ghcr.io/wyrd-company/wyrwood`. Stable product releases also send APT, RPM, and `wyrwood-bin` AUR packages to `repo.wyrd.foo`. Package submission uses the repository secrets `REPO_WYRD_FOO_PUBLISHER_APP_ID` and `REPO_WYRD_FOO_PUBLISHER_PRIVATE_KEY`.

After the product's GitHub release is published, the [Go module tag hook](.github/workflows/tag-go-module.yml) pushes an annotated `v<version>` alias on the same commit. The alias makes the version available to Go. To backfill an alias, dispatch **Tag Go module alias** with the bare SemVer in its `tag` input.

The [documentation publishing workflow](.github/workflows/publish-docs.yml) publishes `docs/user/` with `WYRD_TOOLS_DOCS_PUBLISHER_APP_ID` and `WYRD_TOOLS_DOCS_PUBLISHER_PRIVATE_KEY`. A product cut updates the product page after the product publishes. A docs-only cut uses `wyrwood-docs@<version>` and has no product downloads. In a mixed cut, the docs hook waits for the GitHub release and controller image, plus Linux packages on a stable product release. To republish documentation from an existing tag or commit, dispatch **Publish to wyrd.foo** with that `ref`.
