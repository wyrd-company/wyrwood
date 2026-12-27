#!/usr/bin/env bash
# Read the approved settings from the checked-out plan.
set -euo pipefail

plan=.github/intentional/plan.json
consumer_path() {
  jq -ec '.targets["linux-packages"].consumer_path' "$plan"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  settings="$(consumer_path)"
  echo "consumer-path=$settings" >>"$GITHUB_OUTPUT"
  echo "matrix=$(jq -c '[
    (if .apt then "deb" else empty end), (if .rpm then "rpm" else empty end)
  ] as $formats | {include: [
    .architectures[] as $arch | $formats[] as $format |
    {format: $format, architecture: $arch,
     runner: (if $arch == "amd64" then "ubuntu-latest" else "ubuntu-24.04-arm" end)}
  ]}' <<<"$settings")" >>"$GITHUB_OUTPUT"
fi
