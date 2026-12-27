#!/usr/bin/env bash
# shellcheck disable=SC2154
set -Eeuo pipefail

# shellcheck source=/dev/null
source "$(dirname -- "$0")/system.sh"
# shellcheck source=/dev/null
source "$scripts/plan.sh"

version="$1" files="$2" commands="$3"
settings="$(consumer_path)"
mapfile -t packages < <(jq -r '.aur.packages[]' <<<"$settings")

build_system aur full
for package in "${packages[@]}"; do
  trap 'echo "::error::Failed testing $package (AUR, amd64)."' ERR
  command="$(jq -er --arg prefix "$package " '.[] | select(startswith($prefix)) | ltrimstr($prefix)' <<<"$commands")"
  start_system aur full "$files"
  docker exec --user builder "$container" bash /chain/aur.sh install "$package" "$version" amd64
  docker exec --env PACKAGE="$package" --env VERSION="$version" "$container" bash -c "$command"
done
