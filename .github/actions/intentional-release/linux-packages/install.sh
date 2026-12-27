#!/usr/bin/env bash
# shellcheck disable=SC2154
set -Eeuo pipefail

# shellcheck source=/dev/null
source "$(dirname -- "$0")/system.sh"
# shellcheck source=/dev/null
source "$scripts/plan.sh"

mode="$1" format="$2" arch="$3" version="$4" files="$5" commands="$6"
settings="$(consumer_path)"
mapfile -t packages < <(jq -r '.packages[]' <<<"$settings")
case "$format" in
  deb) mapfile -t repository < <(jq -r '.apt | .url, .suite, .component, .key' <<<"$settings") ;;
  rpm) mapfile -t repository < <(jq -r '.rpm.repository_file' <<<"$settings") ;;
esac

build_system "$format" full
for package in "${packages[@]}"; do
  label="$package ($format, $arch)"
  echo "Testing $label."
  # Report the package when a system or package-manager command fails.
  trap 'echo "::error::Failed testing $label."' ERR
  command="$(jq -er --arg prefix "$package " '.[] | select(startswith($prefix)) | ltrimstr($prefix)' <<<"$commands")"
  start_system "$format" full "$files"
  metadata="$(docker exec "$container" bash /chain/package.sh /staged "$format" "$arch" "$package" "$version")"
  IFS=$'\t' read -r file full <<<"$metadata"
  install=(bash /chain/install-in-system.sh)
  if [[ "$mode" == served ]]; then
    docker exec "$container" "${install[@]}" served "$format" "$arch" "$package" "$full" "${repository[@]}"
  else
    docker exec "$container" "${install[@]}" staged "$format" "$arch" "$package" "$full" "$file"
  fi
  docker exec --env PACKAGE="$package" --env VERSION="$version" "$container" bash -c "$command"
  if [[ "$mode" == clean ]]; then
    continue
  fi

  start_system "$format" full "$files"
  previous_status=0
  docker exec "$container" "${install[@]}" previous "$format" "$arch" "$package" "$full" "$mode" "${repository[@]}" || previous_status=$?
  if [[ "$previous_status" == 11 ]]; then
    echo "The published version of $label did not install on the full system. Trying the smaller system."
    build_system "$format" small
    start_system "$format" small "$files"
    previous_status=0
    docker exec "$container" "${install[@]}" previous "$format" "$arch" "$package" "$full" "$mode" "${repository[@]}" || previous_status=$?
  fi
  case "$previous_status" in
    0)
      if [[ "$mode" == served ]]; then
        docker exec "$container" "${install[@]}" upgrade "$format" "$arch" "$package" "$full" "${repository[@]}"
      else
        docker exec "$container" "${install[@]}" staged "$format" "$arch" "$package" "$full" "$file"
      fi
      docker exec --env PACKAGE="$package" --env VERSION="$version" "$container" bash -c "$command"
      echo "Upgrade test passed for $label at $full."
      ;;
    10) echo "No version to upgrade from for $label: the repository lists no eligible package." ;;
    11) echo "No version to upgrade from for $label: the published package did not install on either system." ;;
    12)
      echo "::error::Failed testing $label: the repository already lists a newer version."
      exit 1
      ;;
    *)
      echo "::error::Could not read the repository for $label at ${repository[0]}."
      exit 1
      ;;
  esac
done
