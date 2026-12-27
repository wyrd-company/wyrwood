#!/usr/bin/env bash
# shellcheck disable=SC2154
set -euo pipefail

# shellcheck source=/dev/null
source "$(dirname -- "$0")/system.sh"
# shellcheck source=/dev/null
source "$scripts/plan.sh"

version="$1" files="$2"
settings="$(consumer_path)"
mapfile -t architectures < <(jq -r '.architectures[]' <<<"$settings")
mapfile -t packages < <(jq -r '.packages[]' <<<"$settings")
mapfile -t aur_packages < <(jq -r '.aur.packages[]?' <<<"$settings")
mapfile -t formats < <(jq -r '(if .apt then "deb" else empty end), (if .rpm then "rpm" else empty end)' <<<"$settings")

for format in "${formats[@]}"; do
  build_system "$format" small
done
if (("${#aur_packages[@]}")); then
  build_system aur full
fi

# Prepare each package's identity before polling. A bad staged file cannot
# become valid as a repository catches up.
mounts=(--volume "$scripts:/chain:ro" --volume "$files:/staged:ro")
declare -A versions
for format in "${formats[@]}"; do
  for arch in "${architectures[@]}"; do
    for package in "${packages[@]}"; do
      metadata="$(docker run --rm "${mounts[@]}" "intentional-linux-$format-small" \
        bash /chain/package.sh /staged "$format" "$arch" "$package" "$version")"
      versions["$format/$arch/$package"]="${metadata#*$'\t'}"
    done
  done
done

wait_seconds=600
deadline=$((SECONDS + wait_seconds))
interval=10
wait_for() {
  local label="$1" image="$2" user="$3" remaining pause status answer='' last_answer=''
  shift 3
  while ((SECONDS < deadline)); do
    remaining=$((deadline - SECONDS))
    if answer="$(docker run --rm "${mounts[@]}" --user "$user" "$image" \
      timeout "${remaining}s" bash "$@" 2>&1)"; then
      echo "$label downloads."
      return 0
    else
      status=$?
    fi
    # A refresh cut off at the deadline may have printed only progress.
    # Keep the previous completed refusal when we have one.
    if [[ -n "$answer" && ( "$status" != 124 || -z "$last_answer" ) ]]; then
      last_answer="$answer"
    fi
    pause=$((deadline - SECONDS))
    if ((pause > interval)); then pause="$interval"; fi
    if ((pause > 0)); then sleep "$pause"; fi
  done
  echo "::error::$label did not download within ${wait_seconds}s." >&2
  printf '%s\n' "${last_answer:-No response before the deadline.}" >&2
  return 1
}

checks=()
for format in "${formats[@]}"; do
  case "$format" in
    deb) mapfile -t repository < <(jq -r '.apt | .url, .suite, .component, .key' <<<"$settings") ;;
    rpm) mapfile -t repository < <(jq -r '.rpm.repository_file' <<<"$settings") ;;
  esac
  for arch in "${architectures[@]}"; do
    for package in "${packages[@]}"; do
      full="${versions["$format/$arch/$package"]}"
      wait_for "$package $full ($format, $arch) from ${repository[0]}" "intentional-linux-$format-small" root \
        /chain/download-in-system.sh "$format" "$arch" "$package" "$full" "${repository[@]}" &
      checks+=("$!")
    done
  done
done
for package in "${aur_packages[@]}"; do
  for arch in "${architectures[@]}"; do
    wait_for "$package $version (AUR, $arch) from https://aur.archlinux.org/$package.git" intentional-linux-aur-full builder \
      /chain/aur.sh sources "$package" "$version" "$arch" &
    checks+=("$!")
  done
done

failed=0
for check in "${checks[@]}"; do
  wait "$check" || failed=1
done
exit "$failed"
