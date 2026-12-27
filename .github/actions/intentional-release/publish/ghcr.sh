#!/usr/bin/env bash
# Publishes a staged GHCR container image by tagging its exact verified digest
# with the release version tag and, when FLOATING_TAGS is true on a stable
# release, floating major.minor, major (from 1.0.0) and latest tags. Re-runs
# are idempotent when a tag already resolves to the staged digest and fail if
# the exact version tag already points to a different digest.
#
# Usage: ghcr.sh <image.json>
# Environment:
#   VERSION        the release unit's SemVer version
#   FLOATING_TAGS  "true" to also move major.minor, major (>=1.0) and latest on stable releases
#   WAIT_SECONDS   seconds to wait for GHCR to serve every published tag (default 60)
#   POLL_SECONDS   seconds between verification polls (default 5)
set -euo pipefail

image_json="${1:?the staged image.json path is required}"
version="${VERSION:?VERSION is required}"
floating_tags="${FLOATING_TAGS:-false}"
wait_seconds="${WAIT_SECONDS:-60}"
poll_seconds="${POLL_SECONDS:-5}"
plan=".github/intentional/plan.json"

if [[ ! -f "$image_json" ]]; then
  echo "::error::Staged image descriptor $image_json is missing."
  exit 1
fi

plan_unit="$(jq -er '.targets.ghcr.release_unit' "$plan")"
plan_image="$(jq -er '.targets.ghcr.consumer_path.image' "$plan")"
expected_image="ghcr.io/$plan_image"
image="$(jq -er '.image' "$image_json")"
digest="$(jq -er '.digest' "$image_json")"

if [[ "$image" != "$expected_image" ]]; then
  echo "::error::Staged image $image does not match plan image $expected_image."
  exit 1
fi
if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::Staged digest '$digest' is not a sha256:<64-hex> digest."
  exit 1
fi

version_tag="${version%%+*}"
if [[ ! "$version_tag" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "::error::Release version '$version' is not a valid SemVer tag."
  exit 1
fi

tags=("$version_tag")

manifest="$(mktemp)"
inspect_err="$(mktemp)"
trap 'rm -f "$manifest" "$inspect_err"' EXIT

# Exit codes:
#   0  tag exists (prints sha256:<hex> on stdout)
#   2  registry explicitly confirmed tag is absent (not found / MANIFEST_UNKNOWN)
#   1  transient or unexpected lookup error (details left in $inspect_err)
resolve_digest() {
  local ref="$1"
  : >"$manifest"
  : >"$inspect_err"
  if ! docker buildx imagetools inspect --raw "$ref" >"$manifest" 2>"$inspect_err"; then
    if grep -Fq "${ref}: not found" "$inspect_err" || grep -Eiq 'MANIFEST_UNKNOWN|manifest unknown' "$inspect_err"; then
      return 2
    fi
    return 1
  fi
  if [[ ! -s "$manifest" ]]; then
    echo "Registry returned an empty manifest for $ref." >"$inspect_err"
    return 1
  fi
  printf 'sha256:%s\n' "$(sha256sum "$manifest" | awk '{print $1}')"
  return 0
}

inspect_with_retry() {
  local ref="$1" deadline="$((SECONDS + wait_seconds))" status existing
  while true; do
    status=0
    existing="$(resolve_digest "$ref")" || status=$?
    if ((status == 0)); then
      printf '%s\n' "$existing"
      return 0
    elif ((status == 2)); then
      return 2
    fi
    if ((SECONDS >= deadline)); then
      echo "::error::Could not inspect ${ref} before tagging: $(tr '\n' ' ' <"$inspect_err")" >&2
      return 1
    fi
    echo "Transient lookup failure inspecting ${ref}; retrying..." >&2
    sleep "$poll_seconds"
  done
}

  candidates_output=""
  if [[ "$floating_tags" == true && "$version_tag" != *-* ]]; then
    candidates_output="$(bash "$(dirname "${BASH_SOURCE[0]}")/newer-release.sh" candidates "$plan_unit" "$version_tag")"
  fi

# Refuse to overwrite an existing exact version tag with a different digest.
# Proceed to write only after the registry confirms absence (or skip if it
# already resolves to the staged digest). Fail closed on unresolved lookup
# errors.
version_ref="${image}:${version_tag}"
status=0
existing="$(inspect_with_retry "$version_ref")" || status=$?
if ((status == 0)); then
  if [[ "$existing" != "$digest" ]]; then
    echo "::error::${version_ref} is already published at $existing, not $digest."
    exit 1
  fi
  echo "${version_ref} is already published at $digest."
elif ((status == 2)); then
  echo "Tagging ${version_ref} -> ${digest}"
  docker buildx imagetools create --prefer-index=false --tag "$version_ref" "${image}@${digest}"
else
  exit 1
fi

if [[ "$floating_tags" == true && "$version_tag" != *-* ]]; then
  IFS=. read -r major minor _ <<<"$version_tag"
  newer_minor=""
  newer_major=""
  newer_stable=""
  mapfile -t candidates <<<"$candidates_output"
  for cand in "${candidates[@]}"; do
    [[ -n "$cand" ]] || continue
    IFS=. read -r cand_major cand_minor _ <<<"$cand"
    need_check=false
    if [[ -z "$newer_stable" ]]; then
      need_check=true
    elif ((major >= 1)) && [[ -z "$newer_major" && "$cand_major" == "$major" ]]; then
      need_check=true
    elif [[ -z "$newer_minor" && "$cand_major" == "$major" && "$cand_minor" == "$minor" ]]; then
      need_check=true
    fi
    if [[ "$need_check" != true ]]; then
      continue
    fi
    cand_status=0
    inspect_with_retry "${image}:${cand}" >/dev/null || cand_status=$?
    if ((cand_status == 0)); then
      if [[ -z "$newer_stable" ]]; then
        newer_stable="$cand"
      fi
      if [[ "$cand_major" == "$major" && -z "$newer_major" ]]; then
        newer_major="$cand"
      fi
      if [[ "$cand_major" == "$major" && "$cand_minor" == "$minor" && -z "$newer_minor" ]]; then
        newer_minor="$cand"
      fi
      if [[ -n "$newer_minor" && -n "$newer_stable" ]] && ((major < 1 || ${#newer_major} > 0)); then
        break
      fi
    elif ((cand_status != 2)); then
      exit 1
    fi
  done
  if [[ -n "$newer_minor" ]]; then
    echo "::notice::Skipping floating tag ${image}:${major}.${minor} for ${version_tag}: newer published release ${newer_minor} exists on GHCR."
  else
    tags+=("${major}.${minor}")
  fi
  if ((major >= 1)); then
    if [[ -n "$newer_major" ]]; then
      echo "::notice::Skipping floating tag ${image}:${major} for ${version_tag}: newer published release ${newer_major} exists on GHCR."
    else
      tags+=("${major}")
    fi
  fi
  if [[ -n "$newer_stable" ]]; then
    echo "::notice::Skipping floating tag ${image}:latest for ${version_tag}: newer published release ${newer_stable} exists on GHCR."
  else
    tags+=("latest")
  fi
fi

for tag in "${tags[@]:1}"; do
  tag_ref="${image}:${tag}"
  status=0
  existing="$(inspect_with_retry "$tag_ref")" || status=$?
  if ((status == 0)) && [[ "$existing" == "$digest" ]]; then
    echo "${tag_ref} already points to $digest."
    continue
  elif ((status != 0 && status != 2)); then
    exit 1
  fi
  echo "Tagging ${tag_ref} -> ${digest}"
  docker buildx imagetools create --prefer-index=false --tag "$tag_ref" "${image}@${digest}"
done

deadline=$((SECONDS + wait_seconds))
while true; do
  pending=()
  for tag in "${tags[@]}"; do
    status=0
    resolved="$(resolve_digest "${image}:${tag}")" || status=$?
    if ((status != 0)) || [[ "$resolved" != "$digest" ]]; then
      if ((status == 2)); then
        pending+=("${tag} (missing)")
      elif ((status != 0)); then
        pending+=("${tag} (lookup error)")
      else
        pending+=("${tag} (${resolved})")
      fi
    fi
  done
  if ((${#pending[@]} == 0)); then
    echo "Verified ${image} tags (${tags[*]}) resolve to $digest."
    exit 0
  fi
  if ((SECONDS >= deadline)); then
    echo "::error::Timed out waiting for ${image} tags to resolve to $digest: ${pending[*]}."
    exit 1
  fi
  sleep "$poll_seconds"
done
