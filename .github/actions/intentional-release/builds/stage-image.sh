#!/usr/bin/env bash
# Validates the candidate container image pushed by the repository's image build
# action, confirms that the candidate tag on ghcr.io resolves to the reported
# manifest or index digest, and writes image.json for staging on the draft
# GitHub Release.
#
# Usage:
#   stage-image.sh <image> <candidate-tag> <digest-file> <output-dir>
#   stage-image.sh --resolve <image> <candidate-tag> <output-dir>
set -euo pipefail

resolve_only=false
if [[ "${1:-}" == --resolve ]]; then
  resolve_only=true
  shift
fi

image="${1:?the GHCR image reference is required}"
candidate_tag="${2:?the candidate tag is required}"
if [[ "$resolve_only" == true ]]; then
  output_dir="${3:?the output directory is required}"
else
  digest_file="${3:?the digest file path is required}"
  output_dir="${4:?the output directory is required}"
  if [[ ! -f "$digest_file" ]]; then
    echo "::error::The image build action did not write the digest file $digest_file."
    exit 1
  fi
  digest="$(tr -d '[:space:]' <"$digest_file")"
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "::error::Expected a sha256:<64-hex> digest in $digest_file, got '$digest'."
    exit 1
  fi
fi

manifest="$(mktemp)"
trap 'rm -f "$manifest"' EXIT
if ! docker buildx imagetools inspect --raw "${image}:${candidate_tag}" >"$manifest"; then
  echo "::error::Could not inspect ${image}:${candidate_tag} on ghcr.io."
  exit 1
fi
if [[ ! -s "$manifest" ]]; then
  echo "::error::${image}:${candidate_tag} returned an empty manifest."
  exit 1
fi

resolved="sha256:$(sha256sum "$manifest" | awk '{print $1}')"
if [[ "$resolve_only" == true ]]; then
  digest="$resolved"
elif [[ "$resolved" != "$digest" ]]; then
  echo "::error::${image}:${candidate_tag} resolved to $resolved on ghcr.io, not the reported digest $digest."
  exit 1
fi

mkdir -p "$output_dir"
jq --null-input \
  --arg image "$image" \
  --arg candidate_tag "$candidate_tag" \
  --arg digest "$digest" \
  '{image: $image, candidate_tag: $candidate_tag, digest: $digest}' \
  >"$output_dir/intentional-release-ghcr-image.json"

if [[ "$resolve_only" == true ]]; then
  echo "Resolved ${image}:${candidate_tag} at $digest."
else
  echo "Verified ${image}:${candidate_tag} at $digest."
fi
