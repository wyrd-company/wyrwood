#!/usr/bin/env bash
# Sourced by the Linux package jobs. Keep every container scoped to the job.
set -euo pipefail

scripts="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
container=

stop_system() {
  if [[ -n "$container" ]]; then
    docker rm -f "$container" >/dev/null
    container=
  fi
}
trap stop_system EXIT

build_system() {
  local format="$1" size="$2" distribution
  local -a stage=(--target "$size")
  case "$format" in
    deb) distribution=debian ;;
    rpm) distribution=fedora ;;
    aur) distribution=arch; stage=() ;;
  esac
  docker build "${stage[@]}" --file "$scripts/$distribution.Dockerfile" \
    --tag "intentional-linux-$format-$size" "$scripts"
}

start_system() {
  local format="$1" size="$2" files="$3" status attempt
  stop_system
  container="$(docker run --detach --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock \
    --volume "$scripts:/chain:ro" --volume "$files:/staged:ro" \
    "intentional-linux-$format-$size" /sbin/init)"
  for ((attempt=0; attempt<60; attempt++)); do
    status="$(docker exec "$container" systemctl is-system-running 2>/dev/null || true)"
    if [[ "$status" == running || "$status" == degraded ]]; then
      return
    fi
    sleep 1
  done
  echo "The $format test system did not finish booting systemd ($status)." >&2
  docker logs "$container" >&2
  return 1
}
