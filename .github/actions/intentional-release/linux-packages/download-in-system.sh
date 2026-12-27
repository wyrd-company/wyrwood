#!/usr/bin/env bash
# Download a package from the selected repository with its own package manager.
set -euo pipefail

format="$1" arch="$2" package="$3" full="$4"
shift 4
repo="$(bash /chain/repository.sh "$format" "$@")"
cd "$(mktemp -d)"
case "$format" in
  deb)
    options=(-o "APT::Architecture=$arch" -o "APT::Architectures=$arch"
      -o Dir::Etc::sourcelist=sources.list.d/intentional.sources -o Dir::Etc::sourceparts=-)
    apt-get "${options[@]}" -o APT::Update::Error-Mode=any update
    apt-get "${options[@]}" download "$package=$full"
    ;;
  rpm)
    case "$arch" in
      amd64) rpm_arch=x86_64 ;;
      arm64) rpm_arch=aarch64 ;;
    esac
    # --forcearch picks the repository's index and --arch the packages in it,
    # because one index can hold every architecture.
    dnf --assumeyes --refresh --repo="$repo" --forcearch="$rpm_arch" \
      --setopt="$repo.skip_if_unavailable=False" \
      download --arch="$rpm_arch" --arch=noarch "$package-$full"
    ;;
esac
