#!/usr/bin/env bash
# Clone and use the public recipe as the image's unprivileged builder.
set -euo pipefail

mode="$1" package="$2" version="$3" arch="$4"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
git clone --depth 1 -- "https://aur.archlinux.org/$package.git" "$work/recipe"
cd "$work/recipe"
case "$arch" in
  amd64) carch=x86_64 ;;
  arm64) carch=aarch64 ;;
esac
sed "s/^CARCH=.*/CARCH='$carch'/" /etc/makepkg.conf >"$work/makepkg.conf"
config=(--config "$work/makepkg.conf")
recipe="$(makepkg "${config[@]}" --printsrcinfo)"
pkgver="$(awk '$1 == "pkgver" {print $3}' <<<"$recipe")"
if [[ "$pkgver" != "$version" ]]; then
  echo "AUR recipe $package has pkgver $pkgver, expected $version." >&2
  exit 1
fi
if [[ "$mode" == sources ]]; then
  makepkg "${config[@]}" --verifysource
else
  # pacman exits 0 when an install script fails, so its message decides.
  LC_ALL=C.UTF-8 makepkg "${config[@]}" --syncdeps --install --noconfirm 2>&1 | tee "$work/install.log"
  if grep -Eq 'command (failed to execute correctly|terminated by signal)' "$work/install.log"; then
    echo "An install script failed while pacman installed $package. pacman reported success; its output is above." >&2
    exit 1
  fi
  installed="$(pacman -Q -- "$package")"
  read -r name full <<<"$installed"
  upstream="${full#*:}"
  upstream="${upstream%-*}"
  if [[ "$name" != "$package" || "$upstream" != "$version" ]]; then
    echo "pacman installed $installed, expected $package at pkgver $version." >&2
    exit 1
  fi
  echo "pacman installed $installed."
fi
