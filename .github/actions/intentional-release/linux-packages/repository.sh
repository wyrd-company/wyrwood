#!/usr/bin/env bash
# Run inside a Debian or Fedora test system. Print the RPM repository ID.
set -euo pipefail

format="$1"
shift
case "$format" in
  deb)
    url="$1" suite="$2" component="$3" key="$4"
    curl --fail --silent --show-error --location --output /tmp/intentional-key -- "$key"
    keyring=/etc/apt/keyrings/intentional.gpg
    if grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----' /tmp/intentional-key; then
      keyring=/etc/apt/keyrings/intentional.asc
    fi
    install -D -m 0644 /tmp/intentional-key "$keyring"
    # Deb822 keeps the values separate from APT's inline source options.
    printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: %s\nSigned-By: %s\n' \
      "$url" "$suite" "$component" "$keyring" >/etc/apt/sources.list.d/intentional.sources
    ;;
  rpm)
    curl --fail --silent --show-error --location --output /etc/yum.repos.d/intentional.repo -- "$1"
    mapfile -t ids < <(sed -n 's/^[[:blank:]]*\[\([^]]\+\)\][[:blank:]]*$/\1/p' /etc/yum.repos.d/intentional.repo)
    if (("${#ids[@]}" != 1)); then
      echo "Expected one RPM repository in $1." >&2
      exit 1
    fi
    printf '%s\n' "${ids[0]}"
    ;;
esac
