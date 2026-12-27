#!/usr/bin/env bash
# Print the staged file and the full package manager version, separated by a tab.
set -euo pipefail

directory="$1" format="$2" architecture="$3" package="$4" version="$5"
label="$package ($format, $architecture)"
case "$format/$architecture" in
  deb/*) native="$architecture"; independent=all ;;
  rpm/amd64) native=x86_64; independent=noarch ;;
  rpm/arm64) native=aarch64; independent=noarch ;;
esac

shopt -s nullglob
match='' full=''
for file in "$directory"/*."$format"; do
  case "$format" in
    deb)
      name="$(dpkg-deb -f "$file" Package)"
      arch="$(dpkg-deb -f "$file" Architecture)"
      file_version="$(dpkg-deb -f "$file" Version)"
      upstream="${file_version#*:}"
      upstream="${upstream%-*}"
      ;;
    rpm)
      metadata="$(rpm -qp --qf '%{NAME}\t%{ARCH}\t%{VERSION}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' "$file")"
      IFS=$'\t' read -r name arch upstream file_version <<<"$metadata"
      ;;
  esac
  if [[ "$name" != "$package" || ( "$arch" != "$native" && "$arch" != "$independent" ) ]]; then
    continue
  fi
  if [[ -n "$match" ]]; then
    echo "$label has two staged matches: ${match##*/} and ${file##*/}." >&2
    exit 1
  fi
  if [[ "$upstream" != "$version" ]]; then
    echo "$label in ${file##*/} has upstream version $upstream ($file_version), expected $version." >&2
    exit 1
  fi
  match="$file"
  full="$file_version"
done
if [[ -z "$match" ]]; then
  echo "$label has no matching staged file." >&2
  exit 1
fi
printf '%s\t%s\n' "$match" "$full"
