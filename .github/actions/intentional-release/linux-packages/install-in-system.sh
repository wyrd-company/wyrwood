#!/usr/bin/env bash
# Install one package inside a booted test system.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

phase="$1" format="$2" architecture="$3" package="$4" full="$5"
shift 5

apt_source=( -o Dir::Etc::sourcelist=sources.list.d/intentional.sources -o Dir::Etc::sourceparts=- )
apt_refresh=( -o APT::Update::Error-Mode=any )
case "$architecture" in
  amd64) rpm_arch=x86_64 ;;
  arm64) rpm_arch=aarch64 ;;
esac

rpm_repo=
configure_repository() {
  rpm_repo="$(bash /chain/repository.sh "$format" "$@")"
  case "$format" in
    deb) apt-get "${apt_refresh[@]}" update ;;
    rpm) dnf --assumeyes --refresh --repo="$rpm_repo" --setopt="$rpm_repo.skip_if_unavailable=False" makecache ;;
  esac
}

# APT prints the chosen URI before installation; its policy output lists
# every repository offering the version, without identifying the winner.
apt_uri() {
  local output
  output="$(apt-get --print-uris install "$@")" || return
  awk -v package="$package" 'index($2, package "_") == 1 {gsub(/\047/, "", $1); print $1; exit}' <<<"$output"
}

check_served() {
  local actual origin
  case "$format" in
    deb)
      actual="$(dpkg-query -W -f '${Version}' -- "$package")"
      origin="$1"
      if [[ "$actual" == "$full" && "$origin" == "${2%/}/"* ]]; then
        return
      fi
      ;;
    rpm)
      actual="$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' -- "$package")"
      origin="$(dnf -q repoquery --installed --qf '%{from_repo}' -- "$package")"
      if [[ "$actual" == "$full" && "$origin" == "$rpm_repo" ]]; then
        return
      fi
      ;;
  esac
  echo "Installed $package $actual from ${origin:-an unknown source}, expected $full from $2." >&2
  exit 1
}

rpm_newer() {
  [[ "$(FIRST="$1" SECOND="$2" rpm --eval \
    '%{lua:print(rpm.ver(os.getenv("FIRST")) > rpm.ver(os.getenv("SECOND")))}')" == true ]]
}

# People who add the repository would keep getting the newer version, whether
# or not it installs, so it is refused before anything tries to install it.
refuse_newer() {
  echo "The repository's $package $1 is newer than the staged $full." >&2
  exit 12
}

previous() {
  local mode="$1" url="$2" candidates candidate selected="" origin name
  case "$format" in
    deb)
      candidates="$(apt-cache "${apt_source[@]}" madison "$package")"
      while IFS='|' read -r _ candidate _; do
        candidate="${candidate// /}"
        if [[ -n "$candidate" ]] &&
           { [[ "$mode" == smoke ]] || dpkg --compare-versions "$candidate" lt "$full"; } &&
           { [[ -z "$selected" ]] || dpkg --compare-versions "$candidate" gt "$selected"; }; then
          selected="$candidate"
        fi
      done <<<"$candidates"
      [[ -n "$selected" ]] || exit 10
      if dpkg --compare-versions "$selected" gt "$full"; then refuse_newer "$selected"; fi
      origin="$(apt_uri "$package=$selected")" || exit 11
      if [[ "$origin" != "${url%/}/"* ]]; then
        echo "APT chose ${origin:-no source} for $package=$selected, expected $url." >&2
        exit 11
      fi
      apt-get -y install "$package=$selected" || exit 11
      ;;
    rpm)
      local -a query=("$package")
      if [[ "$mode" == served ]]; then
        query=(--whatprovides "$package < $full")
      fi
      candidates="$(dnf --assumeyes -q --repo="$rpm_repo" repoquery --arch="$rpm_arch,noarch" \
        --qf '%{name} %{evr}\n' "${query[@]}")"
      while read -r name candidate; do
        if [[ "$name" == "$package" ]] &&
           { [[ -z "$selected" ]] || rpm_newer "$candidate" "$selected"; }; then
          selected="$candidate"
        fi
      done <<<"$candidates"
      [[ -n "$selected" ]] || exit 10
      if rpm_newer "$selected" "$full"; then refuse_newer "$selected"; fi
      dnf --assumeyes install --from-repo="$rpm_repo" "$package-$selected" || exit 11
      ;;
  esac
  echo "Installed $package $selected from $url."
}

case "$phase" in
  staged)
    case "$format" in
      deb)
        # APT can prefer a repository copy of the same version to the local
        # file after an upgrade test has enabled that repository.
        rm -f /etc/apt/sources.list.d/intentional.sources
        apt-get "${apt_refresh[@]}" update
        apt-get -y install "$1"
        ;;
      rpm) dnf --assumeyes install "$1" ;;
    esac
    ;;
  previous)
    mode="$1"
    shift
    configure_repository "$@"
    previous "$mode" "$1"
    ;;
  served|upgrade)
    configure_repository "$@"
    case "$format" in
      deb)
        options=()
        if [[ "$phase" == upgrade ]]; then options=(--only-upgrade); fi
        origin="$(apt_uri "${options[@]}" "$package")"
        apt-get -y install "${options[@]}" "$package"
        check_served "$origin" "$1"
        ;;
      rpm)
        if [[ "$phase" == upgrade ]]; then
          dnf --assumeyes upgrade "$package"
        else
          dnf --assumeyes install "$package"
        fi
        check_served "" "$rpm_repo"
        ;;
    esac
    ;;
esac
