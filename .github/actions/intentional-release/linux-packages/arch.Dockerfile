FROM archlinux:latest
RUN pacman -Syu --noconfirm --needed base base-devel git \
  && useradd --create-home builder \
  && printf 'builder ALL=(root) NOPASSWD: /usr/bin/pacman\n' > /etc/sudoers.d/builder
