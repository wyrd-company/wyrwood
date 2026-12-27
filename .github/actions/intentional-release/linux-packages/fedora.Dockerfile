FROM fedora:latest AS small
RUN dnf -y install systemd curl ca-certificates dnf5-plugins

FROM small AS full
RUN dnf -y group install core
