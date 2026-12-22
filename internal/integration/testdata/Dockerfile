# ---
# relationships:
#   verifies: agent
# ---

# The devcontainer image the Linux integration gate binds: the OpenBao CLI
# plus the OpenSSH client, and nothing that holds a credential.
FROM openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908
USER root
RUN apk add --no-cache openssh-client
