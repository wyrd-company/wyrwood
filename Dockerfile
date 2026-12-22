# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# ---
# relationships:
#   implements: controller
# ---

# The controller image. Go cross-compiles for the target platform, so a
# multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS frontend
WORKDIR /frontend
COPY internal/web/frontend/package.json internal/web/frontend/pnpm-lock.yaml ./
RUN npm install --global corepack && corepack enable && pnpm install --frozen-lockfile
COPY internal/web/frontend ./
RUN pnpm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY operator ./operator
COPY --from=frontend /dist ./internal/web/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/wyrd-company/wyrwood/internal/command.version=${VERSION}" \
    -o /out/wyrwood ./cmd/wyrwood \
 && mkdir -p /out/state/ssh /out/etc

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/wyrwood /usr/bin/wyrwood
COPY --from=build --chown=65532:65532 /out/state /var/lib/wyrwood
COPY --from=build /out/etc /etc/wyrwood
USER 65532:65532
VOLUME ["/var/lib/wyrwood"]
EXPOSE 8080 2222
ENTRYPOINT ["/usr/bin/wyrwood", "controller", "serve"]
