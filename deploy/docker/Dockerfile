# Build from the top folder: docker build -f deploy/docker/Dockerfile -t ammit .
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ammit ./cmd/ammit \
    && mkdir -p /out/state

FROM scratch
LABEL org.opencontainers.image.title="Ammit" \
      org.opencontainers.image.source="https://github.com/H4xor-hash/Ammit" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ammit /ammit
COPY --from=build --chown=65532:65532 /out/state /var/lib/ammit
USER 65532:65532
VOLUME /var/lib/ammit
ENTRYPOINT ["/ammit"]
CMD ["run", "-c", "/etc/ammit/ammit.yaml"]
