FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /out/idmeshd ./cmd/idmeshd \
 && CGO_ENABLED=1 go build -o /out/idmeshctl ./cmd/idmeshctl

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libsqlite3-0 tzdata passwd \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin idmesh \
 && mkdir -p /data && chown -R idmesh:idmesh /data
COPY --from=build /out/idmeshd /usr/local/bin/idmeshd
COPY --from=build /out/idmeshctl /usr/local/bin/idmeshctl
USER idmesh
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=5 \
  CMD ["idmeshctl", "health", "--url", "http://127.0.0.1:8080"]
ENTRYPOINT ["idmeshd"]
CMD ["--config", "/data/config.toml"]
