# Builds dwarpal-server. Other binaries follow the same pattern.
FROM golang:1.26.12 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/dwarpal-server ./cmd/dwarpal-server \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/dwarpal-server /dwarpal-server
# The CA key is written to /data; nonroot (65532) must own it.
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/dwarpal-server", "-data-dir", "/data", "-policy", "/config/policy.yaml", "-inventory", "/config/inventory.yaml", "-users", "/config/users.yaml"]
