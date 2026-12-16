# Common tasks. `make` with no target builds every binary into ./bin.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/dwarpal-hq/dwarpal/internal/version.Version=$(VERSION)
BINARIES := dwarpal dwarpal-server dwarpal-gateway dwarpal-agent

.PHONY: all build test race lint vuln run-server clean

all: build

build:
	@mkdir -p bin
	@for b in $(BINARIES); do CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$b ./cmd/$$b || exit 1; done

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Runs the server with the example config. Copy config/*.example.yaml to
# config/*.yaml and set real tokens first.
run-server: build
	./bin/dwarpal-server -listen :8080 -data-dir ./data

clean:
	rm -rf bin
