VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X ranium/internal/agent.Version=$(VERSION) -X ranium/internal/server.Version=$(VERSION)
GO ?= go
export CGO_ENABLED := 0

.PHONY: all server agents release test run clean

all: server agents

server:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-server ./cmd/ranium-server

# Static, CGO-free agent binaries: run on glibc and musl (Alpine) alike.
agents:
	GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-agent-linux-amd64 ./cmd/ranium-agent
	GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-agent-linux-arm64 ./cmd/ranium-agent
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-agent-windows-amd64.exe ./cmd/ranium-agent
	GOOS=windows GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-agent-windows-arm64.exe ./cmd/ranium-agent

# Everything a GitHub release ships: Linux servers, all agents, the
# installer (the update helper runs it) and SHA256SUMS.
release: agents
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-server-linux-amd64 ./cmd/ranium-server
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ranium-server-linux-arm64 ./cmd/ranium-server
	cp install.sh dist/install.sh
	cd dist && sha256sum ranium-server-linux-* ranium-agent-* install.sh > SHA256SUMS

test:
	$(GO) vet ./... && GOOS=windows $(GO) vet ./... && $(GO) test ./...

run: all
	./dist/ranium-server --agents-dir dist --data data

clean:
	rm -rf dist
