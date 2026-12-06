VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PKG     := github.com/juhanimerilehto/artex-lite-hornet
LDFLAGS := -s -w -buildid= -X $(PKG)/internal/version.Version=$(VERSION)
GOENV   := CGO_ENABLED=0 GOFLAGS=-mod=readonly

.PHONY: build test vet cross clean

build:
	$(GOENV) go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-hornet ./cmd/artex-lite-hornet

test:
	go test -race ./...

vet:
	go vet ./...

cross:
	$(GOENV) GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-hornet-windows-amd64.exe ./cmd/artex-lite-hornet
	$(GOENV) GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-hornet-linux-amd64 ./cmd/artex-lite-hornet
	$(GOENV) GOOS=linux   GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-hornet-linux-arm64 ./cmd/artex-lite-hornet
	$(GOENV) GOOS=darwin  GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-hornet-darwin-amd64 ./cmd/artex-lite-hornet
	$(GOENV) GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-hornet-darwin-arm64 ./cmd/artex-lite-hornet

clean:
	rm -rf dist
