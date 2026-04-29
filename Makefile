BINARY  := bin/videovault
PKG     := ./cmd/videovault
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

.PHONY: build test lint clean install release

build:
	go build $(LDFLAGS) -o $(BINARY) $(PKG)

# install to $GOPATH/bin (or ~/go/bin)
install:
	go install $(LDFLAGS) $(PKG)

test:
	go test ./...

# short-mode skips the 5 MB round-trip test
test-short:
	go test -short ./...

lint:
	go vet ./...

clean:
	rm -rf bin/

# Tag and push a release:  make release VERSION=v0.2.0
release:
	@test -n "$(VERSION)" || (echo "usage: make release VERSION=v0.1.0"; exit 1)
	git tag -a $(VERSION) -m "Release $(VERSION)"
	git push origin $(VERSION)
