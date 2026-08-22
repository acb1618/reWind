BINARY := rewind
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION)
DIST_ARCHES := linux/amd64 linux/arm64

.PHONY: build test coverage lint vet integration secret-gate revert-rails dist deb clean

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/rewind

test:
	go test ./... -race -count=1

coverage:
	go test ./internal/store/... -coverprofile=coverage.out -covermode=atomic
	go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run ./...

vet:
	go vet ./...

# secret-gate mirrors the blocking CI job of the same name: no
# planted secret value may reach any byte of a written store, and
# doctor may never print one. See .claude/rules/secrets.md.
secret-gate:
	go test ./test/secretgate/... -count=1 -v
	go test ./cmd/rewind/... ./internal/redact/... -count=1

# revert-rails mirrors the blocking CI job of the same name: every
# safety rail must be shown to block the dangerous thing. See
# .claude/rules/revert.md.
revert-rails:
	go test ./internal/revert/... -run 'TestRail' -count=1 -v
	go test ./internal/revert/... -run 'TestPathGuard|TestRealHost' -count=1 -v
	go test ./internal/revert/... -race -count=1

integration:
	# Ten scenarios, each booting its own VM, easily exceed `go test`'s
	# default 10-minute binary-level timeout even though every individual
	# scenario is well within its own reason. -timeout is the overall
	# budget for the whole suite, not any one scenario.
	go test ./test/vm/... -tags=integration -run . -v -timeout=40m

# dist builds the static tarballs and checksums.txt that install.sh
# and the Homebrew formula both verify against. One checksums.txt
# covers every architecture so there is exactly one file to trust.
dist: clean
	mkdir -p dist
	@for platform in $(DIST_ARCHES); do \
		goos=$${platform%/*}; goarch=$${platform#*/}; \
		out=dist/rewind_$${goos}_$${goarch}; \
		mkdir -p $$out; \
		echo "building $$platform"; \
		CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -ldflags "$(LDFLAGS)" -o $$out/rewind ./cmd/rewind; \
		tar -C $$out -czf dist/rewind_$${goos}_$${goarch}.tar.gz rewind; \
		rm -rf $$out; \
	done
	cd dist && shasum -a 256 *.tar.gz > checksums.txt

# deb builds a .deb for each architecture in DIST_ARCHES via nfpm.
# Requires nfpm (https://nfpm.goreleaser.com) and a prior `make build`
# for the architecture nfpm.yaml's ../bin/rewind path expects — run
# per-architecture, so cross-building both .debs in one invocation
# means building the binary for each arch first.
deb:
	mkdir -p dist
	@for platform in $(DIST_ARCHES); do \
		goos=$${platform%/*}; goarch=$${platform#*/}; \
		echo "packaging $$goarch"; \
		CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -ldflags "$(LDFLAGS)" -o bin/rewind ./cmd/rewind; \
		VERSION=$(VERSION) ARCH=$$goarch nfpm package --config packaging/nfpm.yaml --target dist/ --packager deb; \
	done

clean:
	rm -rf bin dist coverage.out
