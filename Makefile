.PHONY: build test integration check release

VERSION ?= dev
PLATFORMS := darwin/arm64 darwin/amd64 linux/arm64 linux/amd64

build:
	go build -trimpath -o bin/pug ./cmd/pug

test:
	go test -race ./...

integration:
	go test -tags=integration -count=1 -timeout=15m ./...

check:
	test -z "$$(gofmt -l cmd internal skills)"
	go vet ./...
	go test -race ./...

release:
	mkdir -p dist
	set -e; for platform in $(PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/pug_$${os}_$$arch ./cmd/pug; \
	done
	cd dist && shasum -a 256 $(foreach p,$(PLATFORMS),pug_$(subst /,_,$(p))) > checksums.txt
	cp install.sh dist/install.sh
