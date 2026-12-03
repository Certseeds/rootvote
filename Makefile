GO ?= go
VERSION ?= $(shell node -p "require('./package.json').version")
COUNTRIES ?= CN:CN,IN
SNAPSHOT = $(shell cat internal/ccadb/snapshot.txt 2>/dev/null)
LDFLAGS = -s -w -X github.com/Certseeds/rootvote/internal/buildinfo.Version=$(VERSION) -X github.com/Certseeds/rootvote/internal/buildinfo.CCADBSnapshot=$(SNAPSHOT)

.PHONY: build test test-chromium test-debian deps upgrade generate generate-data generate-nss generate-black dist

upgrade:
	$(GO) get github.com/crtsh/ccadb_data@latest
	$(GO) mod tidy

build:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -tags embeddata -trimpath -ldflags "$(LDFLAGS)" -o dist/rootvote.exe ./cmd/rootvote
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -tags embeddata -trimpath -ldflags "$(LDFLAGS)" -o dist/rootvote-linux ./cmd/rootvote

deps:
	$(GO) mod download

test: deps
	$(GO) test ./...

test-chromium: deps
	$(GO) test -tags integration ./internal/nssprofile -run TestGeckoAndChromiumBlock -v

test-debian:
	$(GO) test -tags integration ./internal/platform -run TestDebianSystemBlockUnblock -v

generate: generate-data generate-nss generate-black

generate-data: deps
	$(GO) run ./tools/fetch-ccadb

generate-nss:
	$(GO) run ./tools/fetch-nss -lock tools/nss.lock -out dist/tools/nss

generate-black: generate-data
	$(GO) run -tags embeddata ./cmd/rootvote generate --countries "$(COUNTRIES)" --out dist/blacklist --force

dist: generate build
	rm -f "dist/nanoseeds-rootvote-$(VERSION).tgz"
	npm pack --pack-destination dist
