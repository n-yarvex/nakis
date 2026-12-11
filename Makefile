NAME      ?= nakis
SRC_DIR   ?= nakis
BIN_DIR   ?= bin
GO        ?= go
LDFLAGS   ?= -s -w -X main.version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PREFIX    ?= /usr/local
DESTDIR   ?=

ROOT_DIR  := $(abspath .)

PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: all build test vet fmt check release clean install

all: build

build:
	@mkdir -p "$(ROOT_DIR)/$(BIN_DIR)"
	$(GO) build -C "$(SRC_DIR)" \
		-trimpath \
		-ldflags "$(LDFLAGS)" \
		-o "$(ROOT_DIR)/$(BIN_DIR)/$(NAME)" \
		.

fmt:
	cd "$(SRC_DIR)" && $(GO) fmt ./...

test:
	$(GO) test -C "$(SRC_DIR)" -timeout 60s ./...

vet:
	$(GO) vet -C "$(SRC_DIR)" ./...

check: vet build

release:
	@mkdir -p "$(ROOT_DIR)/$(BIN_DIR)"
	@set -e; \
	for platform in $(PLATFORMS); do \
		os=$${platform%/*}; \
		arch=$${platform#*/}; \
		out="$(ROOT_DIR)/$(BIN_DIR)/$(NAME)-$${os}-$${arch}"; \
		if [ "$${os}" = "windows" ]; then \
			out="$${out}.exe"; \
		fi; \
		echo "Building $${out}"; \
		GOOS=$${os} GOARCH=$${arch} $(GO) build -C "$(SRC_DIR)" \
			-trimpath \
			-ldflags "$(LDFLAGS)" \
			-o "$${out}" \
			.; \
	done

clean:
	rm -rf "$(ROOT_DIR)/$(BIN_DIR)"

install: build
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 "$(ROOT_DIR)/$(BIN_DIR)/$(NAME)" \
		"$(DESTDIR)$(PREFIX)/bin/$(NAME)"