# nakis

NAME      := nakis
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
SRC_DIR   := nakis
BIN_DIR   := bin
LDFLAGS   := -s -w -X main.version=$(VERSION)

.PHONY: build release clean install

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -C \( (SRC_DIR) -trimpath -ldflags ' \)(LDFLAGS)' -o ../\( (BIN_DIR)/ \)(NAME) .

release:
	@mkdir -p $(BIN_DIR)
	@for t in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64; do \
		os=\[ {t%/*}; arch= \]{t#*/}; ext=; \
		[ "\[ os" = windows ] && ext=.exe; \
		echo "building \]os/\[ arch"; \
		CGO_ENABLED=0 GOOS= \]os GOARCH=\[ arch go build -C $(SRC_DIR) \
			-trimpath -ldflags '$(LDFLAGS)' \
			-o ../\( (BIN_DIR)/ \)(NAME)- \]os-\[ arch \]ext . || exit 1; \
	done

clean:
	rm -rf $(BIN_DIR)

install: build
	install -m 0755 \( (BIN_DIR)/ \)(NAME) /usr/local/bin/$(NAME)
