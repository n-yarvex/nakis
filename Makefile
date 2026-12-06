VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

# 源码在 nakis/ 子目录
SRC_DIR := nakis

.PHONY: build release clean install

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -C $(SRC_DIR) -trimpath -ldflags '$(LDFLAGS)' -o ../bin/nakis .

release:
	@mkdir -p bin
	@for t in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "→ $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -C $(SRC_DIR) -trimpath -ldflags '$(LDFLAGS)' -o ../bin/nakis-$$os-$$arch$$ext . || exit 1; \
	done
	@echo "全部完成，输出在 bin/"

clean:
	rm -rf bin

install: build
	install -m 0755 bin/nakis /usr/local/bin/nakis
	@echo "已安装到 /usr/local/bin/nakis"
