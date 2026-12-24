VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: build test check content check-content dist clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/ammit

test:
	go test ./...

check:
	@test -z "$$(gofmt -l .)" || { echo "run gofmt on:"; gofmt -l .; exit 1; }
	go vet ./...
	go test ./...
	sh scripts/check-private.sh
	@$(MAKE) --no-print-directory check-content

# Rebuild the Sigma, Suricata, YARA and STIX files after changing a rule.
content:
	python3 tools/build_content.py

check-content:
	@if command -v python3 >/dev/null; then \
		pids=; for t in content lab integrations commands; do \
			python3 -m unittest -q tools.tests.test_$$t & pids="$$pids $$!"; \
		done; \
		failed=0; for p in $$pids; do wait $$p || failed=1; done; exit $$failed; \
	else echo "python3 not found: skipped the detection content checks"; fi

dist:
	rm -rf dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "$$p"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/ammit-$$os-$$arch$$ext ./cmd/ammit || exit 1; \
	done
	@cd dist && if command -v sha256sum >/dev/null; then sha256sum ammit-*; else shasum -a 256 ammit-*; fi > SHA256SUMS

clean:
	rm -rf bin dist
