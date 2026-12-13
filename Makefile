BIN := kin
CARGO ?= cargo

.PHONY: build release test lint fmt fmt-check clean install deps smoke verify dev

# Every target that produces a binary signs it. `cargo build` and
# `cargo install` ad-hoc sign, minting a new code identity each time, and
# macOS scopes keychain "Always Allow" grants to that identity: an unsigned
# rebuild silently revokes the grant and the next run prompts again. The
# binary run most during development is ./target/release/kin, so `release`
# signs too, not only `install` and `dev`.
build: SIGN_TARGET = target/debug/$(BIN)
build:
	$(CARGO) build
	@$(SIGN)

release: SIGN_TARGET = target/release/$(BIN)
release:
	$(CARGO) build --release
	@$(SIGN)

# `test-keys` gives the black-box tests their keychain in files, their own Kin, mailbox
# and clock; a release has none of it.
test:
	$(CARGO) test --features test-keys

lint:
	$(CARGO) clippy --all-targets --features test-keys -- -D warnings
	$(CARGO) clippy -- -D warnings

fmt:
	$(CARGO) fmt

fmt-check:
	$(CARGO) fmt --check

clean:
	$(CARGO) clean

deps:
	$(CARGO) fetch

# `--locked` builds from Cargo.lock, the versions the tests and audit ran on.
install: SIGN_TARGET = $${CARGO_INSTALL_ROOT:-$$HOME/.cargo}/bin/$(BIN)
install:
	$(CARGO) install --path . --locked --force
	@$(SIGN)

dev: SIGN_TARGET = target/debug/$(BIN)
dev:
	$(CARGO) build
	@$(SIGN)

# Offline smoke test: never touches the keychain, the network, or Kin.
smoke: build
	@./target/debug/$(BIN) --version >/dev/null
	@./target/debug/$(BIN) info --json >/dev/null
	@./target/debug/$(BIN) completions bash >/dev/null
	@./target/debug/$(BIN) policies list --help >/dev/null
	@./target/debug/$(BIN) policies get --help >/dev/null
	@./target/debug/$(BIN) documents list --help >/dev/null
	@./target/debug/$(BIN) documents download --help >/dev/null
	@./target/debug/$(BIN) payments list --help >/dev/null
	@./target/debug/$(BIN) auth login --help >/dev/null
	@./target/debug/$(BIN) profiles --help >/dev/null
	@./target/debug/$(BIN) mcp --list-tools >/dev/null
	@for v in KIN_TEST_KEYS KIN_TEST_PORTAL KIN_TEST_MAILBOX KIN_TEST_NOW; do \
		if grep -aq "$$v" ./target/debug/$(BIN); then echo "the plain build holds $$v"; exit 1; fi; \
	done
	@set +e; HOME=$(CURDIR)/target/smoke/home XDG_CONFIG_HOME=$(CURDIR)/target/smoke/config \
		./target/debug/$(BIN) policies list >/dev/null 2>&1; code=$$?; set -e; test $$code -eq 2
	@echo "smoke ok"

verify: fmt-check lint test smoke

define SIGN
if [ -x "$$HOME/Dev/cli-common/scripts/dev-sign.sh" ]; then \
	"$$HOME/Dev/cli-common/scripts/dev-sign.sh" "$(SIGN_TARGET)"; \
else echo "cli-common/scripts/dev-sign.sh not found — $(SIGN_TARGET) left ad-hoc signed"; fi
endef
