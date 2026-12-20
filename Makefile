# QorKV — Native Build, Test, Install & Packaging Makefile (Linux / macOS)
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SYSCONFDIR ?= /etc/qorkv

.PHONY: all build release test bench clean install uninstall deb rpm docker

all: release

build:
	cargo build --workspace

release:
	cargo build --release -p qorkv-server -p qorkv-bench

test:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace --release

bench: release
	./target/release/qorkv-bench --keys 100000 --threads 8 --ram-limit-mib 16
	./target/release/qorkv-bench --mode network --keys 200000 --threads 8 --pipeline 32

install: release
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 target/release/qorkv-server "$(DESTDIR)$(BINDIR)/qorkv-server"
	install -m 0755 target/release/qorkv-bench "$(DESTDIR)$(BINDIR)/qorkv-bench"
	install -d "$(DESTDIR)$(SYSCONFDIR)"
	if [ ! -f "$(DESTDIR)$(SYSCONFDIR)/qorkv.toml" ]; then \
		install -m 0640 config/qorkv.example.toml "$(DESTDIR)$(SYSCONFDIR)/qorkv.toml"; \
	fi
	@echo "Installed qorkv-server and qorkv-bench to $(DESTDIR)$(BINDIR)"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/qorkv-server" "$(DESTDIR)$(BINDIR)/qorkv-bench"

deb: release
	cargo deb -p qorkv-server

rpm: release
	cargo generate-rpm -p crates/qorkv-server

docker:
	docker build -t qorkv:latest .

clean:
	cargo clean
