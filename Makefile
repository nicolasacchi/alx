# Default matches where `alx` lives on PATH (~/.local/bin).
PREFIX ?= $(HOME)/.local/bin

.PHONY: build install uninstall

build:
	cargo build --release

install: build
	mkdir -p $(PREFIX)
	install -m 755 target/release/alx $(PREFIX)/alx.new
	mv -f $(PREFIX)/alx.new $(PREFIX)/alx
	@echo "Installed alx to $(PREFIX)/alx"
	@echo "Make sure $(PREFIX) is on your PATH"

uninstall:
	rm -f $(PREFIX)/alx
	@echo "Removed $(PREFIX)/alx"
