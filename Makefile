.PHONY: build engine test lint macos

engine:
	cd engine && cargo build --release --locked -p uvrip-cli --bin uvrip

build: engine

test: engine
	cd engine && cargo test --workspace --locked

lint:
	cd engine && cargo fmt --all --check && cargo clippy --workspace --locked --all-targets -- -D warnings

# Install the other Rust target first. Reuse the native release build for one slice.
macos: engine
	cd engine && set -eu; \
	case "$$(uname -m)" in \
		arm64) other=x86_64-apple-darwin ;; \
		x86_64) other=aarch64-apple-darwin ;; \
		*) echo "Expected an Apple Silicon or Intel Mac" >&2; exit 1 ;; \
	esac; \
	cargo build --release --locked --target "$$other" -p uvrip-cli --bin uvrip; \
	mkdir -p target/macos; \
	lipo -create target/release/uvrip "target/$$other/release/uvrip" -output target/macos/uvrip; \
	archs="$$(lipo -archs target/macos/uvrip)"; \
	echo "Universal CLI architectures: $$archs"; \
	test "$$archs" = "x86_64 arm64" || test "$$archs" = "arm64 x86_64" || exit 1; \
	target/macos/uvrip --version; \
	COPYFILE_DISABLE=1 tar -czf target/uvrip-macos-universal.tar.gz -C target/macos uvrip -C "$$PWD/.." LICENSE THIRD_PARTY_NOTICES.md; \
	shasum -a 256 target/uvrip-macos-universal.tar.gz
