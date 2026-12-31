.PHONY: build engine test lint macos test-tools release-asset verify-extension-manifest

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

test-tools:
	python3 -m unittest discover -s tools/tests -v
	node --test tools/tests/test_extension_manifest.mjs

release-asset: engine
	@set -eu; \
	os="$$(uname -s)"; arch="$$(uname -m)"; \
	case "$$os/$$arch" in \
		Linux/x86_64) target=x86_64-unknown-linux-gnu ;; \
		Darwin/arm64) target=aarch64-apple-darwin ;; \
		Darwin/x86_64) target=x86_64-apple-darwin ;; \
		*) echo "Unsupported host $$os/$$arch; run tools/package_release.py directly" >&2; exit 1 ;; \
	esac; \
	version="$${VERSION:-$$(python3 -c 'import pathlib, re; m = re.search(r"(?m)^version\s*=\s*\"([^\"]+)\"", pathlib.Path("engine/Cargo.toml").read_text()); print(m.group(1))')}"; \
	python3 tools/package_release.py package \
		--target "$$target" \
		--version "$$version" \
		--binary engine/target/release/uvrip \
		--out-dir "$${OUT_DIR:-dist}" \
		--max-glibc "$${MAX_GLIBC:-2.35}"

verify-extension-manifest:
	@test -n "$${PUBLIC_KEY:-}" || { echo "Usage: make verify-extension-manifest DIST_DIR=./dist PUBLIC_KEY=<64-hex>" >&2; exit 1; }
	node tools/extension-manifest.mjs verify "$${DIST_DIR:-dist}" --public-key "$$PUBLIC_KEY"
