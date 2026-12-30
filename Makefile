.PHONY: build engine test lint

engine:
	cd engine && cargo build --release --locked -p uvrip-cli --bin uvrip

build: engine

test: engine
	cd engine && cargo test --workspace --locked

lint:
	cd engine && cargo fmt --all --check && cargo clippy --workspace --locked --all-targets -- -D warnings
