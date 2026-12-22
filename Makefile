.PHONY: build verify
build:
	cargo build --locked --release --target wasm32-unknown-unknown

verify: build
	sha256sum -c proofs/SHA256SUMS
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo test --locked
	go vet ./...
	go test -race -count=1 ./...
	./node_modules/.bin/tsc --strict --target es2022 --module es2022 --outDir target/edge edge/katra.ts
	node edge/compare.mjs
