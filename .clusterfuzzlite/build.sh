#!/bin/bash -eu
cd "$SRC/qorkv/fuzz"
cargo fuzz build --release
cp target/x86_64-unknown-linux-gnu/release/resp_parser "$OUT/"
