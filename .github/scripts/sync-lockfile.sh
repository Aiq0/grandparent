#!/bin/sh
set -eu
cargo metadata --format-version 1 >/dev/null
git add Cargo.lock
