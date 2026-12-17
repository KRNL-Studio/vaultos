#!/bin/sh
# Runs one of COUNT equal parts of the sync crate's unit tests, so CI can spread them over
# several machines. Usage: sh scripts/test-sync-part.sh PART COUNT
set -eu
part=$1
count=$2
cargo test -p vaultos-sync --lib --locked --no-run
all=$(cargo test -q -p vaultos-sync --lib --locked -- --list --format terse | sed -n 's/: test$//p')
mine=$(printf '%s\n' "$all" | awk -v p="$part" -v n="$count" 'NR % n == p - 1')
test -n "$mine"
echo "Part $part of $count: $(printf '%s\n' "$mine" | wc -l) of $(printf '%s\n' "$all" | wc -l) tests"
# Test names never contain spaces.
# shellcheck disable=SC2086
exec cargo test -p vaultos-sync --lib --locked -- --exact $mine
