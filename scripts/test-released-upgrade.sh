#!/bin/sh
# Builds the CLI of the released commit RELEASED_MAIN and upgrades its vault with the CLI in
# target/debug. Runs on a GitHub runner after the workspace tests.
set -eu
cp target/debug/vaultos "$RUNNER_TEMP/vaultos-current"
git fetch --no-tags --depth=1 origin "$RELEASED_MAIN"
mkdir "$RUNNER_TEMP/released-main"
git archive "$RELEASED_MAIN" | tar -x -C "$RUNNER_TEMP/released-main"
cargo build --locked --manifest-path "$RUNNER_TEMP/released-main/Cargo.toml" \
  --target-dir "$GITHUB_WORKSPACE/target" -p vaultos-cli --bin vaultos
node scripts/test-project-values-compat.mjs --released target/debug/vaultos "$RUNNER_TEMP/vaultos-current"
