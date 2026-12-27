#!/usr/bin/env bash
# Non-destructive Tibero verification with the built-in client. Runs wherever DBX builds.
#   DBX_TIBERO_ENV_FILE  dotenv file with TIBERO_HOST/PORT/DATABASE/USER/PASSWORD (read by the test only)
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -r "${DBX_TIBERO_ENV_FILE:-}" ]] || { echo "Set DBX_TIBERO_ENV_FILE to a readable file." >&2; exit 2; }

exec cargo test --locked -p dbx-driver-tibero \
  --test native_tibero_read_only -- --include-ignored --nocapture --test-threads=1
