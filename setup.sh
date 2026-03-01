#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# setup.sh — Install dependencies for Coin Smith (PSBT transaction builder)
#
# Installs Python dependencies required by the builder and web server.
###############################################################################

# Resolve pip binary
PIP=""
for candidate in pip3 pip; do
  if command -v "$candidate" &>/dev/null; then
    PIP="$candidate"
    break
  fi
done

if [[ -z "$PIP" ]]; then
  echo "Error: pip not found" >&2
  exit 1
fi

# Install Python dependencies
"$PIP" install flask bitcoin-utils 2>&1 || true

echo "Setup complete"
