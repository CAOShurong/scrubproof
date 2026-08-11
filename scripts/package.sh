#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: scripts/package.sh VERSION [OUTPUT_DIR]}"
output_dir="${2:-dist}"
exec go run ./internal/cmd/package --version "$version" --output "$output_dir"
