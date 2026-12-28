#!/usr/bin/env bash
# Write every file made from shared/. The shared-files workflow runs it after it
# takes a new copy.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../test"

uv run --locked python tls_build.py
uv run --locked python wef_build.py
uv run --locked python sysmon_build.py render
