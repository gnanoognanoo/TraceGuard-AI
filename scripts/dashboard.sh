#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/../backend"
exec "$HOME/.venvs/traceguard-ai/bin/python" -B -m app.dashboard "$@"
