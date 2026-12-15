#!/bin/sh
# Linux (or inside any machine with Docker): build the image and run the self-test.
set -eu
cd "$(dirname "$0")"
[ -f .env ] || cp .env.example .env
mkdir -p reports
HARNESS_UID=$(id -u) docker compose build harness
docker compose run --rm -T harness selftest --extra garak,agentguardian
