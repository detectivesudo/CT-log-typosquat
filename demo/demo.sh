#!/usr/bin/env bash
# Offline demo: no network access, nothing is visited or resolved.
# Run from the repo root:  bash demo/demo.sh
set -euo pipefail

run() { printf '\n$ %s\n' "$*"; "$@"; }

run python -m ct_monitor -c config.example.yaml check \
    paypal.com.verify-account.example.com microsoft-login.example.net www.example.org
run python -m ct_monitor -c config.example.yaml replay fixtures/sample_domains.txt
run python -m ct_monitor -c config.example.yaml replay --json fixtures/sample_domains.txt
