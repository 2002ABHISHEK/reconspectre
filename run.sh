#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ -t 1 && "${NO_COLOR:-}" == "" ]]; then printf '\033[1;32m'; trap 'printf "\033[0m"' EXIT; fi
python3 recon_report.py "$@"
