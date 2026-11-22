#!/usr/bin/env bash
# Reset KycPay Target App to clean vulnerable state
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
python3 "$DIR/reset_target.py" "$@"
