#!/bin/sh
# Wardens knows no application: their names stay out of the code and its docs.
set -eu
cd "$(dirname "$0")/.."
if git grep -n -i -I -E 'monero|xmr' -- . ':!.github/name-check.sh'; then
    echo "an application's name is in the code" >&2
    exit 1
fi
