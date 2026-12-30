#!/usr/bin/env bash
# Checks cover.tla with TLC. Needs Java 11 or later, curl and git. See SKILL.md.
#
#   check.sh          the changes to covered code since the sync commit, then the model (about a minute)
#   check.sh breaks   leaves out one rule of the code at a time: each must break the promise
#   check.sh deep     the handover with three secrets (a few minutes)
#
# Exit: 0 everything holds, 1 something new breaks, 2 it could not run, 3 only finding 1 breaks,
# 4 nothing new breaks in the model, but covered code has changed since the sync commit.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
version=v1.7.4
sha=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
jar=${XDG_CACHE_HOME:-$HOME/.cache}/wardens-verify/tla2tools-$version.jar
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT

fail() { echo "$*" >&2; exit 2; }
command -v java >/dev/null || fail "Java is missing. On Fedora: sudo dnf install java-latest-openjdk-headless"
if ! echo "$sha  $jar" | sha256sum --check --status 2>/dev/null; then
    mkdir -p "$(dirname "$jar")"
    curl -sSfL -o "$jar.part" "https://github.com/tlaplus/tlaplus/releases/download/$version/tla2tools.jar" ||
        fail "TLC did not download"
    echo "$sha  $jar.part" | sha256sum --check --status || fail "TLC's download has another checksum"
    mv "$jar.part" "$jar"
fi

# tlc NAME CONFIG WORKERS: 0 holds, 1 breaks, 2 did not run. Its output goes to $work/NAME.out.
tlc() {
    mkdir -p "$work/$1"
    cp "$here/cover.tla" "$work/$1/"
    cp "$2" "$work/$1/cover.cfg"
    (cd "$work/$1" && java -XX:+UseParallelGC -Djava.io.tmpdir="$work/$1" -cp "$jar" tlc2.TLC -workers "$3" -metadir states cover.tla) \
        >"$work/$1.out" 2>&1
    case $? in 0) return 0 ;; 12) return 1 ;; *) return 2 ;; esac
}
broken() { sed -n 's/^Error: Invariant \(.*\) is violated\.$/\1/p' "$work/$1.out"; }
steps() { sed -n 's/^State [0-9]*: <\([A-Za-z]*\) line.*/\1/p' "$work/$1.out" | paste -sd ' ' | sed 's/ /, /g'; }
size() { sed -n 's/.* \([0-9]*\) distinct states found, 0 states left.*/\1 states/p' "$work/$1.out"; }
# report NAME RESULT
report() {
    case $2 in
    0) echo "holds   $1 ($(size "$1"))" ;;
    1) echo "BREAKS  $1: $(broken "$1"), by $(steps "$1")" ;;
    *) tail -n 30 "$work/$1.out" >&2; fail "$1 did not run" ;;
    esac
}

case ${1:-check} in
check)
    sync=$(sed -n 's/^Sync commit: `\([0-9a-f]*\)`$/\1/p' "$here/SKILL.md")
    root=$(git -C "$here" rev-parse --show-toplevel)
    core=module/rust-lib/core/src
    changes=$(git -C "$root" diff --stat -p -U0 "$sync" -- \
        $core/{anchor,cohort,formation,lifecycle,program,release,summons}.rs) || fail "no sync commit $sync here"
    if [ -n "$changes" ]; then
        echo "CHANGED since the sync commit $sync. Does cover.tla still describe this?"
        echo "$changes"
    else
        echo "Covered code is as it was at the sync commit $sync."
    fi
    tlc finding-1 "$here/finding-1.cfg" 1; finding=$?
    tlc handover "$here/handover.cfg" 2 & first=$!
    tlc replacement "$here/replacement.cfg" 2 & second=$!
    wait $first; handover=$?
    tlc tight "$here/tight.cfg" 2; tight=$?
    wait $second; replacement=$?
    report handover $handover
    report tight $tight
    report replacement $replacement
    report finding-1 $finding
    [ $handover = 0 ] && [ $tight = 0 ] && [ $replacement = 0 ] || exit 1
    if [ -n "$changes" ]; then
        echo "Nothing new breaks in cover.tla. That says nothing about the changes above until it describes them."
        exit 4
    fi
    [ $finding = 0 ] || { echo "Only finding 1 breaks. SKILL.md says what it is."; exit 3; }
    ;;
breaks)
    missed=0
    try() { # RULE CONFIG
        sed "s/Break = \"none\"/Break = \"$1\"/" "$here/$2.cfg" >"$work/$1.cfg"
        tlc "$1" "$work/$1.cfg" 1
        echo $? >"$work/$1.result"
    }
    rules=$(grep -o 'Has("[^"]*")' "$here/cover.tla" | cut -d'"' -f2 | sort -u)
    for rule in $rules; do
        while [ "$(jobs -rp | wc -l)" -ge 4 ]; do wait -n; done
        case $rule in former-*) config=replacement ;; room) config=tight ;; *) config=handover ;; esac
        try "$rule" $config &
    done
    wait
    for rule in $rules; do
        result=$(cat "$work/$rule.result")
        report "$rule" "$result"
        [ "$result" = 1 ] || missed=1
    done
    [ $missed = 0 ] || { echo "A rule that holds when it is left out is not checked."; exit 1; }
    ;;
deep)
    sed 's/{X, Y}/{X, Y, Z}/' "$here/handover.cfg" >"$work/deep.cfg"
    tlc deep "$work/deep.cfg" auto; result=$?
    report deep $result
    exit $result
    ;;
*) fail "usage: check.sh [breaks|deep]" ;;
esac
