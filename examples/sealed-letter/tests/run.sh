#!/bin/sh
# Tests the encryption, lints the view and runs its tests, with the design system's QML at $1 (its src/qml). Takes a C++
# compiler, pkg-config, libsodium and Qt 6 from the PATH.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck disable=SC2046
${CXX:-c++} -std=c++17 -Wall -Wextra -Werror tests/envelope.cpp src/envelope.cpp $(pkg-config --cflags --libs libsodium) \
    -o "$work/envelope"
"$work/envelope"

lint=$(command -v qmllint || command -v qmllint-qt6)
runner=$(command -v qmltestrunner || command -v qmltestrunner-qt6)
# Qt from Nix does not know where its own QML is.
qt=$(dirname "$(dirname "$(readlink -f "$lint")")")/lib/qt-6/qml
# The host sets `logos`, and the backend's type is made by its build.
"$lint" -I "$qt" -I "$1" -W 0 --unqualified disable --missing-property disable src/qml/*.qml
QT_LOGGING_TO_CONSOLE=1 QT_QUICK_CONTROLS_STYLE=Basic QT_QPA_PLATFORM=offscreen \
    "$runner" -import "$qt" -import "$1" -input tests > "$work/log" 2>&1 || { cat "$work/log"; exit 1; }
cat "$work/log"
# A mistyped token or property shows only as a warning.
! grep -E 'Cannot assign|Unable to assign|is not a type|TypeError|ReferenceError|Binding loop' "$work/log"
