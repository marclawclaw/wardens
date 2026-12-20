#!/bin/sh
# Lints the view and runs its tests, with the design system's QML at $1 (its src/qml) and Qt 6 from the PATH.
set -eu
cd "$(dirname "$0")/.."
lint=$(command -v qmllint || command -v qmllint-qt6)
runner=$(command -v qmltestrunner || command -v qmltestrunner-qt6)
# Qt from Nix does not know where its own QML is.
qt=$(dirname "$(dirname "$(readlink -f "$lint")")")/lib/qt-6/qml
# The host sets `logos`, and the backend's type is made by its build.
"$lint" -I "$qt" -I "$1" -W 0 --unqualified disable --missing-property disable src/qml/*.qml
log=$(mktemp)
trap 'rm -f "$log"' EXIT
QT_LOGGING_TO_CONSOLE=1 QT_QUICK_CONTROLS_STYLE=Basic QT_QPA_PLATFORM=offscreen \
    "$runner" -import "$qt" -import "$1" -input tests > "$log" 2>&1 || { cat "$log"; exit 1; }
cat "$log"
# A mistyped token or property shows only as a warning.
! grep -E 'Cannot assign|Unable to assign|is not a type|TypeError|ReferenceError|Binding loop' "$log"
