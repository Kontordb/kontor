#!/bin/sh
# Compiles the Kotlin binding with its test and runs the walkthrough, under
# bindings/with-domain.py. Needs kotlinc on PATH and JNA's jar in $JNA; the
# library comes from target/release.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
build="$here/build"
mkdir -p "$build"
kotlinc -include-runtime -cp "$JNA" -d "$build/walkthrough.jar" "$here/src" "$here/test"
exec java -Djna.library.path="$here/../../target/release" -cp "$build/walkthrough.jar:$JNA" WalkthroughKt
