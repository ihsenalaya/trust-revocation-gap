#!/bin/sh
set -eu
umask 077
cd "$1"
test ! -e trg31.o
cc -std=c11 -O2 -Wall -Werror guard_test.c -o check-guard
./check-guard
echo "guard.c native fixtures passed"
: "${CLANG:=clang-15}"
"$CLANG" -O2 -g -Wall -Werror -fdebug-prefix-map="$PWD"=. -target bpfel -c guard.c -o trg31.o
sha256sum guard.c guard_test.c trg31.o
