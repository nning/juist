#!/bin/sh
# Runs every model and compares each outcome with models/expected: what
# ProVerif proves or finds, and what TLC finds in each configuration.
# PROVERIF, JAVA and TLA2TOOLS name the tools; make models sets them. JOBS
# models run at once (default 1), TLC's workers shared among them; ONLY, a
# pattern, runs the models it matches and compares those lines alone;
# TLC_OPTS goes to the JVM, as -Xmx4g where memory is short. Each model's
# output and a summary with times and state counts go to OUT.
set -eu
export LC_ALL=C
cd "$(dirname "$0")"
self=$(pwd)/run.sh
: "${PROVERIF:=proverif}" "${JAVA:=java}" "${TLA2TOOLS:?set TLA2TOOLS to tla2tools.jar}"
: "${JOBS:=1}" "${ONLY:=}" "${OUT:=../build/models}"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
export PROVERIF JAVA TLA2TOOLS OUT

if [ "${1:-}" = --one ]; then
	m=$2 workers=$3
	log="$OUT/$(echo "$m" | tr / _).log"
	start=$(date +%s)
	case $m in
	*.pv)
		lib=${m%%-*}
		lib=${lib%.pv}
		if [ -f "$lib.pvl" ]; then
			$PROVERIF -lib "$lib" "$m" >"$log" 2>&1 || true
		else
			$PROVERIF "$m" >"$log" 2>&1 || true
		fi
		sed -n "s/^RESULT /$m: /p" "$log" >"$log.got"
		;;
	*)
		spec=Trace
		case $m in log/Freshness*) spec=Freshness ;; log/PairKey*) spec=PairKey ;; esac
		meta=$(mktemp -d)
		(cd log && $JAVA -XX:+UseParallelGC ${TLC_OPTS:-} -cp "$TLA2TOOLS" tlc2.TLC -noGenerateSpecTE -workers "$workers" \
			-metadir "$meta" -config "$(basename "$m")" "$spec.tla") >"$log" 2>&1 || true
		rm -rf "$meta"
		verdict=$(grep -oE '(Invariant|Action property) [A-Za-z]+ is violated|Temporal properties were violated|No error has been found' "$log" | head -1)
		echo "$m: ${verdict:-no verdict}" >"$log.got"
		;;
	esac
	states=$(grep -oE '[0-9,]+ distinct states found' "$log" | tail -1)
	echo "$m	$(($(date +%s) - start)) s	${states:-}" >"$log.time"
	echo "==> $m done in $(($(date +%s) - start)) s" >&2
	exit 0
fi

rm -f "$OUT"/*.got "$OUT"/*.time
list=$(mktemp)
trap 'rm -f "$list"' EXIT
for f in *.pv log/*.cfg; do
	case $f in log/Trace* | log/PairKeyTrace*) continue ;; esac
	if [ -z "$ONLY" ] || echo "$f" | grep -qE "$ONLY"; then echo "$f"; fi
done >"$list"
cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
workers=$((cores / JOBS))
[ "$workers" -ge 1 ] || workers=1
xargs -P "$JOBS" -I{} sh "$self" --one {} "$workers" <"$list"

got=$(mktemp)
want=$(mktemp)
trap 'rm -f "$list" "$got" "$want"' EXIT
while read -r m; do cat "$OUT/$(echo "$m" | tr / _).log.got"; done <"$list" >"$got"
while read -r m; do awk -v m="$m: " 'index($0, m) == 1' expected; done <"$list" >"$want"
{
	date -u +"models: run %Y-%m-%d %H:%M UTC at $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
	$PROVERIF --help 2>&1 | head -1 || true
	echo "TLC $($JAVA -cp "$TLA2TOOLS" tlc2.TLC -help 2>&1 | grep -m1 -oE 'Version [^ ]+' || true), $(basename "$TLA2TOOLS")"
	while read -r m; do cat "$OUT/$(echo "$m" | tr / _).log.time"; done <"$list"
} >"$OUT/summary"
if ! diff -u "$want" "$got"; then
	echo "models: the outcomes above differ from models/expected" >&2
	exit 1
fi
echo "models: every outcome is the expected one" | tee -a "$OUT/summary"
