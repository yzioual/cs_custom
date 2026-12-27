#!/usr/bin/env bash
# The ft_nmap evaluation sheet, as a script. Every item of the sheet is a block below.
#
#   sudo tests/eval.sh          real run (internet needed for the google.fr items)
#   tests/run_local.sh          no sudo, no internet: private network namespace
#
# Settings (environment variables):
#   TARGET        IPv4 for the "working IPv4" items           (default 127.0.0.1)
#   PORTS         the evaluator's <= 10 ports                 (default 20-25,53,80,443)
#   FILE_TARGETS  what goes in the --file items               (default "$TARGET localhost")
#   REMOTE        host of the service items, empty = skip     (default google.fr)
#   SPEED_TARGET, SPEED_PORTS: a target that DROPS those ports, to show threads help
#                                                             (default google.fr 1-200)
# Every run's output is kept in tests/logs/ to show the evaluator.

set -u
cd "$(dirname "$0")/.." || exit 1

BIN=./ft_nmap
TARGET=${TARGET:-127.0.0.1}
PORTS=${PORTS:-20-25,53,80,443}
FILE_TARGETS=${FILE_TARGETS:-"$TARGET localhost"}
REMOTE=${REMOTE-google.fr}
SPEED_TARGET=${SPEED_TARGET:-google.fr}
SPEED_PORTS=${SPEED_PORTS:-1-200}
LOG=tests/logs

PASS=0 FAIL=0 SKIP=0
if [ -t 1 ]; then G=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' B=$'\e[1m' N=$'\e[0m'; else G= R= Y= B= N=; fi

section() { printf "\n${B}== %s${N}\n" "$1"; }
pass() { printf "  ${G}PASS${N} %s\n" "$1"; PASS=$((PASS + 1)); }
fail() { printf "  ${R}FAIL${N} %s\n" "$1"; FAIL=$((FAIL + 1)); }
skip() { printf "  ${Y}SKIP${N} %s\n" "$1"; SKIP=$((SKIP + 1)); }
check() { local desc=$1; shift; if "$@"; then pass "$desc"; else fail "$desc"; fi; }
lt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a < b) }'; }
has() { grep -qE -- "$1" "$OUT"; }

# run_ft NAME ARGS...: output in $OUT, exit code in $RC, wall-clock seconds in $WALL
run_ft() {
    local name=$1 t0
    shift
    OUT=$LOG/$name.out
    echo "\$ ft_nmap $*" > "$OUT"
    t0=$(date +%s.%N)
    "$BIN" "$@" >> "$OUT" 2>&1
    RC=$?
    WALL=$(awk -v a="$(date +%s.%N)" -v b="$t0" 'BEGIN { printf "%.3f", a - b }')
}

# Longest "Scan took X secs" of the last run
scanTook() { grep -oE 'Scan took [0-9.]+' "$OUT" | awk '{ print $3 }' | sort -n | tail -1; }

# ft_nmap's table -> "ip port SCAN state" lines (results can wrap over several lines)
ftStates() {
    awk '/^IP address: / { ip = $3; next }
         /^[0-9]+ / { port = $1 }
         /^[0-9]+ |^ +[A-Z]+\(/ {
             line = $0
             while (match(line, /[A-Z]+\([A-Za-z|]+\)/)) {
                 tok = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH)
                 split(tok, a, "("); sub(/\)$/, "", a[2]); print ip, port, a[1], tolower(a[2])
             }
         }' "$1"
}

nmapFlag() {
    case $1 in SYN) echo -sS ;; NULL) echo -sN ;; FIN) echo -sF ;; XMAS) echo -sX ;; ACK) echo -sA ;; UDP) echo -sU ;; esac
}

# compareNmap OUTFILE "SCANS" PORTS: run the real nmap on every IP of OUTFILE, compare each verdict
compareNmap() {
    local out=$1 scans=$2 ports=$3 ip scan port state mine total=0 bad=0
    if ! command -v nmap > /dev/null; then
        echo "    (nmap is not installed)"
        return 1
    fi
    ftStates "$out" > "$LOG/ft_states.tmp"
    for ip in $(awk '{ print $1 }' "$LOG/ft_states.tmp" | sort -u); do
        for scan in $scans; do
            nmap -Pn -n "$(nmapFlag "$scan")" -p "$ports" "$ip" -oG - 2> /dev/null \
                | grep 'Ports:' | sed 's/.*Ports: //; s/\t.*//' | tr ',' '\n' \
                | awk -F/ '{ gsub(/ /, "", $1); print $1, $2 }' > "$LOG/nmap.tmp"
            while read -r port state; do
                mine=$(awk -v i="$ip" -v p="$port" -v s="$scan" '$1 == i && $2 == p && $3 == s { print $4 }' "$LOG/ft_states.tmp" | sort -u | paste -sd/)
                total=$((total + 1))
                if [ "$mine" != "$state" ]; then
                    bad=$((bad + 1))
                    echo "    $ip port $port $scan: ft_nmap=${mine:-missing} nmap=$state"
                fi
            done < "$LOG/nmap.tmp"
        done
    done
    echo "    nmap agrees on $((total - bad))/$total verdicts"
    [ "$total" -gt 0 ] && [ "$bad" -eq 0 ]
}

# The evaluator must see the options in the output
showsArgs() {   # showsArgs THREADS "SCANS" PORTCOUNT
    has "No of threads : $1\$" && has "Scans to be performed : $2\$" && has "No of Ports to scan : $3\$"
}

# How many ports a --ports value means ("20-25,53" -> 7), duplicates counted once
portCount() {
    awk -v s="$1" 'BEGIN {
        n = split(s, parts, ",")
        for (i = 1; i <= n; i++)
            if (split(parts[i], r, "-") == 2) { for (p = r[1]; p <= r[2]; p++) seen[p] = 1 } else seen[parts[i]] = 1
        for (p in seen) c++
        print c
    }'
}

# An IPv4 literal is always "reachable" here; a name must resolve
reachable() {
    [ -n "$1" ] || return 1
    [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && return 0
    getent ahostsv4 "$1" > /dev/null 2>&1
}

if [ "$(id -u)" -ne 0 ]; then
    echo "ft_nmap needs raw sockets: run 'sudo tests/eval.sh', or 'tests/run_local.sh' (no sudo)."
    exit 1
fi
mkdir -p "$LOG"
rm -f "$LOG"/*.out

# ---------------------------------------------------------------------------
section "Build: Makefile compiles, and does not relink for nothing"
MAKE_AS=()
[ -n "${SUDO_USER:-}" ] && MAKE_AS=(sudo -u "$SUDO_USER")
check "make builds ft_nmap" "${MAKE_AS[@]}" make -s
check "second make: nothing to do" bash -c "${MAKE_AS[*]} make | grep -q 'Nothing to be done'"
check "links only libc, libpcap, libpthread" \
    bash -c "! readelf -d $BIN | grep NEEDED | grep -vE 'lib(c|pcap|pthread)\.so' | grep -q ."
echo "    $(readelf -d "$BIN" | grep NEEDED | grep -oE '\[.*\]' | tr '\n' ' ')"

# ---------------------------------------------------------------------------
section "1. Program without arguments / --help / permissions"
run_ft noargs
check "no arguments: help screen, exit 0" bash -c "[ $RC -eq 0 ] && grep -q -- '--help' $OUT"
check "help lists --ports --ip --file --speedup --scan" \
    bash -c "for o in --ports --ip --file --speedup --scan; do grep -q -- \"\$o\" $OUT || exit 1; done"
for syntax in "SYN,NULL" "SYN/NULL" "SYN+NULL" "SYN NULL" "syn --scan null"; do
    run_ft syntax --ip 127.0.0.1 --ports 80 --scan $syntax
    check "--scan $syntax: runs SYN and NULL" has "Scans to be performed : SYN NULL\$"
done
run_ft twoports --ip 127.0.0.1 --ports 80 --ports "81 82,82" --scan SYN
check "--ports twice, spaces and commas: 3 ports" has "No of Ports to scan : 3\$"
run_ft shorthelp -h
check "-h: help screen, exit 0" bash -c "[ $RC -eq 0 ] && grep -q 'Help Screen' $OUT"
run_ft help --help
check "--help: help screen, exit 0" bash -c "[ $RC -eq 0 ] && grep -q 'Help Screen' $OUT"
if command -v setpriv > /dev/null; then
    OUT=$LOG/noroot.out
    setpriv --bounding-set=-net_raw --inh-caps=-net_raw "$BIN" --ip 127.0.0.1 --ports 80 > "$OUT" 2>&1
    RC=$?
    check "without CAP_NET_RAW (not root): clean error, exit 1" bash -c "[ $RC -eq 1 ] && grep -qi 'root' $OUT"
else
    skip "permission check (setpriv not installed)"
fi

# ---------------------------------------------------------------------------
section "2. Working IPv4, default options ($TARGET)"
run_ft full --ip "$TARGET"
echo "    scan took $(scanTook) s"
check "exit 0" [ "$RC" -eq 0 ]
check "header: 1024 ports to scan" has "No of Ports to scan : 1024\$"
check "header: the port range" has "^Ports to scan : 1-1024\$"
check "the 6 scan types are in the header" has "Scans to be performed : SYN NULL FIN XMAS ACK UDP\$"
ftStates "$OUT" > "$LOG/full.states"
check "every port has 6 results (1024 x 6 = 6144)" [ "$(wc -l < "$LOG/full.states")" -eq 6144 ]
check "the whole range 1..1024 is in the result" \
    bash -c "[ \$(awk '{ print \$2 }' $LOG/full.states | sort -un | wc -l) -eq 1024 ] && [ \$(awk '{ print \$2 }' $LOG/full.states | sort -n | head -1) -eq 1 ] && [ \$(awk '{ print \$2 }' $LOG/full.states | sort -n | tail -1) -eq 1024 ]"
check "service names: 22 -> ssh, 80 -> http" bash -c "grep -qE '^22 +ssh ' $OUT && grep -qE '^80 +http ' $OUT"
check "scan time is shown" has "^Scan took [0-9.]+ secs"
check "open ports apart from the others" bash -c "grep -q '^Open ports:' $OUT && grep -q '^Closed/Filtered/Unfiltered ports:' $OUT"
check "no Unknown verdict" bash -c "! grep -q 'Unknown)' $OUT"

# ---------------------------------------------------------------------------
NPORTS=$(portCount "$PORTS")
section "3. Custom values: --ports $PORTS --scan SYN,NULL --speedup 200 ($TARGET)"
run_ft synnull --ip "$TARGET" --ports "$PORTS" --scan SYN,NULL --speedup 200
echo "    scan took $(scanTook) s"
check "exit 0" [ "$RC" -eq 0 ]
check "arguments visible (200 threads, SYN NULL, $NPORTS ports)" showsArgs 200 "SYN NULL" "$NPORTS"
check "scan under 20 seconds" lt "$(scanTook)" 20
check "same verdicts as nmap -sS / -sN" compareNmap "$OUT" "SYN NULL" "$PORTS"

# ---------------------------------------------------------------------------
TFILE=$LOG/targets.txt
{ echo "# ft_nmap targets: IPv4 and hostnames, one per line"; for t in $FILE_TARGETS; do echo "$t"; done; } > "$TFILE"
NTARGETS=$(grep -cv '^#' "$TFILE")

section "4. File ($FILE_TARGETS) --scan FIN,XMAS --speedup 250"
run_ft finxmas --file "$TFILE" --ports "$PORTS" --scan FIN,XMAS --speedup 250
check "exit 0" [ "$RC" -eq 0 ]
check "every target of the file was scanned ($NTARGETS)" [ "$(grep -c '^IP address:' "$OUT")" -eq "$NTARGETS" ]
check "arguments visible (250 threads, FIN XMAS, $NPORTS ports)" showsArgs 250 "FIN XMAS" "$NPORTS"
check "same verdicts as nmap -sF / -sX" compareNmap "$OUT" "FIN XMAS" "$PORTS"

section "5. File ($FILE_TARGETS) --scan ACK,UDP --speedup 70"
run_ft ackudp --file "$TFILE" --ports "$PORTS" --scan ACK,UDP --speedup 70
check "exit 0" [ "$RC" -eq 0 ]
check "every target of the file was scanned ($NTARGETS)" [ "$(grep -c '^IP address:' "$OUT")" -eq "$NTARGETS" ]
check "arguments visible (70 threads, ACK UDP, $NPORTS ports)" showsArgs 70 "ACK UDP" "$NPORTS"
check "same verdicts as nmap -sA / -sU" compareNmap "$OUT" "ACK UDP" "$PORTS"

# ---------------------------------------------------------------------------
section "6. One service, one hostname: --ip $REMOTE --ports 79 --scan NULL"
if reachable "$REMOTE"; then
    run_ft remote79 --ip "$REMOTE" --ports 79 --scan NULL
    echo "    scan took $(scanTook) s (whole program: $WALL s)"
    check "exit 0" [ "$RC" -eq 0 ]
    check "service of 79 is finger" has "^79 +finger "
    check "arguments visible (NULL, 1 port)" showsArgs 0 NULL 1
    check "scan under 1 second" lt "$(scanTook)" 1
    check "same verdict as nmap -sN" compareNmap "$OUT" NULL 79
else
    skip "${REMOTE:-REMOTE is empty}: no internet target (set REMOTE=google.fr with sudo)"
fi

section "7. Several services, one hostname: --ip $REMOTE --ports 10-20 --scan SYN"
if reachable "$REMOTE"; then
    run_ft remote10 --ip "$REMOTE" --ports 10-20 --scan SYN
    echo "    scan took $(scanTook) s"
    check "exit 0" [ "$RC" -eq 0 ]
    check "arguments visible (SYN, 11 ports)" showsArgs 0 SYN 11
    check "service names: 13 -> daytime, 20 -> ftp-data" bash -c "grep -qE '^20 +ftp-data ' $OUT && grep -qE '^13 +daytime ' $OUT"
    check "same verdicts as nmap -sS" compareNmap "$OUT" SYN 10-20
else
    skip "${REMOTE:-REMOTE is empty}: no internet target (set REMOTE=google.fr with sudo)"
fi

# ---------------------------------------------------------------------------
section "8. Advanced tests: bad input must give a clean error, never a crash"
EMPTY=$LOG/empty.txt COMMENTS=$LOG/comments.txt
: > "$EMPTY"
printf '# nothing\n\n   \n' > "$COMMENTS"
while IFS='|' read -r desc args; do
    eval "set -- $args"
    OUT=$LOG/bad.out
    echo "\$ ft_nmap $args" > "$OUT"
    "$BIN" "$@" >> "$OUT" 2>&1
    RC=$?
    check "$desc -> exit 1 + message: $(sed -n 2p "$OUT")" bash -c "[ $RC -eq 1 ] && [ \$(wc -l < $OUT) -ge 2 ]"
done << LIST
negative port|--ip 127.0.0.1 --ports -5
port 0|--ip 127.0.0.1 --ports 0
port 65536|--ip 127.0.0.1 --ports 65536
reversed range|--ip 127.0.0.1 --ports 20-10
more than 1024 ports|--ip 127.0.0.1 --ports 1-1025
garbage ports|--ip 127.0.0.1 --ports abc
empty port list|--ip 127.0.0.1 --ports ,
speedup 251|--ip 127.0.0.1 --speedup 251
negative speedup|--ip 127.0.0.1 --speedup -1
unknown scan|--ip 127.0.0.1 --scan FOO
lowercase scan is fine, unknown one is not|--ip 127.0.0.1 --scan syn,bad
option without value|--ip
option followed by another option|--ip --ports 80
more than 1024 ports in two --ports|--ip 127.0.0.1 --ports 1-1000 --ports 2000-2024
unknown option|--ip 127.0.0.1 --bogus
no target|--ports 80
empty file|--file $EMPTY
file with only comments|--file $COMMENTS
missing file|--file /nonexistent/targets
a directory as file|--file /tmp
unresolvable host|--ip no.such.host.invalid --ports 80
invalid IPv4|--ip 999.1.1.1 --ports 80
incomplete IPv4|--ip 192.168.1 --ports 80
IPv4 as one number|--ip 127 --ports 80
empty target|--ip "" --ports 80
LIST
for i in $(seq 100); do printf '127.0.0.111,'; done > "$LOG/longline.txt"
run_ft longline --file "$LOG/longline.txt" --ports 80 --scan SYN --timeout 100
check "a 1200-character line in a file: 100 targets, none cut in two" \
    [ "$(grep -c '^IP address: 127\.0\.0\.111$' "$OUT")" -eq 100 ]

section "8a. Scanning our own source ports"
run_ft srcports --ip 127.0.0.1 --ports 40000-40005
check "ports 40000-40005 of this machine: no Unknown, no false Open" \
    bash -c "[ $RC -eq 0 ] && ! grep -qE 'Unknown|\\(Open\\)' $OUT"

section "8b. Threads really make it faster ($SPEED_TARGET --ports $SPEED_PORTS --scan SYN)"
if reachable "$SPEED_TARGET"; then
    run_ft speed0 --ip "$SPEED_TARGET" --ports "$SPEED_PORTS" --scan SYN --speedup 0
    T0=$(scanTook)
    ftStates "$OUT" | awk '{ print $2, $3, $4 }' > "$LOG/speed0.states"
    run_ft speed50 --ip "$SPEED_TARGET" --ports "$SPEED_PORTS" --scan SYN --speedup 50
    T50=$(scanTook)
    ftStates "$OUT" | awk '{ print $2, $3, $4 }' > "$LOG/speed50.states"
    echo "    0 threads: $T0 s, 50 threads: $T50 s"
    if lt "$T0" 1.4; then
        skip "no dropped ports on $SPEED_TARGET: every batch is instant, nothing to speed up"
    else
        check "50 threads at least 2x faster than 0" lt "$(awk -v t="$T50" 'BEGIN { print t * 2 }')" "$T0"
    fi
    check "same results with 0 and 50 threads" cmp -s "$LOG/speed0.states" "$LOG/speed50.states"
else
    skip "'$SPEED_TARGET' does not resolve"
fi

section "8c. Memory: valgrind"
if command -v valgrind > /dev/null; then
    VG=(valgrind -q --leak-check=full --errors-for-leak-kinds=definite,indirect --error-exitcode=42)
    while IFS='|' read -r desc args; do
        eval "set -- $args"
        "${VG[@]}" "$BIN" "$@" > "$LOG/valgrind.out" 2>&1
        check "valgrind clean: $desc" [ $? -ne 42 ]
    done << LIST
help|--help
bad argument|--ip 127.0.0.1 --ports 0
scan, no threads|--ip $TARGET --ports $PORTS
scan, 20 threads|--ip $TARGET --ports 1-100 --speedup 20
file with a bad host|--file $TFILE --ports 80 --scan SYN
LIST
    printf '%s\nno.such.host.invalid\n' "$TARGET" > "$LOG/mixed.txt"
    run_ft mixed --file "$LOG/mixed.txt" --ports 80 --scan SYN
    check "bad host in a file: error, the good one is still scanned" \
        bash -c "grep -q 'cannot resolve' $OUT && grep -q '^IP address:' $OUT"
else
    skip "valgrind not installed"
fi

# ---------------------------------------------------------------------------
section "Bonus"
HOST=$TARGET
reachable "$REMOTE" && HOST=$REMOTE
run_ft dnsos --ip "$HOST" --ports 80,443 --scan SYN --dns --os
check "--dns shows the reverse DNS name" has "^rDNS record: "
check "--os shows a guess from the reply TTL" has "^OS guess: "
sed -n '/^rDNS/p;/^OS guess/p' "$OUT" | sed 's/^/    /'
run_ft ttl --ip "$TARGET" --ports 80 --scan SYN --ttl 42
check "--ttl 42 shown in the config" has "^TTL : 42\$"
if command -v tcpdump > /dev/null; then
    timeout 5 tcpdump -i any -nn -v -c 1 "tcp dst port 80 and tcp[13] == 2" > "$LOG/tcpdump.out" 2>&1 &
    sleep 1
    "$BIN" --ip "$TARGET" --ports 80 --scan SYN --ttl 42 > /dev/null 2>&1
    wait
    check "--ttl 42 really on the wire (tcpdump)" grep -q 'ttl 42' "$LOG/tcpdump.out"
fi
run_ft timeout --ip "$TARGET" --ports 80 --scan SYN --timeout 100
check "--timeout 100 shown in the config" has "^Timeout : 100 ms\$"
run_ft spoof --ip "$TARGET" --ports 80 --scan SYN --source-ip 10.66.66.66
check "--source-ip shown, replies go elsewhere: Filtered" bash -c "grep -q '^Spoofed source : 10.66.66.66' $OUT && grep -qE '^80 .*SYN\(Filtered\)' $OUT"

# ---------------------------------------------------------------------------
rm -f "$LOG"/*.tmp
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$LOG"
printf "\n${B}%d passed, %d failed, %d skipped${N}  (outputs in %s/)\n" "$PASS" "$FAIL" "$SKIP" "$LOG"
[ "$FAIL" -eq 0 ]
