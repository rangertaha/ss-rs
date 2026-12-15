#!/usr/bin/env bash
# Black-box comparison with iproute2's ss. Opens a known set of loopback
# sockets (examples/sockets.rs), runs ss and ss-rs with the same options
# and a filter that selects only those sockets, and diffs stdout and the
# exit status. Values that change between the two runs (last send and
# receive times, timers, busy time and the system-wide socket count in
# -s) are masked.
#
# Usage: scripts/compare.sh            (all cases)
#        scripts/compare.sh -v         (also print the diffs)
set -u

RS="${RS_BIN:-./target/release/ss-rs}"
SOCKS="${SOCKS_BIN:-./target/release/examples/sockets}"
ORIG="${ORIG_BIN:-ss}"
verbose=0
[ "${1:-}" = "-v" ] && verbose=1

if ! command -v "$ORIG" >/dev/null 2>&1; then
    echo "ss not found, skipping comparison"
    exit 0
fi
for b in "$RS" "$SOCKS"; do
    if [ ! -x "$b" ]; then
        echo "$b not found: cargo build --release --examples"
        exit 2
    fi
done

tmp="$(mktemp -d)"
coproc FIX { "$SOCKS" "$tmp"; }
read -r line <&"${FIX[0]}"
trap 'exec {FIX[1]}>&-; wait "$FIX_PID" 2>/dev/null; rm -rf "$tmp"' EXIT
for kv in $line; do
    declare "${kv%%=*}=${kv#*=}"
done

norm() {
    sed -E \
        -e 's/(last(snd|rcv|ack)):[0-9]+/\1:T/g' \
        -e 's/timer:\(([a-z]+),[^,]*,/timer:(\1,T,/g' \
        -e 's/busy:[0-9]+ms/busy:Tms/g' \
        -e 's/^Total: [0-9]+$/Total: N/'
}

T="( sport = :$tcp or dport = :$tcp${tcp6:+ or sport = :$tcp6} )"
U="( sport = :$udp${udp6:+ or sport = :$udp6} )"
A="( sport = :$tcp or dport = :$tcp or sport = :$udp${tcp6:+ or sport = :$tcp6}${udp6:+ or sport = :$udp6} )"
X="src $tmp/*"
cases=(
    "-tn|$T"
    "-tan|$T"
    "-ta|$T"
    "-tln|$T"
    "-tanH|$T"
    "-tanQ|$T"
    "-tanp|$T"
    "-tane|$T"
    "-tano|$T"
    "-tanm|$T"
    "-tani|$T"
    "-tanie|$T"
    "-tanO -eimo|$T"
    "-tanpeimo|$T"
    "-tanpO|$T"
    "-t4an|$T"
    "-t6an|$T"
    "-tan -f inet6|$T"
    "-tn state established|$T"
    "-tn state listening|$T"
    "COLUMNS=100 -tan|$T"
    "COLUMNS=60 -tanp|$T"
    "COLUMNS=200 -tanie|$T"
    "COLUMNS=40 -tuan|$A"
    "-tr|$T"
    "-tar|$T"
    "-tlr|$T"
    "-tanr -6|$T"
    "-tlp|$T"
    "-tan -D /dev/null|$T"
    "-tn state connected|$T"
    "-tn exclude listening|$T"
    "-tn state all|$T"
    "-tn state bucket|$T"
    "-tn state big|$T"
    "-tn state synchronized|$T"
    "-tn state established exclude established|$T"
    "-tan|sport = :$tcp"
    "-tan|dport = :$tcp"
    "-tan|dport == :$tcp"
    "-tan|dport eq $tcp"
    "-tan|( dport > :$((tcp - 1)) and dport < :$((tcp + 1)) )"
    "-tan|( dport >= :$tcp and dport <= :$tcp )"
    "-tan|( dport geq :$tcp && dport leq :$tcp )"
    "-tan|( dport gt :$((tcp - 1)) & dport lt :$((tcp + 1)) )"
    "-tan|( sport = :$tcp or dport = :$tcp ) and not sport != :$tcp"
    "-tan|( sport = :$tcp or dport = :$tcp ) and ! dport = :$tcp"
    "-tan|( sport = :$tcp || dport = :$tcp ) && src 127.0.0.1"
    "-tan|src 127.0.0.1:$tcp"
    "-tan|src 127.0.0.0/8 and sport = :$tcp"
    "-tan|dst 127.0.0.1:$tcp"
    "-tan|dst = 127.0.0.1:$tcp"
    "-tan|src localhost:$tcp"
    "-tan|src *:$tcp"
    "-tan|src :$tcp"
    "-tan|( sport = :$tcp or dport = :$tcp ) dst 127.0.0.1"
    "-tan|dport $tcp"
    "-tan|127.0.0.1:$tcp"
    "-tan|src [::1]${tcp6:+:$tcp6}"
    "-tan|src [::1] or src 127.0.0.1:$tcp"
    "-tan|( sport = :$tcp or dport = :$tcp ) and autobound"
    "-tan|( sport = :$tcp or dport = :$tcp ) and not autobound"
    "-tan|( sport = :$tcp or dport = :$tcp ) and dev lo"
    "-un|$U"
    "-uan|$U"
    "-ua|$U"
    "-ul|$U"
    "-uanp|$U"
    "-uane|$U"
    "-uanm|$U"
    "-uanO -em|$U"
    "-uan -4|$U"
    "-uan -6|$U"
    "-tuan|$A"
    "-tuanp|$A"
    "-an|$A"
    "-a|$A"
    "-anp|$A"
    "-4an|$A"
    "-6an|$A"
    "-an -A inet|$A"
    "-an -A tcp,udp|$A"
    "-an -A all,!udp|$A"
    "-an -f inet|$A"
    "-tuan -s|$A"
    "-xa|$X"
    "-xan|$X"
    "-xanp|$X"
    "-xane|$X"
    "-xanm|$X"
    "-xl|$X"
    "-xanO -em|$X"
    "-xanQ|$X"
    "COLUMNS=120 -xanp|$X"
    "-x|$X"
    "-xa|src unix:$tmp/*.sock"
    "-xa|dst $tmp/*"
    "-a -A unix_stream|$X"
    "-a -A unix_dgram|$X"
    "-a -f unix|$X"
    "-wan|"
    "-wa|"
    "-w|"
    "-0 -a|"
    "-0 -an|"
    "-0 -ae|"
    "-San|${sctp:+sport = :$sctp or sport = :$sctpc}"
    "-Sa|${sctp:+sport = :$sctp or sport = :$sctpc}"
    "-Sanp|${sctp:+sport = :$sctp or sport = :$sctpc}"
    "-Sane|${sctp:+sport = :$sctp or sport = :$sctpc}"
    "-S|${sctp:+sport = :$sctp or sport = :$sctpc}"
    "-tn|sport = :foo-no-such-service"
    "-tn|bogus.invalid."
    "-tn|( sport = :1"
    "-tn|state bogus"
    "-f bogus|"
    "-A bogus|"
    "--bogus|"
    "-tn -F /nonexistent/filter|"
)

same=0
diffs=0
for c in "${cases[@]}"; do
    opts="${c%%|*}"
    filt="${c#*|}"
    # A leading COLUMNS=N sets the width to lay the table out in.
    cols=""
    if [[ "$opts" == COLUMNS=* ]]; then
        cols="${opts%% *}"
        opts="${opts#* }"
    fi
    # shellcheck disable=SC2086
    env $cols "$ORIG" $opts ${filt:+"$filt"} >"$tmp/a" 2>/dev/null; ea=$?
    # shellcheck disable=SC2086
    env $cols "$RS" $opts ${filt:+"$filt"} >"$tmp/b" 2>/dev/null; eb=$?
    a="$(norm <"$tmp/a")"
    b="$(norm <"$tmp/b")"
    if [ "$a" = "$b" ] && [ "$ea" = "$eb" ]; then
        same=$((same + 1))
    else
        diffs=$((diffs + 1))
        echo "DIFF: ss $opts '$filt' (exit $ea vs $eb)"
        if [ "$verbose" = 1 ]; then
            diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") | sed 's/^/    /'
        fi
    fi
done
echo "$same the same, $diffs different, of ${#cases[@]} cases"
[ "$diffs" = 0 ]
