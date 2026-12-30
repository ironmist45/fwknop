#!/usr/bin/env bash
# Run from a configured Linux tree after building the daemon and static libfko.
set -euo pipefail
umask 077
export LC_ALL=C
[[ -f config.h && -f lib/.libs/libfko.a && -f common/libfko_util.a ]]
suite=all
case ${1:-} in
    --dc2) suite=dc2; shift ;;
    --lifecycle) suite=lifecycle; shift ;;
esac
daemon=$PWD/server/fwknopd
libdir=
if (( $# == 2 )); then
    daemon=$1
    libdir=$2
    [[ $daemon == /* && $libdir == /* && -f $libdir/libfko.so.3 ]]
    grep -Fx '#define HAVE_LIBGPGME 1' config.h
    grep -Fx '#define USE_LIBPCAP 1' config.h
    grep -Fx '#define FIREWALL_IPTABLES 1' config.h
    sha256sum "$daemon" "$libdir/libfko.so.3"
    getconf GNU_LIBC_VERSION
elif (( $# != 0 )); then
    echo 'Expected no arguments or an absolute daemon path and library directory' >&2
    exit 2
fi
[[ -x $daemon ]]
gcc -dumpfullversion -dumpversion
grep -Fx '#define USE_FILE_CACHE 1' config.h
work=$(mktemp -d /tmp/fwknop-cache.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
# GCC 7 on Bionic supports GNU C11. Load feature macros before libc headers.
flags=(-std=gnu11 -include config.h -O1 -g -DHAVE_CONFIG_H -I. -Icommon -Ilib -Iserver
       '-DSYSCONFDIR="/etc"' '-DSYSRUNDIR="/run"'
       -ffunction-sections -fdata-sections "-Wl,--gc-sections" -no-pie
       "-fsanitize=address,undefined" -fno-sanitize-recover=all)
# Delimit only the existing test invocations. END is reached only on success.
summary_begin() {
    printf 'FWKNOP-SUMMARY BEGIN %s\n' "$1"
}

summary_end() {
    printf 'FWKNOP-SUMMARY END %s\n' "$1"
}

validate() {
    if [[ -n $libdir ]]; then
        LD_LIBRARY_PATH="$libdir" "$daemon" -c "$work/local.conf" --exit-parse-digest-cache "$@"
    else
        "$daemon" -c "$work/local.conf" --exit-parse-digest-cache "$@"
    fi
}
expect_failure() {
    local rc=0
    validate "$@" >diagnosis 2>&1 || rc=$?
    [[ $rc == 1 ]]
    grep -F 'Digest validation unavailable, busy or failed' diagnosis >/dev/null
}
dc_sources=(server/replay_cache_policy.c server/replay_cache_v2.c
            server/replay_cache_file.c server/replay_cache_clock.c)
if [[ $suite != dc2 ]]; then
    (
        wrap=("-Wl,--wrap=time,--wrap=write,--wrap=fgetc,--wrap=fsync,--wrap=close,--wrap=calloc")
        libs=()
        if grep -Fx '#define HAVE_LIBGPGME 1' config.h; then
            if pkg-config --exists gpgme; then
                gpgflags=$(pkg-config --libs gpgme)
            else
                gpgflags=$(gpgme-config --libs)
            fi
            read -r -a libs <<<"$gpgflags"
        fi
        gcc "${flags[@]}" -Wall -Wextra -Werror -fsyntax-only \
            server/{fwknopd,replay_cache,config_init,incoming_spa,tcp_server,access,readiness}.c lib/fko_message.c
        gcc "${flags[@]}" -Wall -Wextra -Werror test/replay-lifecycle.c \
            server/replay_cache.c common/fko_util.c common/strlcpy.c common/strlcat.c \
            "${dc_sources[@]}" lib/.libs/libfko.a "${wrap[@]}" -o "$work/lifecycle"
        "$work/lifecycle" "$work/fixtures"
        gcc "${flags[@]}" test/replay-reload.c server/sig_handler.c server/tcp_server.c server/readiness.c "${dc_sources[@]}" \
            "-Wl,--wrap=fw_initialize,--wrap=usleep" \
            server/{config_init,replay_cache,access,utils,log_msg,fw_util_iptables,extcmd,cmd_cycle,fwk_budget,fwk_clock,fwk_scalar,fwknopd_errors}.c \
            "-Wl,--start-group" lib/.libs/libfko.a common/libfko_util.a "-Wl,--end-group" \
            "${libs[@]}" -o "$work/reload"
        for opt in -O0 -O2; do
            for model in supported OFFLINE_MODEL_DBM OFFLINE_MODEL_NO_CACHE; do
                model_flags=()
                if [[ $model != supported ]]; then model_flags=(-D"$model"); fi
                gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror "${model_flags[@]}" \
                    test/offline-pcap-contract.c -o "$work/offline-contract"
                case $model in
                    supported) summary_profile=offline-supported ;;
                    OFFLINE_MODEL_DBM) summary_profile=offline-dbm ;;
                    OFFLINE_MODEL_NO_CACHE) summary_profile=offline-no-cache ;;
                esac
                summary_begin "${opt#-}/$summary_profile"
                "$work/offline-contract"
                summary_end "${opt#-}/$summary_profile"
            done
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DOFFLINE_MODEL_COMMAND \
                test/offline-pcap-contract.c server/cmd_cycle.c common/strlcpy.c \
                -o "$work/offline-command"
            summary_begin "${opt#-}/offline-command"
            "$work/offline-command"
            summary_end "${opt#-}/offline-command"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DOFFLINE_MODEL_CACHE \
                test/offline-pcap-contract.c server/replay_cache.c common/fko_util.c \
                common/strlcpy.c common/strlcat.c "${dc_sources[@]}" \
                lib/.libs/libfko.a -o "$work/offline-cache"
            summary_begin "${opt#-}/offline-cache"
            "$work/offline-cache" "$work/offline-cache-$opt"
            summary_end "${opt#-}/offline-cache"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/capture-maintenance-contract.c server/capture_maintenance.c -o "$work/maintenance-contract"
            summary_begin "${opt#-}/maintenance-contract"
            "$work/maintenance-contract" > "$work/maint-common-results"
            cat "$work/maint-common-results"
            summary_end "${opt#-}/maintenance-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/tcp-child-stop.c server/{tcp_server,sig_handler,utils,readiness}.c \
                "-Wl,--wrap=waitpid,--wrap=kill,--wrap=clock_gettime,--wrap=nanosleep,--wrap=exit,--wrap=fork,--wrap=socket,--wrap=usleep" \
                "${libs[@]}" -o "$work/tcp-child-stop"
            summary_begin "${opt#-}/tcp-child-stop"
            "$work/tcp-child-stop"
            summary_end "${opt#-}/tcp-child-stop"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/tcp-child-isolation.c server/sig_handler.c server/readiness.c \
                "-Wl,--wrap=fork,--wrap=getpid,--wrap=getppid,--wrap=sigprocmask,--wrap=sigaction,--wrap=close,--wrap=open,--wrap=fcntl,--wrap=socket,--wrap=setsockopt,--wrap=bind,--wrap=listen,--wrap=select,--wrap=accept,--wrap=shutdown,--wrap=usleep,--wrap=waitpid,--wrap=_exit,--wrap=closelog" \
                "${libs[@]}" -o "$work/tcp-child-isolation"
            summary_begin "${opt#-}/tcp-child-isolation"
            "$work/tcp-child-isolation"
            summary_end "${opt#-}/tcp-child-isolation"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/pid-fd-contract.c server/readiness.c -o "$work/pid-fd-contract"
            summary_begin "${opt#-}/pid-fd-contract"
            "$work/pid-fd-contract"
            summary_end "${opt#-}/pid-fd-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/cli-mode-contract.c -o "$work/cli-mode-contract"
            summary_begin "${opt#-}/cli-mode-contract"
            "$work/cli-mode-contract" > "$work/pcap-init-cli-results"
            cat "$work/pcap-init-cli-results"
            summary_end "${opt#-}/cli-mode-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DRST_TEST_CLI \
                test/restart-contract.c server/readiness.c -o "$work/restart-cli"
            summary_begin "${opt#-}/restart-cli"
            "$work/restart-cli"
            summary_end "${opt#-}/restart-cli"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/restart-contract.c server/readiness.c -o "$work/restart-report"
            summary_begin "${opt#-}/restart-report"
            "$work/restart-report"
            summary_end "${opt#-}/restart-report"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/capture-backend-contract.c server/readiness.c -o "$work/capture-contract"
            summary_begin "${opt#-}/capture-contract"
            "$work/capture-contract"
            summary_end "${opt#-}/capture-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DCAP_TEST_UDP \
                test/capture-backend-contract.c common/strlcpy.c server/readiness.c server/capture_maintenance.c \
                "-Wl,--wrap=socket,--wrap=fcntl,--wrap=bind,--wrap=close,--wrap=ppoll,--wrap=recvfrom" \
                -o "$work/capture-udp-contract"
            summary_begin "${opt#-}/capture-udp-contract"
            "$work/capture-udp-contract"
            summary_end "${opt#-}/capture-udp-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/udp-receive-contract.c \
                "-Wl,--wrap=socket,--wrap=fcntl,--wrap=bind,--wrap=close,--wrap=ppoll,--wrap=recvfrom,--wrap=inet_ntop" \
                -o "$work/udp-receive-contract"
            summary_begin "${opt#-}/udp-receive-contract"
            "$work/udp-receive-contract" > "$work/maint-udp-results"
            cat "$work/maint-udp-results"
            summary_end "${opt#-}/udp-receive-contract"
            gcc "-Itest/nfq-model" "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/nfq-event-contract.c \
                "-Wl,--wrap=recv,--wrap=fcntl,--wrap=usleep" \
                -o "$work/nfq-event-contract"
            summary_begin "${opt#-}/nfq-event-contract"
            "$work/nfq-event-contract" > "$work/nfq-event-results"
            cat "$work/nfq-event-results"
            summary_end "${opt#-}/nfq-event-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DNFQ_CFG_MODEL_ENABLED \
                test/nfq-config-contract.c common/fko_util.c common/strlcpy.c common/strlcat.c \
                lib/.libs/libfko.a "${libs[@]}" -o "$work/nfq-config-contract"
            summary_begin "${opt#-}/nfq-config-contract"
            "$work/nfq-config-contract" > "$work/nfq-config-results"
            cat "$work/nfq-config-results"
            summary_end "${opt#-}/nfq-config-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DNFQ_CFG_MODEL_ENABLED \
                test/capture-backend-contract.c server/readiness.c -o "$work/capture-nfq-contract"
            summary_begin "${opt#-}/capture-nfq-contract"
            "$work/capture-nfq-contract" > "$work/capture-nfq-results"
            cat "$work/capture-nfq-results"
            summary_end "${opt#-}/capture-nfq-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DNFQ_CFG_MODEL_DISABLED \
                test/nfq-config-contract.c -o "$work/nfq-config-disabled"
            summary_begin "${opt#-}/nfq-config-disabled"
            "$work/nfq-config-disabled" > "$work/nfq-disabled-results"
            cat "$work/nfq-disabled-results"
            summary_end "${opt#-}/nfq-config-disabled"
            summary_begin "${opt#-}/nfq-composite"
            grep -Fxq 'PASS NFQ-CFG-NORMALIZE-EQUIVALENT' "$work/nfq-config-results"
            grep -Fxq 'PASS NFQ-CFG-RELOAD-EQUIVALENT' "$work/capture-nfq-results"
            grep -Fxq 'PASS NFQ-CFG-RELOAD-DELAY' "$work/capture-nfq-results"
            printf 'PASS NFQ-CFG-T20\n'
            grep -Fxq 'PASS NFQ-CFG-T01' "$work/nfq-config-results"
            grep -Fxq 'PASS NFQ-CFG-DISABLED-BUILD' "$work/nfq-disabled-results"
            printf 'PASS NFQ-CFG-T24\n'
            # Every approved numeric contract must be reported exactly once.
            {
                grep -hE '^PASS NFQ-CFG-T[0-9][0-9]$' \
                    "$work/nfq-event-results" "$work/nfq-config-results" "$work/capture-nfq-results"
                printf 'PASS NFQ-CFG-T20\nPASS NFQ-CFG-T24\n'
            } | sort > "$work/nfq-cfg-actual"
            for ((n=1; n<=24; ++n)); do printf 'PASS NFQ-CFG-T%02d\n' "$n"; done \
                > "$work/nfq-cfg-expected"
            cmp "$work/nfq-cfg-expected" "$work/nfq-cfg-actual"
            summary_end "${opt#-}/nfq-composite"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/pcap-termination-contract.c -Wl,--wrap=usleep -o "$work/pcap-termination-contract"
            summary_begin "${opt#-}/pcap-termination-contract"
            "$work/pcap-termination-contract" > "$work/maint-pcap-results"
            cat "$work/maint-pcap-results"
            summary_end "${opt#-}/pcap-termination-contract"
            # Require each initialization contract exactly once.
            grep -hE '^PASS PCAP-INIT-T[0-9][0-9]$' \
                "$work/pcap-init-cli-results" "$work/maint-pcap-results" |
                sort > "$work/pcap-init-actual"
            for ((n=1; n<=24; ++n)); do printf 'PASS PCAP-INIT-T%02d\n' "$n"; done \
                > "$work/pcap-init-expected"
            cmp "$work/pcap-init-expected" "$work/pcap-init-actual"
            summary_begin "${opt#-}/maintenance-composite"
            grep -Fxq 'PASS MAINT-PARITY-PCAP' "$work/maint-pcap-results"
            grep -Fxq 'PASS MAINT-PARITY-UDP' "$work/maint-udp-results"
            grep -Fxq 'PASS MAINT-PARITY-NFQ' "$work/nfq-event-results"
            printf 'PASS MAINT-T28\n'
            {
                grep -hE '^PASS MAINT-T[0-9][0-9]$' "$work/maint-common-results" \
                    "$work/maint-udp-results" "$work/nfq-event-results" "$work/maint-pcap-results"
                printf 'PASS MAINT-T28\n'
            } | sort > "$work/maint-actual"
            { for ((n=1; n<=26; ++n)); do printf 'PASS MAINT-T%02d\n' "$n"; done
              printf 'PASS MAINT-T28\n'; } > "$work/maint-expected"
            cmp "$work/maint-expected" "$work/maint-actual"
            summary_end "${opt#-}/maintenance-composite"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror -DPCAP_TEST_NATIVE_EOF \
                test/pcap-termination-contract.c -Wl,--wrap=usleep -lpcap -o "$work/pcap-native-eof"
            summary_begin "${opt#-}/pcap-native-eof"
            "$work/pcap-native-eof" "$work/empty-$opt.pcap"
            summary_end "${opt#-}/pcap-native-eof"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/readiness-contract.c server/readiness.c -o "$work/readiness-contract"
            summary_begin "${opt#-}/readiness-contract"
            "$work/readiness-contract"
            summary_end "${opt#-}/readiness-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/key-output-contract.c -o "$work/key-output-contract"
            summary_begin "${opt#-}/key-output-contract"
            "$work/key-output-contract"
            summary_end "${opt#-}/key-output-contract"
            gcc "${flags[@]}" "$opt" -Iclient -Wall -Wextra -Werror \
                test/client-key-output-contract.c common/strlcat.c \
                -o "$work/client-key-output-contract"
            summary_begin "${opt#-}/client-key-output-contract"
            "$work/client-key-output-contract"
            summary_end "${opt#-}/client-key-output-contract"
            gcc "${flags[@]}" "$opt" -Iclient -Wall -Wextra -Werror \
                test/client-rc-save-contract.c client/utils.c common/fko_util.c \
                common/strlcpy.c common/strlcat.c -o "$work/client-rc-save-contract"
            summary_begin "${opt#-}/client-rc-save-contract"
            "$work/client-rc-save-contract"
            summary_end "${opt#-}/client-rc-save-contract"
            gcc "${flags[@]}" "$opt" -Wall -Wextra -Werror \
                test/key-destination-contract.c -o "$work/key-destination-contract"
            summary_begin "${opt#-}/key-destination-contract"
            "$work/key-destination-contract"
            summary_end "${opt#-}/key-destination-contract"
        done
        gcc "${flags[@]}" -Wall -Wextra -Werror test/replay-wire.c \
            server/replay_cache_policy.c "-Wl,--wrap=time" "-Wl,--start-group" \
            lib/.libs/libfko.a common/libfko_util.a "-Wl,--end-group" \
            "${libs[@]}" -o "$work/wire"
        "$work/wire"
        cd "$work"
        printf '%s\n' 'ybbYzHw4QMLd3rAlifxSAIedifnchUyuU0NW02hC6Zs 17 127.0.0.1 37246 127.0.0.1 62201 2147483648' >cache
        printf 'DIGEST_FILE %s/cache;\n' "$work" >local.conf
        cp cache reference
        validate >diagnosis 2>&1
        grep -Fx 'Digest cache parsed, exiting.' diagnosis >/dev/null
        printf '%s\n' '[PASS] Valid digest cache accepted'
        expect_failure --rotate-digest-cache
        [[ ! -e cache.lock && ! -e cache-old ]]
        cmp reference cache
        printf 'invalid-private-marker\n' >>cache
        cp cache invalid
        expect_failure
        grep -Fx 'Incomplete or invalid digest file entry at line 2' diagnosis >/dev/null
        if grep -F 'invalid-private-marker' diagnosis >/dev/null; then exit 1; fi
        cmp invalid cache
        printf '%s\n' '[EXPECTED] Incomplete or invalid digest file entry at line 2' \
            '[PASS] Malformed digest cache rejected without modification'
        mv cache broken
        expect_failure
        [[ ! -e cache && ! -e cache.lock ]]
        mv reference cache
        printf 'ENABLE_DIGEST_PERSISTENCE N;\n' >>local.conf
        expect_failure
        printf '%s\n' '[PASS] daemon CLI, exit codes, redaction and no diagnostic writes'
        summary_begin "O1/reload"
        ./reload "$work/cache" >reload.log 2>&1 || { tail -30 reload.log; exit 1; }
        grep -Fx '[PASS] F01 retained iptables counters and deadlines, rejected changed chain' reload.log
        grep -Fx '[PASS] PID lock retained across 100 signal-driven config resets' reload.log
        grep -Fx '[PASS] 100 config reloads with attempted path and policy changes' reload.log
        grep -Fx 'PASS MAINT-T27' reload.log
        summary_end "O1/reload"
        if [[ -n $libdir ]]; then
            printf '%s\n' 'PASS B5-03.5 packaged CLI and replay lifecycle'
        fi
    )
fi
if [[ $suite != lifecycle ]]; then
    gcc "${flags[@]}" -Wall -Wextra -Werror test/replay-v2.c \
        server/replay_cache_policy.c server/replay_cache_v2.c \
        lib/.libs/libfko.a -o "$work/replay-v2"
    "$work/replay-v2"
    mkdir "$work/compact"
    gcc "${flags[@]}" -Wall -Wextra -Werror test/replay-compact.c \
        server/replay_cache_{policy,v2,file}.c lib/.libs/libfko.a \
        "-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=write,--wrap=read" \
        "-Wl,--wrap=fsync,--wrap=close,--wrap=renameat" -o "$work/replay-compact"
    "$work/replay-compact" "$work/compact"
    gcc "${flags[@]}" -Wall -Wextra -Werror test/replay-runtime.c \
        server/replay_cache.c "${dc_sources[@]}" common/fko_util.c \
        lib/.libs/libfko.a "-Wl,--wrap=time,--wrap=adjtimex,--wrap=clock_gettime" \
        -o "$work/replay-runtime"
    "$work/replay-runtime" "$work/legacy" "$work/bound"
    cp test/cache-v2/mixed.dc2 "$work/snapshot"
    cp test/cache-v2/bound.dc2 "$work/expected"
    cp test/cache-v2/bad-address.dc2 "$work/bad-address"
    cd "$work"
    printf 'DIGEST_FILE %s/v2sample;\n' "$work" >local.conf
    cp snapshot v2sample
    expect_failure
    grep -Fx 'Incomplete or invalid digest file entry at line 1' diagnosis >/dev/null
    cmp snapshot v2sample
    [[ ! -e v2sample.lock && ! -e v2sample-old ]]
    printf '%s\n' 'PASS B5-04.1 DC2 codec, retention and v1 refusal'
    printf '%s\n' 'SOURCE ANY' 'REQUIRE_SOURCE_ADDRESS Y' \
        'KEY abcdefghijklmnopqrstuvwx' 'HMAC_KEY 12345678901234567890' >access.conf
    cp legacy original
    printf 'DIGEST_FILE %s/legacy;\n' "$work" >local.conf
    migrate() {
        LD_LIBRARY_PATH="$libdir" "$daemon" -c "$work/local.conf" -a "$work/access.conf" \
            --migrate-digest-cache "$work/converted"
    }
    migrate >diagnosis 2>&1 || { echo 'DC2 CLI migration failed'; exit 1; }
    grep -Fx 'DC2 migration verified, legacy records pinned' diagnosis
    cmp expected converted
    cp converted saved
    if migrate >diagnosis 2>&1; then exit 1; fi
    cmp original legacy
    cmp converted saved
    printf 'ENABLE_UDP_SERVER N;\nDIGEST_FILE %s/converted;\nDIGEST_CACHE_FORMAT v2;\nENABLE_DIGEST_EXPIRATION Y;\n' "$work" >local.conf
    validate >diagnosis 2>&1
    grep -Fx 'Digest cache parsed, exiting.' diagnosis
    if validate --rotate-digest-cache >diagnosis 2>&1; then exit 1; fi
    cmp saved converted
    [[ ! -e converted.lock && ! -e converted-old ]]
    # Isolated negative cases. The CLI must preserve the exact input.
    check_bad() {
        cp converted rejected
        expect_failure
        grep -F "DC2 stage=validate error=$1 line=$2" diagnosis >/dev/null
        if grep -E 'ybbYzHw4|127\.0\.0\.1|192\.0\.2|private-marker|[a-f0-9]{64}' diagnosis >/dev/null; then
            exit 1
        fi
        cmp rejected converted
        [[ ! -e converted.lock && ! -e converted-old ]]
    }
    mv converted missing
    expect_failure
    grep -F 'DC2 stage=validate error=open line=0' diagnosis >/dev/null
    [[ ! -e converted && ! -e converted.lock ]]
    mv missing converted
    (
        flock -xn 9
        check_bad busy 0
    ) 9<converted
    printf '%s\n' '[PASS] F04 missing and busy diagnostic snapshots'
    cp bad-address converted
    check_bad record 2
    cp snapshot converted
    check_bad unbound 1
    sed '2s/.$/x/' saved >converted
    check_bad checksum 2
    head -c -1 saved >converted
    check_bad incomplete 2
    cp saved converted
    printf 'private-marker\0\n' >>converted
    check_bad nul 3
    cp saved converted
    printf '%s\n' '[PASS] DC2 bound fixture, CLI diagnostics and redaction'
    export_history() {
        LD_LIBRARY_PATH="$libdir" "$daemon" -c "$work/local.conf" -a "$work/access.conf" \
            --export-digest-cache-v1 "$work/rollback"
    }
    export_history >diagnosis 2>&1
    grep -Fx 'DC2 export verified, v1 history complete' diagnosis
    if export_history >diagnosis 2>&1; then exit 1; fi
    cmp saved converted
    tail -n +2 rollback >rows
    cmp original rows
    printf 'DIGEST_FILE %s/rollback;\n' "$work" >local.conf
    validate >diagnosis 2>&1
    printf '%s\n' 'PASS B5-05.2 DC2 deployment and rollback checks'
    printf '%s\n' 'PASS B5-04.3 DC2 migration, profile, clock and idle GC'
fi
