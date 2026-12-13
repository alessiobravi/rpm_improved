#!/bin/sh
# Applies what the panel asked for.
#
# cscli only runs in this container, and CrowdSec has no API for
# enrolling the console or installing a collection -- so the panel
# cannot do either over the LAPI. It writes what it wants to a file on
# a shared volume instead and this watches for it, which is the same
# arrangement the WAF policy already uses.
#
# Without the volume, this exits and the container keeps using its
# COLLECTIONS variable, so an installation that has not added it is
# unchanged.
set -u

DIR="${RPM_CROWDSEC_CTL_DIR:-/ext/crowdsec}"
[ -d "$DIR" ] || exit 0

STATE="$DIR/state.json"
# In-memory: only avoids redundant work, harmless to lose on restart.
SEEN=""

write_state() {
    # Reported back so the panel shows what happened rather than what
    # was asked for. Written atomically: the panel may read at any time.
    cat > "$DIR/.state.tmp" <<EOF
{
  "enrolled_at": "${1}",
  "applied_at": "${2}",
  "last_error": "${3}",
  "quick_url": "${4:-}",
  "quick_expires_at": "${5:-}",
  "console_enrolled": "${6:-}"
}
EOF
    mv "$DIR/.state.tmp" "$STATE"
}

# Two separate concerns, and the first version conflated them.
#
#   Applying what the panel asked for happens when desired.json
#   changes, and not otherwise.
#
#   Watching for the console to accept an enrollment has to happen
#   while NOTHING is changing -- the operator is in a browser tab, and
#   nothing here is told when they click. The first version put that
#   check below the "has desired.json changed" guard, so it ran only
#   when the operator touched something and never during the wait it
#   was written for. The enrollment went through, the engine was never
#   told, and the restart never happened.
# Whether this engine is enrolled survives a restart, because the
# answer does. The first version kept it in a shell variable alongside
# "is an enrollment outstanding", so a restart forgot both: the engine
# was enrolled, the panel was told it was not, and nothing ever looked
# again because nothing was pending any more.
ENROLLED_MARK="$DIR/.enrolled-confirmed"
enrolled_at=""
[ -f "$ENROLLED_MARK" ] && enrolled_at=$(cat "$ENROLLED_MARK" 2>/dev/null)
quick_url=""
SEEN=""
LASTCHECK=0      # epoch seconds of the last Central API call
LASTHUB=0        # epoch seconds of the last hub listing

while :; do
    sleep 5
    [ -f "$DIR/desired.json" ] || continue
    now=$(date -u +%s)

    # Everything the pass may report, initialised before anything can
    # report it. write_state is reachable from the exemption block
    # long before the enrollment check runs, and `set -u` turns an
    # unset variable there into a dead watcher.
    enrolled=""
    [ -n "$enrolled_at" ] && enrolled="yes"
    key=$(sed -n 's/.*"enroll_key": *"\([^"]*\)".*/\1/p' "$DIR/desired.json")
    name=$(sed -n 's/.*"enroll_name": *"\([^"]*\)".*/\1/p' "$DIR/desired.json")
    [ -n "$name" ] || name=rpm-improved
    err=""

    # ---------------------------------------------------------------
    # Applying: only when the panel has asked for something new.
    # ---------------------------------------------------------------
    stamp=$(sed -n 's/.*"written_at": *"\([^"]*\)".*/\1/p' "$DIR/desired.json")
    if [ "$stamp" != "$SEEN" ]; then
        SEEN="$stamp"

        quick=$(sed -n 's/.*"quick_requested": *"\([^"]*\)".*/\1/p' "$DIR/desired.json")
        if [ -n "$quick" ] && [ "$quick" != "$(cat "$DIR/.quick-seen" 2>/dev/null)" ]; then
            printf '%s' "$quick" > "$DIR/.quick-seen"
            out=$(cscli console enroll --quick --name "$name" 2>&1)
            quick_url=$(echo "$out" | sed -n 's|.*\(https://app\.crowdsec\.net/quick-enroll?token=[A-Za-z0-9-]*\).*|\1|p' | head -1)
            if [ -n "$quick_url" ]; then
                echo "rpm-crowdsec: quick enrollment link issued"
            else
                err=$(echo "$out" | tail -1 | tr -d '"' | cut -c1-200)
                echo "rpm-crowdsec: quick enrollment failed: $err" >&2
            fi
        fi

        # A key the operator pasted. Enrolled once per distinct key:
        # re-enrolling an enrolled machine is an error, not a no-op.
        if [ -n "$key" ]; then
            fp=$(printf '%s' "$key" | md5sum | cut -c1-16)
            if [ ! -f "$DIR/.enrolled-$fp" ]; then
                if out=$(cscli console enroll --name "$name" "$key" 2>&1); then
                    : > "$DIR/.enrolled-$fp"
                    echo "rpm-crowdsec: enrolled in the console as '$name'"
                else
                    err=$(echo "$out" | tail -1 | tr -d '"' | cut -c1-200)
                    echo "rpm-crowdsec: console enrollment failed: $err" >&2
                fi
            fi
        fi

        # Collections. Installed, never removed: taking one away
        # silently would turn protection off, and that should be a
        # deliberate act, not a side effect of editing a list.
        wanted=$(sed -n '/"collections"/,/\]/p' "$DIR/desired.json" \
                 | sed -n 's/.*"\([a-zA-Z0-9_.-]*\/[a-zA-Z0-9_.-]*\)".*/\1/p')
        for c in $wanted; do
            cscli collections install "$c" >/dev/null 2>&1 \
                || err="${err:+$err; }could not install $c"
        done
        cscli hub update >/dev/null 2>&1 || true
        LASTHUB=0        # force a fresh listing after installing

        # AppSec exemptions, written and VALIDATED before they are
        # allowed anywhere near the running engine.
        #
        # The bouncer at the edge may be configured to refuse
        # everything when CrowdSec is unavailable, so a config that
        # will not load is an outage, not an inconvenience. The
        # incident this came from validated by hand in a throwaway
        # engine for exactly that reason. Here it is the same check,
        # every time, without anybody remembering.
        #
        # A local file, never an edit to the hub's crs.yaml: those are
        # symlinks into /etc/crowdsec/hub, editing one marks it
        # tainted, and a later hub upgrade can revert it in silence.
        crs=$(sed -n 's/.*"crs_config_b64": *"\([A-Za-z0-9+/=]*\)".*/\1/p' "$DIR/desired.json")
        LIVE=/etc/crowdsec/appsec-configs/rpm-crs.yaml
        ACQ=/etc/crowdsec/acquis.d/appsec.yaml
        # Nothing to do until the engine's own config tree exists; the
        # watcher starts alongside the entrypoint, not after it.
        if [ -n "$crs" ] && [ -d /etc/crowdsec/appsec-configs ]; then
            # Base64, so nothing here has to understand YAML quoting,
            # JSON escaping or shell expansion. The first version used
            # a JSON string and printf '%b', and Go's \u0026 for &
            # arrived as four literal characters that CrowdSec would
            # not compile.
            printf '%s' "$crs" | base64 -d > "$DIR/.rpm-crs.yaml" 2>/dev/null || {
                err="${err:+$err; }appsec exemption config was unreadable"
                rm -f "$DIR/.rpm-crs.yaml"
            }

            # Validate against a COPY of the live tree, so a bad config
            # never touches the engine that is serving.
            rm -rf /tmp/crsval 2>/dev/null
            mkdir -p /tmp/crsval
            cp -r /etc/crowdsec/. /tmp/crsval/ 2>/dev/null
            cp "$DIR/.rpm-crs.yaml" /tmp/crsval/appsec-configs/rpm-crs.yaml
            if [ -f "$ACQ" ]; then
                sed 's#- crowdsecurity/crs#- rpm/crs#' "$ACQ" > /tmp/crsval/acquis.d/appsec.yaml
            fi
            sed -i \
                -e "s#^\( *config_dir: *\).*#\1/tmp/crsval/#" \
                -e "s#^\( *hub_dir: *\).*#\1/tmp/crsval/hub/#" \
                -e "s#^\( *acquisition_path: *\).*#\1/tmp/crsval/acquis.yaml#" \
                -e "s#^\( *acquisition_dir: *\).*#\1/tmp/crsval/acquis.d#" \
                /tmp/crsval/config.yaml 2>/dev/null

            if crowdsec -c /tmp/crsval/config.yaml -t >/dev/null 2>&1; then
                sum=$(md5sum < "$DIR/.rpm-crs.yaml" | cut -d" " -f1)
                # Keep the live file correct whatever else touched it.
                cmp -s "$DIR/.rpm-crs.yaml" "$LIVE" 2>/dev/null || \
                    cp "$DIR/.rpm-crs.yaml" "$LIVE"
                if [ -f "$ACQ" ] && ! grep -q "rpm/crs" "$ACQ"; then
                    sed -i 's#- crowdsecurity/crs#- rpm/crs#' "$ACQ"
                fi
                # Restart only when the content itself is new.
                if [ "$sum" != "$(cat "$DIR/.crs-applied" 2>/dev/null)" ]; then
                    printf '%s' "$sum" > "$DIR/.crs-applied"
                    echo "rpm-crowdsec: appsec exemptions applied; restarting"
                    write_state "$enrolled_at" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "" "$quick_url" "" "$enrolled"
                    kill 1
                    exit 0
                fi
            else
                err="${err:+$err; }appsec exemptions did not validate and were NOT applied"
                echo "rpm-crowdsec: $err" >&2
            fi
            rm -rf /tmp/crsval 2>/dev/null
        fi

        # A restart the operator asked for. Recorded BEFORE acting:
        # killing PID 1 ends this script, so nothing after runs, and a
        # marker written only in memory would be lost on the way back
        # and restart us again, forever.
        restart_req=$(sed -n 's/.*"restart_requested": *"\([^"]*\)".*/\1/p' "$DIR/desired.json")
        if [ -n "$restart_req" ] && [ "$restart_req" != "$(cat "$DIR/.restart-seen" 2>/dev/null)" ]; then
            printf '%s' "$restart_req" > "$DIR/.restart-seen"
            write_state "$enrolled_at" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "" "$quick_url" "" ""
            echo "rpm-crowdsec: restart requested from the panel"
            kill 1
            exit 0
        fi
    fi

    # ---------------------------------------------------------------
    # The hub listing. Local to the hub, no Central API, but still a
    # network call, so every ten minutes rather than every five
    # seconds.
    # ---------------------------------------------------------------
    if [ $((now - LASTHUB)) -ge 600 ]; then
        LASTHUB=$now
        if cscli collections list -a -o json > "$DIR/.collections.tmp" 2>/dev/null; then
            mv "$DIR/.collections.tmp" "$DIR/collections.json"
        else
            rm -f "$DIR/.collections.tmp" 2>/dev/null || true
        fi
    fi

    # ---------------------------------------------------------------
    # Watching for the console to accept. Runs on EVERY pass, which is
    # the whole point -- the operator is in a browser and nothing here
    # hears the click.
    #
    # cscli console status authenticates to the Central API, and
    # calling it on a short timer is exactly how an engine earns a 403
    # from CrowdSec's rate limiter. So: only while an enrollment is
    # actually outstanding, at most once a minute, and never again
    # once it has been seen.
    # ---------------------------------------------------------------
    if [ -n "$key" ] || [ -n "$quick_url" ]; then
        every=60        # something is outstanding: look promptly
    else
        every=600       # otherwise just converge, slowly
    fi
    if [ -z "$enrolled_at" ] && [ $((now - LASTCHECK)) -ge $every ]; then
        LASTCHECK=$now
        if cscli console status 2>/dev/null | grep -qiE "Enrolled.*(yes|✅)"; then
            enrolled="yes"
            enrolled_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
            printf '%s' "$enrolled_at" > "$ENROLLED_MARK"
            quick_url=""
            echo "rpm-crowdsec: enrollment accepted"

            # CrowdSec reads its console credentials at start, so being
            # accepted in a browser changes nothing until it restarts.
            # No docker socket here and none wanted: PID 1 is crowdsec
            # itself, ending it stops the container, and the restart
            # policy brings it back enrolled.
            if [ ! -f "$DIR/.restarted-after-enroll" ]; then
                : > "$DIR/.restarted-after-enroll"
                write_state "$enrolled_at" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "" "" "" "yes"
                echo "rpm-crowdsec: restarting to pick it up"
                kill 1
                exit 0
            fi
        fi
    fi
    [ -n "$enrolled_at" ] && enrolled="yes"

    write_state "$enrolled_at" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$err" \
                "$quick_url" "" "$enrolled"
done
