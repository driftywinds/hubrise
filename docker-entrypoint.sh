#!/bin/sh
set -e

# The container starts as root only to make the bind-mounted data directory writable,
# then drops to an unprivileged user for the actual application process.
if [ "$(id -u)" = "0" ]; then
    PUID="${PUID:-1000}"
    PGID="${PGID:-1000}"

    case "$PUID" in
        ''|*[!0-9]*) echo "PUID must be a positive integer" >&2; exit 1 ;;
    esac
    case "$PGID" in
        ''|*[!0-9]*) echo "PGID must be a positive integer" >&2; exit 1 ;;
    esac
    if [ "$PUID" -eq 0 ] || [ "$PGID" -eq 0 ]; then
        echo "Refusing to run Hubrise as root; set PUID/PGID to an unprivileged user" >&2
        exit 1
    fi

    if [ "$(id -g hubrise)" != "$PGID" ]; then
        groupmod -o -g "$PGID" hubrise
    fi
    if [ "$(id -u hubrise)" != "$PUID" ]; then
        usermod -o -u "$PUID" hubrise
    fi

    mkdir -p /app/data
    if ! chown -R "$PUID:$PGID" /app/data; then
        echo "Could not change ownership of /app/data to $PUID:$PGID; check the bind mount permissions" >&2
        exit 1
    fi

    exec gosu hubrise "$@"
fi

exec "$@"
