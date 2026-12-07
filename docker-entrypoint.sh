#!/bin/sh
set -e

# The container starts as root only to make the bind-mounted data directory writable,
# then drops to an unprivileged user for the actual application process.
if [ "$(id -u)" = "0" ]; then
    PUID="${PUID:-1000}"
    PGID="${PGID:-1000}"

    if [ "$(id -g hubrise)" != "$PGID" ]; then
        groupmod -o -g "$PGID" hubrise
    fi
    if [ "$(id -u hubrise)" != "$PUID" ]; then
        usermod -o -u "$PUID" hubrise
    fi

    mkdir -p /app/data
    chown -R "$PUID:$PGID" /app/data 2>/dev/null || true

    exec gosu hubrise "$@"
fi

exec "$@"
