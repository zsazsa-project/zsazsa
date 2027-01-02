#!/bin/bash
# Proxies /<path> to zsazsa in MISP's nginx, so the browser sends MISP's session
# cookie to zsazsa too. Usage: zsazsa-nginx.sh [path [host:port]], by default
# "zsazsa zsazsa:5000". A second zsazsa gets a path and a host of its own.
# Running it twice changes nothing.
#
# Two layouts of misp-docker:
#  - nginx inside misp-core (older): the rule goes into /etc/nginx/includes/misp,
#    which misp-core keeps, and misp-core runs this script on every start through
#    customize_misp.sh.
#  - nginx in its own container, misp-nginx (current): its configuration is
#    rendered at every start, and the include files are written then, so the rule
#    is added to conditional-headers.conf, which the server block includes. The
#    container is read-only: Compose mounts this script under /docker-entrypoint.d,
#    from where it runs on every start, as nginx's own user.
set -euo pipefail

NAME=${1:-zsazsa}
UPSTREAM=${2:-zsazsa:5000}
[[ "$NAME" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { echo "Not a usable path: $NAME" >&2; exit 2; }
[[ "$UPSTREAM" =~ ^[A-Za-z0-9._-]+:[0-9]+$ ]] || { echo "Not host:port: $UPSTREAM" >&2; exit 2; }

# misp-nginx always sets NGINX_INCLUDE_DIR (its Dockerfile, misp-docker nginx/Dockerfile),
# so that decides the layout; misp-core's include file is only the fallback.
CORE_INCLUDE=${ZSAZSA_CORE_INCLUDE:-/etc/nginx/includes/misp}  # the tests point it elsewhere
if [[ -n "${NGINX_INCLUDE_DIR:-}" ]]; then
    INCLUDE=$NGINX_INCLUDE_DIR/conditional-headers.conf
elif [[ -n "${ZSAZSA_NGINX_AT_START:-}" ]]; then
    echo "NGINX_INCLUDE_DIR is not set: this is not misp-docker's misp-nginx, and the rule was not added." >&2
    exit 1
elif [[ -f "$CORE_INCLUDE" ]]; then
    INCLUDE=$CORE_INCLUDE
else
    echo "Neither misp-nginx's nor misp-core's nginx configuration is here." >&2
    exit 1
fi

if ! grep -q "location ^~ /$NAME/ " "$INCLUDE" 2> /dev/null; then
    BACKUP=$(mktemp)
    trap 'rm -f "$BACKUP"' EXIT
    cp "$INCLUDE" "$BACKUP" 2> /dev/null || : > "$BACKUP"
    cat >> "$INCLUDE" <<EOT

# zsazsa CTI application
location = /$NAME { return 301 /$NAME/; }
location ^~ /$NAME/ {
    # Looked up per request, so MISP still starts while zsazsa is down.
    resolver 127.0.0.11 valid=30s;
    set \$zsazsa http://$UPSTREAM;
    rewrite ^/$NAME/(.*)\$ /\$1 break;
    proxy_pass \$zsazsa;
    proxy_set_header Host \$http_host;
    proxy_set_header X-Forwarded-Prefix /$NAME;
    proxy_set_header X-Forwarded-Proto \$scheme;
    proxy_read_timeout 300s;
}
EOT
    # At start, nginx has not rendered its configuration yet and loads the rule itself.
    if [[ -z "${ZSAZSA_NGINX_AT_START:-}" ]] && ! nginx -t -q; then
        # A rule nginx rejects must not stay, or the next start fails on it.
        cat "$BACKUP" > "$INCLUDE"
        echo "nginx rejected the rule for /$NAME; it was removed again." >&2
        exit 1
    fi
fi

[[ -z "${ZSAZSA_NGINX_AT_START:-}" ]] || exit 0
nginx -s reload
