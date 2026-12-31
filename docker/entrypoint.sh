#!/bin/sh
# Entrypoint of every zsazsa container: copies the files a release adds into
# the volumes, never over one already there, and creates a missing config.
set -eu

for dir in config data zsazsaprompts; do
    cp -rn "/opt/zsazsa/$dir/." "/app/$dir/"
done

# An upgrade without setup.sh can leave the new bind mount owned by root.
# A missing example must not prevent an existing installation from starting.
if ! cp -rn /opt/zsazsa/zsazsatemplates/. /app/zsazsatemplates/; then
    echo "Could not install starter templates. Check permissions on docker/volumes/templates (uid 1000)." >&2
fi

python docker/configure.py

exec "$@"
