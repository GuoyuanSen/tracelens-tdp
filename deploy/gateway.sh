#!/bin/sh
set -eu
# Only account names enter the scheduler volume. Password hashes stay inside the gateway.
awk '$1 ~ /^[a-z][a-z0-9_-]*$/ && length($1) <= 32 && NF == 2 {print $1}' /etc/caddy/users > /roster/next
chmod 644 /roster/next
mv /roster/next /roster/active
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
