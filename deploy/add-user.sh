#!/usr/bin/env bash
# Hash a password locally. No password in process arguments, environment or command history.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
user=${1:-}
if [[ ! "$user" =~ ^[a-z][a-z0-9_-]{0,31}$ ]]; then
  echo 'Usage: bash deploy/add-user.sh alice (1–32 lowercase letters, numbers, _ or -, starting with a letter)' >&2
  exit 1
fi
if [[ -f users ]] && grep -Eq "^$user[[:space:]]" users; then
  echo 'This account already exists.' >&2
  exit 1
fi
read -r -s -p 'New password: ' password
echo
read -r -s -p 'Repeat password: ' repeat
echo
if [[ "$password" != "$repeat" || -z "$password" ]] || (( $(printf '%s' "$password" | wc -c) > 72 )); then
  echo 'Passwords must match, be non-empty and fit within 72 bytes.' >&2
  exit 1
fi
hash=$(printf '%s' "$password" | docker run --rm -i caddy:2-alpine caddy hash-password)
[[ "$hash" == '$2'* ]] || exit 1
printf '%s %s\n' "$user" "$hash" >> users
echo "Account $user added. Start or recreate the gateway to apply changes."
