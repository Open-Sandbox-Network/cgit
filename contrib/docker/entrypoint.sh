#!/bin/sh
set -eu

port=${PORT:-8080}
github_org=${CGIT_GITHUB_ORG:-Open-Sandbox-Network}
mirror_interval_seconds=${CGIT_MIRROR_INTERVAL_SECONDS:-600}
data_dir=${CGIT_DATA_DIR:-/data}
repos_dir="$data_dir/repos"
secret_file=/run/cgit/turnstile-secret

case $port in '' | *[!0-9]*) echo "PORT must be a number" >&2; exit 1 ;; esac
case $mirror_interval_seconds in '' | *[!0-9]*) echo "CGIT_MIRROR_INTERVAL_SECONDS must be a number" >&2; exit 1 ;; esac

mkdir -p "$repos_dir" /run/cgit
[ "$(stat -c %U "$data_dir")" = www-data ] || chown -R www-data:www-data "$data_dir"
chown www-data:www-data "$repos_dir"
printf 'server.port = %s\n' "$port" > /run/cgit/port.conf

turnstile_config=
if [ -n "${CGIT_TURNSTILE_SITE_KEY:-}" ] && [ -n "${CGIT_TURNSTILE_SECRET:-}" ]; then
	(umask 077 && printf '%s\n' "$CGIT_TURNSTILE_SECRET" > "$secret_file")
	chown www-data:www-data "$secret_file"
	turnstile_config="turnstile-site-key=$CGIT_TURNSTILE_SITE_KEY
turnstile-secret-file=$secret_file"
else
	echo "Turnstile keys are not set: sign-in, comments and organizations stay unavailable" >&2
fi
unset CGIT_TURNSTILE_SECRET

cat > /etc/cgitrc <<EOF
virtual-root=/
root-title=${CGIT_ROOT_TITLE:-OpenSBC git}
root-desc=${CGIT_ROOT_DESC:-Source code of the OpenSBC platform}
account-db=$data_dir/accounts.db
client-address-header=X-Real-IP
$turnstile_config
clone-prefix=https://github.com/$github_org
enable-index-owner=0
enable-index-links=1
remove-suffix=1
scan-path=$repos_dir
EOF

setpriv --reuid=www-data --regid=www-data --init-groups env HOME=/tmp \
	sh -c 'while :; do cgit-mirror "$0" "$1"; sleep "$2"; done' \
	"$github_org" "$repos_dir" "$mirror_interval_seconds" &
unset CGIT_GITHUB_TOKEN

exec lighttpd -D -f /etc/lighttpd/cgit.conf
