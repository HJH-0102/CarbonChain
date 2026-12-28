#!/usr/bin/env sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
FRONTEND_DIR=${CARBONCHAIN_FRONTEND_DIR:-"$ROOT_DIR/frontend/dist"}
API_PORT=${API_HOST_PORT:-18081}
sed -e "s|__CARBONCHAIN_FRONTEND_DIR__|$FRONTEND_DIR|g" -e "s|__CARBONCHAIN_API_PORT__|$API_PORT|g" deployment/nginx/carbonchain.conf > /etc/nginx/conf.d/carbonchain.conf
nginx -t
systemctl reload nginx
