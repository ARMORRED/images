#!/bin/sh
# As upstream's 10-listen-on-ipv6-by-default.sh: the default server of the image
# also listens on IPv6 when the kernel has IPv6 and the file can be written.
set -e

conf=/etc/nginx/conf.d/default.conf

[ -f /proc/net/if_inet6 ] || exit 0
echo "@defaultConfSha256@  $conf" | sha256sum -c --status 2>/dev/null || exit 0
touch "$conf" 2>/dev/null || exit 0
sed -i 's/^\( *\)listen 8080;$/&\n\1listen [::]:8080;/' "$conf"
echo "$0: listening on IPv6 in $conf"
