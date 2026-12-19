#!/bin/sh
# The node-v3 unit profile is not a current verified-release install path.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
printf '%s\n' 'install-v3: rejected: version-v3 unit installation is not a current verified-release profile' >&2
exit 1
