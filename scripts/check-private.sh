#!/bin/sh
# Fail if a file that could be published holds a home-directory path or an
# email address. .local/ and build output are never published.
cd "$(dirname "$0")/.." || exit 1
found=$(grep -rnIE '/(Users|home)/[A-Za-z0-9._-]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}' . \
	--exclude-dir=.git --exclude-dir=.local --exclude-dir=bin --exclude-dir=dist --exclude=check-private.sh)
if [ -n "$found" ]; then
	echo "possible private data:" >&2
	echo "$found" >&2
	exit 1
fi
