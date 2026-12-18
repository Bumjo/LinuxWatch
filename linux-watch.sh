#!/bin/sh
# Select once at startup. exec keeps signals and the service PID intact.
set -eu
script_dir=$(dirname "$0")
for runtime in python3 python python2.7 python2 /usr/libexec/platform-python; do
    if command -v "$runtime" >/dev/null 2>&1 &&
       "$runtime" -B -c 'import sys; v=sys.version_info[:2]; sys.exit(0 if v == (2,7) or (3,2) <= v < (4,0) else 1)' 2>/dev/null; then
        exec "$runtime" -B "$script_dir/linux_watch.py" "$@"
    fi
done
echo "linux-watch requires Python 2.7 or Python 3.2+ (3.x) on this host." >&2
exit 1
