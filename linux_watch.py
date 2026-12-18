"""Low-frequency Linux host monitor. Emits one JSON event per state change."""

from __future__ import division, print_function

import argparse
import io
import json
import os
import socket
import sys
import time
from datetime import datetime, timedelta, tzinfo


class UTC(tzinfo):
    def utcoffset(self, dt):
        return timedelta(0)

    dst = utcoffset

    def tzname(self, dt):
        return "UTC"


class CPU:
    def __init__(self):
        self.previous = None

    def __call__(self):
        with io.open("/proc/stat", encoding="ascii") as stream:
            fields = stream.readline().split()
        if fields[:1] != ["cpu"] or len(fields) < 5:
            raise ValueError("missing aggregate CPU counters")
        ticks = list(map(int, fields[1:9]))
        total = sum(ticks)
        idle = sum(ticks[3:5])
        previous = self.previous
        self.previous = (total, idle)
        if previous is None:
            return None
        elapsed = total - previous[0]
        idle_delta = idle - previous[1]
        if elapsed <= 0 or not 0 <= idle_delta <= elapsed:
            raise ValueError("invalid CPU counter delta")
        return 100 * (elapsed - idle_delta) / elapsed


def memory():
    values = {}
    with io.open("/proc/meminfo", encoding="ascii") as stream:
        for line in stream:
            name, _, value = line.partition(":")
            if name in ("MemTotal", "MemAvailable"):
                values[name] = int(value.split()[0])
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", -1)
    if total <= 0 or not 0 <= available <= total:
        raise ValueError("missing or invalid MemTotal/MemAvailable")
    return 100 * (total - available) / total


def disk(path):
    fs = os.statvfs(path)
    used = fs.f_blocks - fs.f_bfree
    capacity = used + fs.f_bavail
    if capacity <= 0:
        raise ValueError("filesystem has no usable capacity")
    return 100 * used / capacity


class Monitor:
    def __init__(self, samples):
        self.samples = samples
        self.active = False
        self.count = 0
        self.failed = False

    def poll(self, read, threshold, margin, emit):
        try:
            value = read()
        except (IOError, OSError, ValueError) as error:
            self.count = 0
            if not self.failed:
                emit("collection_error", error=str(error))
            self.failed = True
            return
        if value is None:
            return
        if self.failed:
            emit("collection_restored")
            self.failed = False
        limit = threshold - margin if self.active else threshold
        crossed = value <= limit if self.active else value >= limit
        self.count = self.count + 1 if crossed else 0
        if self.count == self.samples:
            self.active = not self.active
            self.count = 0
            emit("alert" if self.active else "recovery",
                 value_pct=round(value, 2), threshold_pct=limit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval", type=int, default=60, metavar="SECONDS")
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--cpu", type=float, default=90)
    parser.add_argument("--memory", type=float, default=90)
    parser.add_argument("--disk", type=float, default=85)
    parser.add_argument("--margin", type=float, default=5)
    parser.add_argument("--path", action="append", help="local filesystem path (repeatable, default /)")
    parser.add_argument("--config", help="JSON file with additional Linux monitoring rules")
    parser.add_argument("--check-config", action="store_true", help="validate options and exit")
    args = parser.parse_args()
    if args.interval < 5 or args.samples < 1:
        parser.error("interval must be >= 5 seconds and samples >= 1")
    if not all(0 < args.margin < t <= 100 for t in (args.cpu, args.memory, args.disk)):
        parser.error("require 0 < margin < each threshold <= 100")
    rules = []
    if args.config:
        from linux_checks import Kernel, load_rules
        try:
            rules = load_rules(args.config, args.samples)
        except (ValueError, IOError, OSError, KeyError) as error:
            parser.error("invalid monitoring configuration: " + str(error))
    if args.check_config:
        print("OK: {} additional rules".format(len(rules)))
        return
    if not sys.platform.startswith("linux"):
        parser.error("Linux is required")
    checks = [("cpu", CPU(), args.cpu), ("memory", memory, args.memory)]
    for path in dict.fromkeys(map(os.path.abspath, args.path or ["/"])):
        checks.append(("disk:" + path, lambda p=path: disk(p), args.disk))
    monitors = {name: Monitor(args.samples) for name, _, _ in checks}
    host = socket.gethostname()

    def emit(event, **details):
        record = dict(time=datetime.now(UTC()).isoformat(), host=host,
                      program="linux-watch", event=event, **details)
        print(json.dumps(record, separators=(",", ":")))
        sys.stdout.flush()

    emit("started", interval_s=args.interval, samples=args.samples,
         margin_pct=args.margin, thresholds_pct={n: t for n, _, t in checks},
         additional_rules=[rule.name for rule in rules])
    while True:
        if rules:
            kernel = Kernel()
            for rule in rules:
                rule.poll(kernel, emit)
        for name, read, threshold in checks:
            def metric_event(event, **details):
                emit(event, metric=name, **details)
            monitors[name].poll(read, threshold, args.margin, metric_event)
        time.sleep(args.interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
