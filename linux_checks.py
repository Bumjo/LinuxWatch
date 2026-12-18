"""Read-only Linux checks for linux_watch. One Kernel instance per sample."""

from __future__ import division

import io
import json
import os
import posixpath
import re
import sys
from functools import partial

if sys.version_info[0] == 2:
    string_types = (basestring,)
    integer_types = (int, long)
    decode_errors = "replace"
else:
    string_types = (str,)
    integer_types = (int,)
    decode_errors = "surrogateescape"


class Kernel:
    def __init__(self, root="/"):
        self.root = root
        self.cache = {}

    def local_path(self, path):
        return os.path.join(self.root, path.lstrip("/"))

    def read(self, path):
        if path not in self.cache:
            with io.open(self.local_path(path), encoding="utf-8", errors=decode_errors) as stream:
                self.cache[path] = stream.read().strip()
        return self.cache[path]

    def pressure(self, path):
        for line in self.read(path).splitlines():
            fields = line.split()
            if fields[:1] == ["some"]:
                return float(dict(f.split("=") for f in fields[1:])["avg60"])
        raise ValueError("missing some pressure in " + path)

    def mounts(self):
        if "mounts" not in self.cache:
            mounts = {}
            for line in self.read("/proc/self/mountinfo").splitlines():
                left, right = line.split(" - ", 1)
                fields, fs = left.split(), right.split()
                def decode(value):
                    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)
                point = decode(fields[4])
                mounts.setdefault(point, []).append((decode(fs[1]), "ro" in
                                                      (fields[5] + "," + fs[2]).split(",")))
            self.cache["mounts"] = mounts
        return self.cache["mounts"]


class Delta:
    def __init__(self):
        self.previous = None

    def update(self, values, identity):
        previous = self.previous
        self.previous = identity, values
        if previous is None or previous[0] != identity:
            return None
        delta = [new - old for new, old in zip(values, previous[1])]
        return delta if min(delta) >= 0 else None


class Rule:
    def __init__(self, name, read, samples, incident=False, track_changes=False):
        self.name, self.read, self.samples = name, read, samples
        self.incident = incident
        self.track_changes = track_changes
        self.last_details = None
        self.active = self.failed = False
        self.count = 0

    def poll(self, kernel, emit):
        def send(event, **details):
            emit(event, metric=self.name, **details)
        try:
            result = self.read(kernel)
        except (IOError, OSError, ValueError, KeyError, IndexError) as error:
            if not self.failed:
                send("collection_error", error=str(error))
            self.failed = True
            self.count = 0
            return
        if self.failed:
            send("collection_restored")
            self.failed = False
        if result is None:
            self.count = 0
            return
        bad, details = result
        if self.incident:
            if bad:
                send("incident", **details)
            return
        self.count = self.count + 1 if bad != self.active else 0
        if self.count >= self.samples:
            self.active = bad
            self.count = 0
            send("alert" if bad else "recovery", **details)
        elif bad and self.active and self.track_changes and details != self.last_details:
            send("alert", **details)
        self.last_details = details


def mount(kernel, path, source):
    entries = kernel.mounts().get(path, [])
    if len(entries) > 1:
        return True, dict(issues=["stacked_mounts"], sources=[s for s, _ in entries],
                          expected_source=source)
    entry = entries[0] if entries else None
    actual, readonly = entry if entry else (None, None)
    issues = []
    if entry is None:
        issues.append("missing")
    else:
        if source is not None and source != actual:
            issues.append("source_changed")
        if readonly:
            issues.append("read_only")
    return bool(issues), dict(issues=issues, source=actual, expected_source=source,
                              read_only=readonly)


def parameter(kernel, key, expected):
    actual = " ".join(kernel.read("/proc/sys/" + key.replace(".", "/")).split())
    return actual != expected, dict(expected=expected, actual=actual)


class Conntrack:
    def __init__(self, limit):
        self.limit = limit
        self.previous = None

    def __call__(self, kernel):
        prefix = "/proc/sys/net/netfilter/nf_conntrack_"
        count = int(kernel.read(prefix + "count"))
        capacity = int(kernel.read(prefix + "max"))
        if capacity <= 0:
            raise ValueError("invalid conntrack capacity")
        change = None if self.previous is None else count - self.previous
        self.previous = count
        pct = 100 * count / capacity
        return pct >= self.limit, dict(count=count, maximum=capacity, value_pct=round(pct, 2),
                                       change=change, threshold_pct=self.limit)


def load(kernel, per_cpu, pressure):
    one, five = map(float, kernel.read("/proc/loadavg").split()[:2])
    cpus = sum(1 for line in kernel.read("/proc/stat").splitlines()
               if re.match(r"^cpu\d+\s", line))
    if not cpus:
        raise ValueError("missing CPU count")
    cpu = kernel.pressure("/proc/pressure/cpu")
    io = kernel.pressure("/proc/pressure/io")
    causes = [name for name, value in (("cpu", cpu), ("io", io)) if value >= pressure]
    return one >= per_cpu * cpus and bool(causes), dict(
        load1=one, load5=five, cpu_count=cpus, pressure_resources=causes,
        cpu_some_avg60=cpu, io_some_avg60=io, load_per_cpu_limit=per_cpu,
        pressure_limit_pct=pressure)


def device(kernel, name, latency, pressure, minimum, delta):
    path = "/sys/class/block/" + name
    values = list(map(int, kernel.read(path + "/stat").split()))
    psi = kernel.pressure("/proc/pressure/io")
    identity = os.stat(kernel.local_path(path)).st_ino
    changes = delta.update([values[i] for i in (0, 3, 4, 7)], identity)
    if changes is None:
        return None
    reads, read_ms, writes, write_ms = changes
    r = read_ms / reads if reads >= minimum else None
    w = write_ms / writes if writes >= minimum else None
    if r is None and w is None and psi >= pressure:
        return None
    slow = any(value is not None and value >= latency for value in (r, w))
    return slow and psi >= pressure, dict(read_ms=r, write_ms=w, reads=reads,
                                          writes=writes, io_some_avg60=psi,
                                          latency_limit_ms=latency, pressure_limit_pct=pressure)


def service(kernel, path, kind, pressure, delta):
    base = "/sys/fs/cgroup" + path
    cpu = kind == "cpu"
    filename = "/cpu.stat" if cpu else "/memory.events"
    stats = dict(line.split() for line in kernel.read(base + filename).splitlines())
    key = {"cpu": "nr_throttled", "memory": "high", "oom": "oom_kill"}[kind]
    details = {}
    if kind != "oom":
        psi = kernel.pressure(base + "/" + kind + ".pressure")
        details.update(some_avg60=psi, pressure_limit_pct=pressure)
    inode = os.stat(kernel.local_path(base)).st_ino
    change = delta.update([int(stats[key])], inode)
    if change is None:
        return None
    details[key + "_delta"] = change[0]
    return change[0] > 0 and (kind == "oom" or psi >= pressure), details


def build_rules(config, samples):
    def fields(obj, allowed):
        if not isinstance(obj, dict) or set(obj) - set(allowed.split()):
            raise ValueError("invalid configuration fields: " + repr(obj))

    def number(obj, key, default, maximum=float("inf")):
        value = obj.get(key, default)
        if type(value) not in integer_types + (float,) or not 0 < value <= maximum or value == float("inf"):
            raise ValueError("invalid " + key)
        return value

    def path(value):
        if (not isinstance(value, string_types) or not value.startswith("/") or
                value.startswith("//") or posixpath.normpath(value) != value or "\x00" in value):
            raise ValueError("expected normalized absolute Linux path")
        return value

    fields(config, "mounts devices services sysctl load conntrack_pct")
    rules = []
    def add(name, read, n=samples, incident=False, track_changes=False):
        rules.append(Rule(name, read, n, incident, track_changes))

    for group in ("mounts", "devices", "services"):
        if not isinstance(config.get(group, []), list):
            raise ValueError(group + " requires an array")
    for item in config.get("mounts", []):
        fields(item, "path source")
        p = path(item["path"])
        source = item.get("source")
        if source is not None and not isinstance(source, string_types):
            raise ValueError("mount source requires a string")
        add("mount:" + p, partial(mount, path=p, source=source), 1, track_changes=True)
    for item in config.get("devices", []):
        fields(item, "name latency_ms pressure_pct min_ios")
        name = item["name"]
        if not isinstance(name, string_types) or not re.match(r"[\w-][\w.-]*\Z", name):
            raise ValueError("invalid block device name")
        minimum = number(item, "min_ios", 10)
        if type(minimum) not in integer_types:
            raise ValueError("min_ios requires an integer")
        add("io:" + name, partial(device, name=name, latency=number(item, "latency_ms", 30),
            pressure=number(item, "pressure_pct", 5, 100), minimum=minimum, delta=Delta()))
    for item in config.get("services", []):
        fields(item, "path pressure_pct")
        p = path(item["path"])
        pressure = number(item, "pressure_pct", 5, 100)
        for kind in ("cpu", "memory", "oom"):
            add("cgroup:" + p + ":" + kind, partial(service, path=p, kind=kind,
                pressure=pressure, delta=Delta()), samples, kind == "oom")
    params = config.get("sysctl", {})
    if not isinstance(params, dict):
        raise ValueError("sysctl requires an object")
    for key, expected in params.items():
        if (not re.match(r"[\w-]+(?:\.[\w-]+)+\Z", key) or
                not (isinstance(expected, string_types) or type(expected) in integer_types)):
            raise ValueError("invalid sysctl entry")
        value = expected if isinstance(expected, string_types) else str(expected)
        add("sysctl:" + key, partial(parameter, key=key, expected=" ".join(value.split())),
            1, track_changes=True)
    if "load" in config:
        item = config["load"]
        fields(item, "per_cpu pressure_pct")
        add("load", partial(load, per_cpu=number(item, "per_cpu", 1),
                            pressure=number(item, "pressure_pct", 5, 100)))
    if "conntrack_pct" in config:
        add("conntrack", Conntrack(number(config, "conntrack_pct", 85, 100)))
    if len({rule.name for rule in rules}) != len(rules):
        raise ValueError("duplicate monitoring target")
    return rules


def load_rules(filename, samples):
    if filename is None:
        return []
    with io.open(filename, encoding="utf-8") as stream:
        return build_rules(json.load(stream), samples)
