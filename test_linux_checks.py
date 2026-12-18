import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import contextmanager

import linux_watch
from linux_checks import Kernel, build_rules


@contextmanager
def replaced(target, name, value):
    previous = getattr(target, name)
    setattr(target, name, value)
    try:
        yield
    finally:
        setattr(target, name, previous)


class LinuxChecksTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.events = []

    def put(self, path, data):
        filename = os.path.join(self.root, path.lstrip("/"))
        parent = os.path.dirname(filename)
        if not os.path.isdir(parent):
            os.makedirs(parent)
        with open(filename, "wb") as stream:
            stream.write(data.encode("utf-8"))

    def poll(self, rules):
        kernel = Kernel(self.root)
        for rule in rules:
            rule.poll(kernel, lambda event, **fields: self.events.append((event, fields)))

    def test_mount_and_parameter(self):
        rules = build_rules({"mounts": [{"path": "/data x", "source": "/dev/a"}],
                             "sysctl": {"vm.swappiness": 20}}, 3)
        self.put("/proc/self/mountinfo", "1 0 8:1 / / rw - ext4 /dev/r rw")
        self.put("/proc/sys/vm/swappiness", "60")
        self.poll(rules)
        self.poll(rules)
        self.assertEqual([e for e, _ in self.events], ["alert", "alert"])
        self.assertEqual(self.events[0][1]["issues"], ["missing"])
        self.put("/proc/self/mountinfo", r"2 1 8:2 / /data\040x rw - ext4 /dev/b ro")
        self.put("/proc/sys/vm/swappiness", "20")
        self.poll(rules)
        self.assertEqual(self.events[-2][1]["issues"], ["source_changed", "read_only"])
        self.assertEqual(self.events[-1][0], "recovery")
        self.put("/proc/self/mountinfo", r"2 1 8:2 / /data\040x rw - ext4 /dev/a rw")
        self.poll(rules)
        self.assertEqual(self.events[-1][0], "recovery")

    def test_device_and_load(self):
        rules = build_rules({"load": {}, "devices": [{"name": "sda"}]}, 2)
        self.put("/proc/stat", "cpu 1 2\ncpu0 1 2")
        self.put("/proc/loadavg", "2.0 1.5 1.0 3/50 400")
        self.put("/proc/pressure/io", "some avg60=10.0")
        self.put("/proc/pressure/cpu", "some avg60=7")
        for n in (0, 10, 20):
            self.put("/sys/class/block/sda/stat", "{} 0 0 {} 0 0 0 0".format(n, n * 40))
            self.poll(rules)
        self.assertEqual([d["metric"] for _, d in self.events], ["load", "io:sda"])
        self.assertEqual(self.events[0][1]["pressure_resources"], ["cpu", "io"])
        self.assertEqual(self.events[1][1]["read_ms"], 40)
        self.poll(rules)  # insufficient completions with persistent pressure
        self.put("/proc/pressure/io", "some avg60=0")
        self.put("/proc/pressure/cpu", "some avg60=0")
        self.poll(rules)
        self.poll(rules)
        self.assertEqual([e for e, _ in self.events][-2:], ["recovery", "recovery"])

    def test_service_counters_and_restart(self):
        rules = build_rules({"services": [{"path": "/demo"}]}, 2)
        base = "/sys/fs/cgroup/demo/"
        for kind in ("cpu", "memory"):
            self.put(base + kind + ".pressure", "some avg60=8")
        for n in (20, 21, 22, 0):
            self.put(base + "cpu.stat", "nr_throttled {}".format(n))
            self.put(base + "memory.events", "high {0}\noom_kill {0}".format(n))
            self.poll(rules)
        self.assertEqual([e for e, _ in self.events], ["incident", "alert", "alert", "incident"])
        self.assertEqual(self.events[-1][1]["oom_kill_delta"], 1)

    def test_conntrack_error_and_recovery(self):
        rules = build_rules({"conntrack_pct": 85}, 1)
        self.poll(rules)
        self.poll(rules)
        base = "/proc/sys/net/netfilter/nf_conntrack_"
        self.put(base + "max", "100")
        for n in (50, 85, 70):
            self.put(base + "count", str(n))
            self.poll(rules)
        self.assertEqual([e for e, _ in self.events],
                         ["collection_error", "collection_restored", "alert", "recovery"])
        self.assertEqual(self.events[-1][1]["change"], -15)

    def test_config_validation(self):
        for config in ({"devices": [{"name": "../a"}]}, {"load": {"per_cpu": 0}},
                       {"services": [{"path": "/a/../b"}]}, {"unknown": 1}):
            with self.assertRaises(ValueError):
                build_rules(config, 3)

    def test_fractional_usage_and_unicode_setting(self):
        hostname = json.loads(r'"\uc11c\ubc84"')
        rules = build_rules({"conntrack_pct": 33.2, "sysctl": {"kernel.hostname": hostname}}, 1)
        self.put("/proc/sys/kernel/hostname", hostname)
        self.put("/proc/sys/net/netfilter/nf_conntrack_count", "1")
        self.put("/proc/sys/net/netfilter/nf_conntrack_max", "3")
        self.poll(rules)
        self.assertEqual([e for e, _ in self.events], ["alert"])
        self.assertEqual(self.events[0][1]["value_pct"], 33.33)

    def test_main_with_and_without_config(self):
        self.put("/config", '{"sysctl":{"vm.swappiness":20}}')
        self.put("/proc/sys/vm/swappiness", "60")
        import linux_checks

        def stop(interval):
            raise KeyboardInterrupt

        for args in ([], ["--config", os.path.join(self.root, "config")]):
            with tempfile.TemporaryFile(mode="w+") as output, \
                 replaced(sys, "argv", ["watch", "--samples", "1"] + args), \
                 replaced(sys, "platform", "linux"), replaced(linux_checks, "Kernel", lambda: Kernel(self.root)), \
                 replaced(linux_watch, "CPU", lambda: lambda: 99), \
                 replaced(linux_watch, "memory", lambda: 0), replaced(linux_watch, "disk", lambda p: 0), \
                 replaced(linux_watch.time, "sleep", stop), replaced(sys, "stdout", output):
                with self.assertRaises(KeyboardInterrupt):
                    linux_watch.main()
                output.seek(0)
                records = [json.loads(line) for line in output]
            self.assertEqual(records[0]["event"], "started")
            self.assertEqual([r["metric"] for r in records[1:]],
                             (["sysctl:vm.swappiness"] if args else []) + ["cpu"])


if __name__ == "__main__":
    unittest.main()
