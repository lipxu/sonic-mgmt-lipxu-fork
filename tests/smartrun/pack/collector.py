#!/usr/bin/env python3
"""Record which SONiC code runs on a DUT, split by test phase.

C, C++, Go and Rust: one-shot breakpoints, set by the smartrun kernel module.
Python: smartrun_pytrace.py, loaded through a .pth file.
Scripts and data files: exec and open events from tracefs.
Shell functions: a tracefs probe in bash. Scripts that run with dash (#!/bin/sh) only count as a whole file.
CONFIG_DB: the tables that are written, from the notifications that redis sends for every change.

Usage (as root):
  collector.py install          put the Python tracer on the host and in containers
  collector.py start            attach probes and start the first phase
  collector.py status           print "running" or "stopped"
  collector.py mark <phase>     close the current phase and start a new one
  collector.py save             write the phases since the last save to result.json.gz and keep tracing
  collector.py stop             remove the probes

The collector is a systemd service, so it comes back after a reboot and goes on with the phase that the reboot
interrupted. Every closed phase is on disk (journal.jsonl). The open one is written when it starts and, once a reboot
command runs, every few seconds (current.json).
"""

from bisect import bisect_right
from collections import defaultdict
import gzip
import json
import mmap
import os
from pathlib import Path
import platform
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
OUT = Path("/smartrun")
SOCKET = str(OUT / "control.sock")
JOURNAL, CURRENT = OUT / "journal.jsonl", OUT / "current.json"
LOG, TRACE_ID, STAGING = OUT / "collector.log", OUT / "trace", OUT / "stage"
TRACEFS = Path("/sys/kernel/tracing")
PYTHON_SITE = "/usr/local/lib/python3.13/dist-packages"
SETTLE_SECONDS = 1.5
REQUEST_LIMIT = 8192
BETWEEN = "between"  # From one test file to the next; not recorded.
KEEP_SECONDS = 2
REBOOT_COMMANDS = {"reboot", "cold-reboot", "fast-reboot", "warm-reboot", "soft-reboot", "express-reboot", "kexec",
                   "shutdown", "poweroff"}
START_LIMIT, BOOT_LIMIT = 600, 180

UNIT = Path("/etc/systemd/system/smartrun.service")
# Without the default dependencies a shutdown stops this service last, so it also sees how the other ones stop.
# It starts with Docker and not with multi-user.target, because SONiC's system health watches everything in there.
UNIT_TEXT = f"""[Unit]
Description=SmartRun code trace
DefaultDependencies=no
After=docker.service

[Service]
Type=exec
ExecStart=/usr/bin/python3 -IS {HERE}/collector.py serve
StandardOutput=append:{LOG}
StandardError=inherit
OOMScoreAdjust=-900

[Install]
WantedBy=docker.service
"""

DEVICE = "/dev/smartrun"
REQUEST_ADD, REQUEST_MARK, REQUEST_CLEAR = 1, 2, 3
PLACE = struct.Struct("<QIi")
SECTION, SYMBOL, DYNAMIC_SYMBOLS = struct.Struct("<IIQQQQIIQQ"), struct.Struct("<IBBHQQ"), 11

# bash looks up the definition of a function each time it runs it: struct function_def in its command.h.
SHELL, SHELL_LOOKUP = "/usr/bin/bash", "find_function_def"
SHELL_FIELDS = "found=$retval:x64 name=+0(+0(+8($retval))):string file=+0(+24($retval)):string"
CONFIG_CHANNEL = "__keyspace@4__:"  # CONFIG_DB is number 4 in database_config.json.


def elf_info(path: str) -> tuple[str, list[tuple[int, int, int]]]:
    """Return the build ID and executable segments as (address, offset, size)."""
    with open(path, "rb") as stream:
        header = stream.read(64)
        if header[:5] != b"\x7fELF\x02":
            raise ValueError("not a 64-bit ELF file")
        table, = struct.unpack_from("<Q", header, 32)
        size, count = struct.unpack_from("<HH", header, 54)
        stream.seek(table)
        table_data = stream.read(size * count)
        build_id, segments = "", []
        for i in range(count):
            kind, flags, offset, address, _, length = struct.unpack_from("<IIQQQQ", table_data, i * size)
            if kind == 1 and flags & 1:
                segments.append((address, offset, length))
            elif kind == 4:
                stream.seek(offset)
                notes = stream.read(length)
                at = 0
                while at + 12 <= len(notes):
                    name_size, value_size, note = struct.unpack_from("<III", notes, at)
                    start = at + 12 + (name_size + 3 & ~3)
                    if note == 3 and notes[at + 12:at + 16] == b"GNU\0":
                        build_id = notes[start:start + value_size].hex()
                    at = start + (value_size + 3 & ~3)
        return build_id, segments


def symbol_offset(path: str, name: str) -> int:
    """Return the place of an exported function in an ELF file."""
    _, segments = elf_info(path)
    with open(path, "rb") as stream:
        header = stream.read(64)
        table, = struct.unpack_from("<Q", header, 40)
        size, count = struct.unpack_from("<HH", header, 58)
        stream.seek(table)
        sections = [SECTION.unpack(stream.read(size)[:SECTION.size]) for _ in range(count)]
        symbols = next(section for section in sections if section[1] == DYNAMIC_SYMBOLS)
        stream.seek(symbols[4])
        data = stream.read(symbols[5])
        names = sections[symbols[6]]
        stream.seek(names[4])
        strings = stream.read(names[5])
    for at, _, _, section, address, _ in SYMBOL.iter_unpack(data):
        if section and strings[at:at + len(name) + 1] == name.encode() + b"\0":
            return next(address - start + offset for start, offset, length in segments if start <= address < start + length)
    raise ValueError(f"{name} is not exported")


def docker(*arguments: str) -> str:
    return subprocess.run(["docker", *arguments], check=True, capture_output=True, text=True).stdout


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text()[:8]


def containers() -> list[dict]:
    names = docker("ps", "-a", "--format", "{{.Names}}").split()
    return json.loads(docker("inspect", *names)) if names else []


class Files:
    """Find the real lower-layer file, which is the inode that processes map."""

    def __init__(self) -> None:
        # Look at images and not at containers: a test can switch on a container that does not exist yet.
        self.layers: dict[str, list[str]] = {}
        for item in json.loads(docker("image", "inspect", *set(docker("image", "ls", "-q", "--no-trunc").split()))):
            data = item["GraphDriver"]["Data"]
            self.layers[item["Id"]] = [data["UpperDir"], *filter(None, data.get("LowerDir", "").split(":"))]

    def find_all(self, path: str) -> list[str]:
        """Return every different file that the host and the images have under this path."""
        found = {}
        for image in ("", *self.layers):
            real = self.find(image, path)
            if real:
                status = os.stat(real)
                found.setdefault((status.st_dev, status.st_ino), real)
        return list(found.values())

    def find(self, image: str, path: str) -> str | None:
        if not image:
            return path if os.path.isfile(path) else None
        for layer in self.layers.get(image, []):
            if os.path.isfile(layer + path):
                return os.path.realpath(layer) + path
        return None


class Probes:
    def __init__(self) -> None:
        self.targets = json.loads((HERE / "targets.json").read_text())
        data = gzip.decompress((HERE / "addresses.bin.gz").read_bytes())
        self.addresses = memoryview(data).cast("Q")
        self.count = len(self.addresses)
        self.report: list[dict] = []
        self.skipped: dict[range, set[int]] = {}  # all indexes of a target -> the ones without a breakpoint
        subprocess.run(["rmmod", "smartrun"], capture_output=True)
        subprocess.run(["insmod", str(HERE / "smartrun.ko"), f"size={self.count}"], check=True)
        self.device = os.open(DEVICE, os.O_RDWR)

    def request(self, kind: int, fd: int = -1, places: bytes | bytearray = b"") -> None:
        # The module writes an error code back into each refused place.
        message = bytearray(struct.pack("<IiII", kind, fd, len(places) // PLACE.size, 0)) + places
        os.write(self.device, message)
        if places:
            places[:] = message[16:]

    def attach_all(self) -> None:
        files = Files()
        for target in self.targets:
            started = time.monotonic()
            seen: set[tuple[int, int]] = set()
            entry = {"build_id": target["build_id"], "attached": [], "failed": 0, "errors": []}
            for image, path in target["paths"]:
                real = files.find(image, path)
                if real is None:
                    continue
                status = os.stat(real)
                if (status.st_dev, status.st_ino) in seen:
                    continue
                seen.add((status.st_dev, status.st_ino))
                build_id, segments = elf_info(real)
                if build_id != target["build_id"]:
                    entry["errors"].append(f"{real}: build ID {build_id}")
                    continue
                self.attach(real, target, segments, entry)
                entry["attached"].append(real)
            entry["seconds"] = round(time.monotonic() - started, 2)
            self.report.append(entry)

    def attach(self, path: str, target: dict, segments: list[tuple[int, int, int]], entry: dict) -> None:
        # The kernel copies the page of its own probe in bash and does not know our breakpoints in there. The few
        # functions on that page, such as find_variable, run in every script, so hits() adds them when bash ran.
        taken = symbol_offset(path, SHELL_LOOKUP) // mmap.PAGESIZE if path.endswith(SHELL) else None
        places = bytearray()
        indexes = range(target["first"], target["first"] + target["count"])
        for index in indexes:
            address = self.addresses[index]
            for start, offset, length in segments:
                if start <= address < start + length:
                    place = address - start + offset
                    if place // mmap.PAGESIZE == taken:
                        self.skipped.setdefault(indexes, set()).add(index)
                    else:
                        places += PLACE.pack(place, index, 0)
                    break
            else:
                entry["failed"] += 1
        if not places:
            return
        fd = os.open(path, os.O_RDONLY)
        try:
            self.request(REQUEST_ADD, fd, places)
        finally:
            os.close(fd)
        for _, index, error in PLACE.iter_unpack(places):
            if error:
                entry["failed"] += 1
                if len(entry["errors"]) < 5:
                    entry["errors"].append(f"{index}: {os.strerror(-error)}")

    def hits(self) -> list[list[int]]:
        """Return [index, milliseconds since the phase began] for code that ran."""
        size = self.count * 4
        data = bytearray()
        while len(data) < size:
            data += os.pread(self.device, size - len(data), len(data))
        hits = [[index, when - 1] for index, when in enumerate(memoryview(data).cast("I")) if when]
        for target, skipped in self.skipped.items():
            first = min((when for index, when in hits if index in target), default=None)
            if first is not None:
                hits += [[index, first] for index in sorted(skipped)]
        return hits

    def mark(self) -> None:
        self.request(REQUEST_MARK)

    def close(self) -> None:
        os.close(self.device)
        subprocess.run(["rmmod", "smartrun"], check=True)


class Events(threading.Thread):
    """Read exec and open events and shell functions from a private tracefs instance; ConfigWrites adds its tables."""

    IGNORE = ("/proc", "/sys", "/dev", "/run/", "/lib/", "/lib64/", "/usr/lib/x86_64", "/tmp/",
              "/etc/ld.so", "/usr/lib/locale", "/usr/share/zoneinfo", "/usr/lib/python3", "/smartrun",
              "/var/log", "/var/lib/docker/", "/var/run/", "/usr/share/locale")

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.root = TRACEFS / "instances" / "smartrun"
        self.events: dict[tuple[str, str, str], float] = {}
        self.seen: list[tuple[float, str, str, str]] = []
        self.dropped = 0
        self.rebooting = False
        self.enabled = ["sched/sched_process_exec"]

    @staticmethod
    def define(file: str, text: str) -> None:
        events = os.open(TRACEFS / file, os.O_WRONLY | os.O_APPEND)  # Python's append mode seeks first, which fails here.
        try:
            os.write(events, text.encode() + b"\n")
        finally:
            os.close(events)

    def add_probe(self, name: str, file: str, text: str, wanted: str) -> None:
        folder = self.root / "events/smartrun" / name
        if not folder.exists():  # It exists when systemd started this process again.
            self.define(file, text)
        (folder / "filter").write_text(wanted)
        self.enabled.append(f"smartrun/{name}")

    def setup(self) -> None:
        self.root.mkdir(exist_ok=True)
        (self.root / "trace_clock").write_text("mono")
        (self.root / "buffer_size_kb").write_text("4096")
        self.add_probe("open", "kprobe_events", "p:smartrun/open do_sys_openat2 file=+0($arg2):ustring",
                       'file ~ "/*" && !(file ~ "/proc*") && !(file ~ "/sys*") && !(file ~ "/dev*")')
        for number, path in enumerate(Files().find_all(SHELL)):
            try:
                self.add_probe(f"function{number}", "uprobe_events",
                               f"r:smartrun/function{number} {path}:{symbol_offset(path, SHELL_LOOKUP):#x} {SHELL_FIELDS}",
                               "found != 0")
                print("shell functions:", path, flush=True)
            except (OSError, ValueError, StopIteration) as error:
                print("no shell functions:", path, error, flush=True)
        for name in self.enabled:
            (self.root / "events" / name / "enable").write_text("1")

    def run(self) -> None:
        with (self.root / "trace_pipe").open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if "LOST" in line:
                    self.dropped += 1
                    continue
                self.record(line)

    def record(self, line: str) -> None:
        head, _, text = line.partition(": ")
        fields = head.split()
        try:
            when = float(fields[-1])
        except (ValueError, IndexError):
            return
        process = line[:16].strip()
        if text.startswith("sched_process_exec:"):
            kind, name = "exec", text.partition("filename=")[2].rpartition(" pid=")[0]
        elif text.startswith("function"):
            function, _, file = text.partition(' name="')[2].rpartition('"')[0].partition('" file="')
            kind, name = "function", f"{file}:{function}" if file.startswith("/") else ""
        else:
            kind, name = "open", text.partition('file="')[2].rpartition('"')[0]
        if not name or (kind == "open" and (name.startswith(self.IGNORE) or name.endswith((".pyc", ".so")))):
            return
        self.add(when, kind, process, name)

    def add(self, when: float, *key: str) -> None:
        kind, _, name = key
        if when - self.events.get(key, -9.0) < 0.5:
            return
        self.events[key] = when
        self.seen.append((when, *key))
        if kind == "exec" and os.path.basename(name) in REBOOT_COMMANDS:
            self.rebooting = True

    def take(self) -> list[tuple[float, str, str, str]]:
        """Return the events since the last call. The reader thread may add more at the same time."""
        events = self.seen[:]
        del self.seen[:len(events)]
        return events

    def close(self) -> None:
        for name in self.enabled:
            (self.root / "events" / name / "enable").write_text("0")
        for name in self.enabled[1:]:
            self.define("kprobe_events" if name.endswith("/open") else "uprobe_events", f"-:{name}")


class ConfigWrites(threading.Thread):
    """Report the CONFIG_DB tables that are written, for every redis on the DUT. A multi-ASIC DUT has several."""

    def __init__(self, events: Events) -> None:
        super().__init__(daemon=True)
        self.events = events
        self.connected: set[Path] = set()

    def run(self) -> None:
        while True:
            for path in set(Path("/var/run").glob("redis*/redis*.sock")) - self.connected:
                self.connected.add(path)
                threading.Thread(target=self.read, args=(path,), daemon=True).start()
            time.sleep(1)

    def read(self, path: Path) -> None:
        try:
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(str(path))
                client.sendall(f"PSUBSCRIBE {CONFIG_CHANNEL}*\r\n".encode())
                with client.makefile(encoding="utf-8", errors="replace") as stream:
                    for line in stream:
                        table = line.removeprefix(CONFIG_CHANNEL).partition("|")[0].strip()
                        if line.startswith(CONFIG_CHANNEL) and table != "*":
                            self.events.add(time.monotonic(), "table", "", table)
        except OSError:
            pass  # This redis stopped. The next one gets a new connection.
        self.connected.discard(path)


def add_tracer(name: str) -> None:
    """Put the Python tracer into a container; its processes load it when they start."""
    done = subprocess.run(["docker", "cp", f"{STAGING}/.", f"{name}:/"], capture_output=True, text=True)
    print(name, "ok" if done.returncode == 0 else done.stderr.strip(), flush=True)


class NewContainers(threading.Thread):
    """Add the Python tracer to containers that are created while we trace, for example when a test enables sFlow."""

    def __init__(self) -> None:
        super().__init__(daemon=True)

    def run(self) -> None:
        command = ["docker", "events", "--filter", "type=container", "--filter", "event=create",
                   "--format", "{{.Actor.Attributes.name}}"]
        while True:
            with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as events:
                for name in events.stdout:
                    add_tracer(name.strip())
            time.sleep(1)  # Docker itself was restarted.


class Collector:
    def __init__(self) -> None:
        self.boot = boot_id()
        self.phase: dict = {}
        self.files = Events()
        self.probes = Probes()

    def record(self, events: list) -> dict:
        """Return the open phase with everything that ran in it so far."""
        hits = [] if self.phase["name"] == BETWEEN else self.probes.hits()
        return self.phase | {"hits": hits, "events": events, "events_lost": self.files.dropped}

    def keep(self) -> None:
        """Write the open phase to disk, because the DUT may reboot before it ends."""
        new = CURRENT.with_suffix(".new")
        new.write_text(json.dumps(self.record(self.files.seen[:])))
        new.replace(CURRENT)

    @staticmethod
    def append(record: dict) -> None:
        with JOURNAL.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def close_phase(self) -> None:
        if self.phase:
            if self.phase["name"] != BETWEEN:
                time.sleep(SETTLE_SECONDS)
            self.append(self.record(self.files.take()))

    def mark(self, name: str, start: float | None = None) -> None:
        self.close_phase()
        ended = time.monotonic()
        self.probes.mark()
        now = time.monotonic()
        self.phase = {"name": name, "boot": self.boot, "start": now if start is None else start,
                      "arm_seconds": round(now - ended, 2), "load": os.getloadavg()[0]}
        self.files.rebooting = False
        self.keep()

    def begin(self) -> None:
        """Start the first phase, or go on with the one that a reboot interrupted."""
        if not CURRENT.exists():
            self.mark("startup")
            return
        interrupted = json.loads(CURRENT.read_text())
        self.append(interrupted)
        # Python code is recorded from the first second of the boot on, also before this process runs.
        self.mark(interrupted["name"], start=0.0 if interrupted["boot"] != self.boot else None)

    @staticmethod
    def python_lines(phase_at) -> list[dict]:
        """Read and remove the logs of the Python tracer, which then starts new ones."""
        roots = [("host", OUT)]
        for item in containers():
            data = item["GraphDriver"]["Data"]
            layer = data["MergedDir"] if os.path.ismount(data["MergedDir"]) else data["UpperDir"]
            roots.append((item["Name"].lstrip("/"), Path(layer + str(OUT))))
        result = []
        for scope, root in roots:
            for path in sorted(root.glob("py-*.log")):
                text = path.read_text(encoding="utf-8", errors="replace")
                path.unlink()
                boot = path.name.split("-")[1]
                lines: dict[str, dict[str, set]] = {}
                command = ""
                for record in text.splitlines():
                    fields = record.split("\t")
                    if fields[0] == "#":
                        command = fields[-1]
                        continue
                    if len(fields) != 4:
                        continue
                    phase = phase_at(boot, float(fields[0]))
                    if phase:
                        lines.setdefault(phase, {}).setdefault(fields[1], set()).add(
                            (int(fields[2]), fields[3]))
                for phase, files in lines.items():
                    result.append({"scope": scope, "phase": phase, "command": command,
                                   "files": {name: sorted(hits) for name, hits in files.items()}})
        return result

    def result(self) -> dict:
        records = []
        for line in JOURNAL.read_text(encoding="utf-8").splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:  # The DUT went down while it wrote this line.
                print("damaged journal line, length", len(line), flush=True)
        starts: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for record in records:
            starts[record["boot"]].append((record["start"], record["name"]))

        def phase_at(boot: str, when: float) -> str | None:
            position = bisect_right(starts[boot], when, key=lambda phase: phase[0])
            name = starts[boot][position - 1][1] if position else BETWEEN
            return None if name == BETWEEN else name

        hits: dict[str, list] = {}
        events: dict[str, set] = {}
        lost: dict[str, int] = {}
        for record in records:
            if record["name"] != BETWEEN:
                hits.setdefault(record["name"], []).extend(record["hits"])
            lost[record["boot"]] = record["events_lost"]
            for when, *key in record["events"]:
                phase_name = phase_at(record["boot"], when)
                if phase_name:
                    events.setdefault(phase_name, set()).add(tuple(key))
        end = {"name": "end", "boot": self.boot, "start": time.monotonic(), "load": os.getloadavg()[0]}
        phases = [{k: v for k, v in r.items() if k not in ("hits", "events", "events_lost")} for r in records]
        return {
            "trace": TRACE_ID.read_text(), "kernel": platform.release(), "phases": [*phases, end],
            "probes": self.probes.count, "targets": self.probes.report, "hits": hits,
            "python": self.python_lines(phase_at), "files": {name: sorted(keys) for name, keys in events.items()},
            "file_events_lost": sum(lost.values()),
            "containers": {c["Name"].lstrip("/"): c["Image"] for c in containers()},
        }

    def save(self) -> None:
        self.close_phase()
        with gzip.open(OUT / "result.json.gz", "wt", encoding="utf-8") as stream:
            json.dump(self.result(), stream, separators=(",", ":"))
        JOURNAL.unlink()
        self.phase = {}
        self.mark(BETWEEN)


def check_image() -> None:
    """Refuse to trace an image that the probe pack was not built for."""
    pack = json.loads((HERE / "pack.json").read_text())
    version = Path("/etc/sonic/sonic_version.yml").read_text()
    commit = version.partition("commit_id: ")[2].split("\n")[0].strip("' \"")
    if not commit or not pack["sonic_buildimage_commit"].startswith(commit):
        sys.exit(f"probe pack is for commit {pack['sonic_buildimage_commit']}, the image is {commit or 'unknown'}")
    if platform.release() != pack["kernel"]:
        sys.exit(f"probe pack is for kernel {pack['kernel']}, the DUT runs {platform.release()}")


def install() -> None:
    """Put the tracer in place; daemons load it at their next start."""
    check_image()
    keep = (HERE / "python-keep.txt").read_text()
    OUT.mkdir(exist_ok=True)
    OUT.chmod(0o1777)
    (OUT / "python-keep.txt").write_text(keep)
    TRACE_ID.write_text(uuid.uuid4().hex[:12])
    CURRENT.unlink(missing_ok=True)
    tracer = (HERE / "smartrun_pytrace.py").read_text()
    Path(PYTHON_SITE, "smartrun_pytrace.py").write_text(tracer)
    Path(PYTHON_SITE, "zz_smartrun.pth").write_text("import smartrun_pytrace\n")
    site = STAGING / PYTHON_SITE.lstrip("/")
    site.mkdir(parents=True, exist_ok=True)
    (STAGING / "smartrun").mkdir(exist_ok=True)
    (STAGING / "smartrun").chmod(0o1777)
    (STAGING / "smartrun/python-keep.txt").write_text(keep)
    (site / "smartrun_pytrace.py").write_text(tracer)
    (site / "zz_smartrun.pth").write_text("import smartrun_pytrace\n")
    for item in containers():
        add_tracer(item["Name"].lstrip("/"))


def serve() -> None:
    collector = Collector()

    def terminate(*_) -> None:
        if collector.phase:
            collector.keep()
            os.sync()
        os._exit(0)

    Path(SOCKET).unlink(missing_ok=True)
    collector.files.setup()
    collector.files.start()
    ConfigWrites(collector.files).start()
    NewContainers().start()
    collector.probes.attach_all()
    collector.begin()
    signal.signal(signal.SIGTERM, terminate)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(SOCKET)
        server.listen(4)
        server.settimeout(KEEP_SECONDS)
        while True:
            try:
                peer, _ = server.accept()
            except TimeoutError:
                if collector.files.rebooting:  # A reboot with kexec ends without SIGTERM.
                    collector.keep()
                    os.sync()
                continue
            with peer:
                request = peer.recv(REQUEST_LIMIT).decode()
                if not request:  # "status" only connects.
                    continue
                if request == "stop":
                    collector.files.close()
                    collector.probes.close()
                    for path in (SOCKET, CURRENT, JOURNAL):
                        Path(path).unlink(missing_ok=True)
                    peer.sendall(b"stopped")
                    return
                if request == "save":
                    collector.save()
                    peer.sendall(b"saved")
                    continue
                collector.mark(request)
                peer.sendall(f"phase {request}".encode())


def systemctl(*arguments: str) -> str:
    return subprocess.run(["systemctl", *arguments], capture_output=True, text=True).stdout.strip()


def connect() -> socket.socket | None:
    """Connect to the collector, or return None when it is not there. While it is starting, wait for it."""
    end = time.monotonic() + START_LIMIT
    while time.monotonic() < end:
        client = socket.socket(socket.AF_UNIX)
        try:
            client.connect(SOCKET)
            return client
        except (FileNotFoundError, ConnectionRefusedError):  # The socket file can be left from before a reboot.
            client.close()
        state = systemctl("is-active", UNIT.name)
        if state == "failed" or not UNIT.exists() or (state == "inactive" and time.monotonic() > BOOT_LIMIT):
            return None
        time.sleep(1)
    return None


def start() -> None:
    OUT.mkdir(exist_ok=True)
    LOG.unlink(missing_ok=True)
    UNIT.write_text(UNIT_TEXT)
    systemctl("daemon-reload")
    systemctl("enable", UNIT.name)
    systemctl("restart", UNIT.name)
    client = connect()
    if client is None:
        sys.exit("collector did not start:\n" + (LOG.read_text() if LOG.exists() else ""))
    client.close()
    print("started")


def send(request: str) -> None:
    client = connect()
    if client is None:
        sys.exit("the collector does not run")
    with client:
        client.sendall(request.encode())
        answer = client.recv(REQUEST_LIMIT).decode()
    if not answer:
        sys.exit("collector closed the connection:\n" + LOG.read_text())
    print(answer)


def stop() -> None:
    send("stop")
    systemctl("disable", UNIT.name)
    UNIT.unlink()
    systemctl("daemon-reload")


def status() -> None:
    client = connect()
    print("running" if client else "stopped")
    if client:
        client.close()


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "install":
        install()
    elif command == "start":
        start()
    elif command == "mark" and len(sys.argv) == 3:
        send(sys.argv[2])
    elif command == "save":
        send(command)
    elif command == "stop":
        stop()
    elif command == "serve":
        serve()
    elif command == "status":
        status()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
