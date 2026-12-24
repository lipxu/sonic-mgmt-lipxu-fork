"""Record which SONiC Python lines run. Loaded by a .pth file in every interpreter.

Records are tab separated: monotonic time, file, line, function. Each line is
recorded once and then switched off; all lines are switched on again at most once
per second, so later phases still see code that keeps running.
Line 0 means the file was only imported.
The file name has the start of the boot ID, because the clock starts again at every boot.
"""

import os
import sys
import time

OUT = "/smartrun"
TOOL = 4
REARM_SECONDS = 1.0
BOOT = open("/proc/sys/kernel/random/boot_id", encoding="utf-8").read(8)
CO_OPTIMIZED = 1  # Set for functions, not for module and class bodies.
# Third-party code is skipped, which keeps CLI start-up fast.
KEEP = tuple(
    line for line in (
        open(OUT + "/python-keep.txt", encoding="utf-8").read().split("\n")
        if os.path.exists(OUT + "/python-keep.txt") else []
    ) if line
)


def _start() -> None:
    monitoring = sys.monitoring
    events = monitoring.events
    disable = monitoring.DISABLE
    clock = time.monotonic
    frame_at = sys._getframe
    watched = set()
    state = {"fd": -1, "inode": -1, "armed": clock()}

    def output() -> int:
        # A daemon may close our descriptor and get the same number for a socket, and the collector removes
        # the files it has read. So check the file before every write.
        if state["fd"] >= 0:
            try:
                status = os.fstat(state["fd"])
                if status.st_ino == state["inode"]:
                    if status.st_nlink:
                        return state["fd"]
                    os.close(state["fd"])
            except OSError:
                pass
        name = f"{OUT}/py-{BOOT}-{os.getpid()}-{time.monotonic_ns()}.log"
        state["fd"] = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o644)
        state["inode"] = os.fstat(state["fd"]).st_ino
        command = " ".join(sys.orig_argv)[:300].replace("\n", " ").replace("\t", " ")
        os.write(state["fd"], f"#\t{clock()}\t{os.getpid()}\t{os.getppid()}\t{command}\n".encode())
        return state["fd"]

    def record(now, code, line) -> None:
        try:
            os.write(output(), f"{now:.3f}\t{code.co_filename}\t{line}\t{code.co_qualname}\n".encode())
        except OSError:
            pass

    def rearm(now) -> None:
        state["armed"] = now
        monitoring.restart_events()

    def after_fork() -> None:
        state["fd"] = -1
        rearm(clock())

    def on_start(code, offset):
        if not code.co_filename.startswith(KEEP):
            return disable
        now = clock()
        if now - state["armed"] > REARM_SECONDS:
            rearm(now)
        if code not in watched:
            if not code.co_flags & CO_OPTIMIZED and frame_at(1).f_globals.get("__name__") != "__main__":
                record(now, code, 0)
                return disable
            watched.add(code)
            monitoring.set_local_events(TOOL, code, events.LINE)
        return None

    def on_line(code, line):
        record(clock(), code, line)
        return disable

    monitoring.use_tool_id(TOOL, "smartrun")
    monitoring.register_callback(TOOL, events.PY_START, on_start)
    monitoring.register_callback(TOOL, events.PY_RESUME, on_start)
    monitoring.register_callback(TOOL, events.LINE, on_line)
    monitoring.set_events(TOOL, events.PY_START | events.PY_RESUME)
    os.register_at_fork(after_in_child=after_fork)


if KEEP and hasattr(sys, "monitoring"):
    try:
        _start()
    except Exception as error:  # A tracing fault must never stop a SONiC daemon.
        sys.stderr.write(f"smartrun trace disabled: {error}\n")