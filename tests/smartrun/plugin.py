"""Pytest plugin: record which SONiC code each test case runs, on every DUT of the testbed.

Elastictest runs every test file in its own pytest session, so the probes stay in place between sessions:
- The first session on a testbed attaches the probes, reloads the config (phase "startup") and waits without test
  traffic (phase "idle"). The collector comes back by itself when a test reboots the DUT.
- Every session records "<case>|setup", "<case>|call" and "<case>|teardown", and writes its result.
- The session of the last file records idle again and removes the probes.
If the probes cannot be attached, the session fails, because a run without a trace is of no use. After that, tracing
never fails a test: phases that could not be recorded are listed in the manifest as "incomplete".

The result goes into the --log-file as base64 text, because that is a file Elastictest keeps for every test file.

settings.json:
  idle_seconds  length of the first and the last idle recording. One must be longer than the slowest frequent timer
                on the DUT. Monit starts checks every 5 or 10 minutes; if idle misses one, its code looks like part
                of a case.
  last_file     the last test file of the run
  cases         run only these cases; files that have no case in this list run completely
"""

import base64
import hashlib
import json
import logging
from pathlib import Path
import shlex
import time

from ansible.errors import AnsibleConnectionFailure
import pytest

from tests.common import config_reload
from tests.common.errors import RunAnsibleModuleFail
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor

logger = logging.getLogger(__name__)

HERE = Path(__file__).resolve().parent
PACK = HERE / "pack"
SETTINGS = json.loads((HERE / "settings.json").read_text())
IDLE_FIRST, IDLE_LAST = SETTINGS["idle_seconds"]
TARGET = "/home/admin/smartrun"
COLLECTOR = TARGET + "/collector.py"
RESULT = "/smartrun/result.json.gz"
TRACE_ID = "/smartrun/trace"
LINE_LENGTH = 1000
NO_ANSWER = (RunAnsibleModuleFail, AnsibleConnectionFailure, RuntimeError)  # RuntimeError comes from the thread pool.
NO_ANSWER_LIMIT = 3


class Trace:
    def __init__(self, duthosts):
        self.duthosts = list(duthosts)
        self.phase = None
        self.incomplete = set()
        self.no_answer = 0

    def on_all(self, function):
        with SafeThreadPoolExecutor(max_workers=8) as executor:
            for duthost in self.duthosts:
                executor.submit(function, duthost)

    def run(self, arguments):
        def run_on(duthost):
            # -I and -S keep the collector itself out of the trace.
            output = duthost.shell("python3 -IS {} {}".format(COLLECTOR, arguments))
            logger.info("smartrun %s %s: %s", duthost.hostname, arguments, output["stdout"])
        self.on_all(run_on)

    def mark(self, name):
        """Start a phase. If that fails, the phase before it goes on, so neither of the two can be trusted."""
        before, self.phase = self.phase, name
        if self.no_answer < NO_ANSWER_LIMIT:
            try:
                self.run("mark " + shlex.quote(name))
                self.no_answer = 0
                return
            except NO_ANSWER:
                logger.exception("smartrun could not start a phase")
                self.no_answer += 1
        self.incomplete |= {before, name} - {None}

    def idle(self, seconds):
        """Wait without test traffic; the empty commands show what Ansible itself touches."""
        self.mark("idle")
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for duthost in self.duthosts:
                duthost.shell("true")
            time.sleep(10)

    def begin(self):
        """Attach the probes, unless an earlier session did. Return True if this session did it."""
        command = "test ! -e {0} || python3 -IS {0} status".format(COLLECTOR)
        running = [d for d in self.duthosts if d.shell(command)["stdout"] == "running"]
        if len(running) == len(self.duthosts):
            return False
        for duthost in running:
            duthost.shell("python3 -IS {} stop".format(COLLECTOR))

        def copy_to(duthost):
            duthost.file(path=TARGET, state="directory")
            for path in sorted(PACK.iterdir()):
                duthost.copy(src=str(path), dest="{}/{}".format(TARGET, path.name))
        self.on_all(copy_to)
        self.run("install")
        self.run("start")
        self.on_all(lambda duthost: config_reload(duthost, config_source="config_db", safe_reload=True,
                                                  check_intf_up_ports=True, wait_for_bgp=True))
        self.idle(IDLE_FIRST)
        return True

    def save(self, config):
        """Write the results since the last save to the log and return what was tested."""
        self.run("save")
        duts = {}
        for duthost in self.duthosts:
            data = duthost.shell("base64 -w0 {}".format(RESULT), verbose=False)["stdout"]
            emit(config, duthost.hostname + ".json.gz", base64.b64decode(data, validate=True))
            facts = duthost.facts
            trace = duthost.shell("cat {}".format(TRACE_ID))["stdout"]
            status = duthost.shell("docker ps -a --format '{{.Names}} {{.Status}}'")["stdout_lines"]
            duts[duthost.hostname] = {
                "trace": trace, "os_version": duthost.os_version, "hwsku": facts["hwsku"], "platform": facts["platform"],
                "asic_type": facts["asic_type"], "containers": dict(line.split(" ", 1) for line in status)}
        return duts


def emit(config, name, data):
    """Write through the open log file of pytest; a second handle on the same file would be overwritten."""
    handler = config.pluginmanager.get_plugin("logging-plugin").log_file_handler
    text = base64.b64encode(data).decode()
    lines = [text[start:start + LINE_LENGTH] for start in range(0, len(text), LINE_LENGTH)]
    begin = "SMARTRUN BEGIN {} {} {}".format(name, hashlib.sha256(data).hexdigest(), len(data))
    handler.acquire()
    try:
        handler.stream.write("\n".join(["", begin, *lines, "SMARTRUN END " + name, ""]))
        handler.stream.flush()
    finally:
        handler.release()


def case_of(item):
    """Return the node ID from the sonic-mgmt folder on; item.nodeid depends on where pytest finds its root folder."""
    path = item.path.resolve().relative_to(HERE.parents[1]).as_posix()
    return path + "::" + item.nodeid.partition("::")[2]


def file_of(item):
    return case_of(item).partition("::")[0]


def current(config):
    return getattr(config, "smartrun_trace", None)


def pytest_configure(config):
    config.smartrun = {"first": False, "last": False, "incomplete": [], "saved": None, "duts": {}, "cases": {}, "files": []}


def pytest_collection_modifyitems(config, items):
    wanted = {"tests/" + case for case in SETTINGS["cases"]}
    files = {case.partition("::")[0] for case in wanted}
    dropped = [item for item in items if file_of(item) in files
               and not wanted & {case_of(item), case_of(item).partition("[")[0]}]
    if dropped:
        config.hook.pytest_deselected(items=dropped)
        items[:] = [item for item in items if item not in dropped]


@pytest.fixture(scope="session", autouse=True)
def smartrun_trace(duthosts, request):
    config = request.config
    trace = Trace(duthosts)
    config.smartrun["first"] = trace.begin()
    config.smartrun["last"] = "tests/" + SETTINGS["last_file"] in {file_of(item) for item in request.session.items}
    config.smartrun_trace = trace
    trace.mark(config.smartrun_item + "|setup")
    yield trace
    config.smartrun_trace = None
    try:
        if config.smartrun["last"]:
            trace.idle(IDLE_LAST)
        config.smartrun["duts"] = trace.save(config)
        config.smartrun["saved"] = True
        if config.smartrun["last"]:
            trace.run("stop")
    except NO_ANSWER:
        logger.exception("smartrun could not save; the next session on this testbed saves these phases too")
        config.smartrun["saved"] = config.smartrun["saved"] or False
    config.smartrun["incomplete"] = sorted(trace.incomplete)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_setup(item):
    # For the first case, the session fixture above sets the mark once the probes are attached.
    item.config.smartrun_item = case_of(item)
    if current(item.config) and not item.get_closest_marker("skip"):
        current(item.config).mark(case_of(item) + "|setup")
    yield


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    if current(item.config):
        current(item.config).mark(case_of(item) + "|call")
    yield
    if current(item.config):
        current(item.config).mark(case_of(item) + "|teardown")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    case = item.config.smartrun["cases"].setdefault(case_of(item), {})
    case[report.when] = {"outcome": report.outcome, "seconds": round(report.duration, 1)}


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session):
    """Runs last: when a session is cut short, pytest finishes the session fixture in this same hook."""
    config = session.config
    if config.option.collectonly or not session.items:
        return
    config.smartrun.update(
        files=sorted({file_of(item) for item in session.items}), settings=SETTINGS,
        random_seed=config.getoption("random_seed"),
        sha256={path.relative_to(HERE).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(HERE.rglob("*")) if path.is_file() and "__pycache__" not in path.parts})
    emit(config, "manifest.json", json.dumps(config.smartrun).encode())
