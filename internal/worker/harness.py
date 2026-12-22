"""Trusted supervisor code. Supplied over stdin in a new offline container."""

import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import sys
import time
import unittest

if (sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13)
        or sys.platform != "linux" or os.uname().machine != "x86_64"):
    raise RuntimeError("unsupported Python runtime")

TOOLCHAIN = "python" + sys.version.split()[0]


def load_exact(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(source, test):
    oracle = load_exact("_ciphermend_oracle", test)
    subject = load_exact("_ciphermend_subject", source)
    result = oracle.TestDigestContract(subject)
    if type(result) is not bool:
        raise ValueError("missing regression verdict")
    # Also exercise the public unittest entry point on the same bytes.
    # A missing import or test error is never an expected baseline failure.
    if hasattr(oracle, "TestCiphermendDigest"):
        suite = unittest.TestLoader().loadTestsFromModule(oracle)
        report = unittest.TestResult()
        suite.run(report)
        if (report.testsRun != 1 or report.errors or report.skipped
                or report.expectedFailures or report.unexpectedSuccesses
                or len(report.failures) != int(not result)):
            raise ValueError("unittest disagrees with regression hook")
    return result


def regression(source, test):
    # Neither an exception nor a falsey substitute can count as a negative.
    passed = check(source, test)
    print(TOOLCHAIN, "pass" if passed else "fail")


def suite(paths):
    # This process runs only ordinary repository tests and prior regressions.
    # The new regression runs in a separate container on each side.
    root = Path.cwd()
    sys.path.extend([str(root), str(root / "src")])
    ids = []

    class Results(unittest.TestResult):
        def startTest(self, test):
            ids.append(test.id())
            super().startTest(test)

    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):
        for name in paths:
            path = Path(name)
            if path.stem.startswith("test_") and path.stem.endswith("_ciphermend"):
                stem = path.stem[len("test_"):-len("_ciphermend")]
                if not check(path.with_name(stem + ".py"), path):
                    raise ValueError("previous regression failed")
                ids.append(name)
                continue

            module = importlib.import_module(".".join(path.with_suffix("").parts))
            if Path(module.__file__).resolve() != root / path:
                raise ValueError("wrong test module")
            if any(key.startswith("test") and callable(value)
                   for key, value in vars(module).items()):
                raise ValueError("unsupported standalone tests")
            for key, value in vars(module).items():
                if (key.startswith("Test") and isinstance(value, type)
                        and not issubclass(value, unittest.TestCase)
                        and any(method.startswith("test") for method in dir(value))):
                    raise ValueError("unsupported class-based tests")
            tests = unittest.TestLoader().loadTestsFromModule(module)
            count = tests.countTestCases()
            result = Results()
            tests.run(result)
            if (not count or result.testsRun != count or not result.wasSuccessful()
                    or result.skipped or result.expectedFailures or result.unexpectedSuccesses):
                raise ValueError("missing, skipped or failing tests")

    fingerprint = hashlib.sha256(json.dumps(sorted(ids)).encode()).hexdigest()
    print(TOOLCHAIN, len(ids), fingerprint)


def measure():
    # Fresh container. Compile without importing repository modules. Count
    # actual .pyc bytes, including headers, outside the repository tree.
    output = Path("/tmp/ciphermend.pyc")
    size = 0
    start = time.perf_counter_ns()
    for path in sorted(Path(".").rglob("*.py")):
        if path.is_file():
            py_compile.compile(str(path), cfile=str(output), doraise=True)
            size += output.stat().st_size
    elapsed = time.perf_counter_ns() - start
    cgroup = Path("/sys/fs/cgroup")
    peak = int((cgroup / "memory.peak").read_text())
    cpu = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
    print(TOOLCHAIN, elapsed, int(cpu["usage_usec"]), peak, size)
