"""Synthetic hashlib samples. No checkout is sent to this container."""

import hashlib
import json
import os
import sys
import time

algorithm, encoding, copy_flag = sys.argv[1:]
if (sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13)
        or sys.platform != "linux" or os.uname().machine != "x86_64"
        or algorithm not in ("sha256", "sha384", "sha512")
        or encoding != "hex" or copy_flag not in ("true", "false")):
    raise ValueError("invalid Python benchmark")

factory = getattr(hashlib, algorithm)
copy = copy_flag == "true"
output = dict(algorithm=algorithm, encoding=encoding, copy=copy,
              toolchain="python" + sys.version.split()[0], cases=[])


def sample(operation, batch):
    cpu = time.process_time_ns()
    start = time.perf_counter_ns()
    for _ in range(batch):
        operation()
    elapsed = time.perf_counter_ns() - start
    return dict(latency_ns=elapsed, cpu_us=(time.process_time_ns() - cpu) // 1000)


def benchmark(size, batch):
    backing = bytearray(size * 2)
    view = memoryview(backing)[size // 2:size // 2 + size]
    view[:] = b"A" * size

    def before():
        return factory(view.obj).hexdigest()

    def after():
        return factory(bytes(view) if copy else view).hexdigest()

    if before() != factory(backing).hexdigest() or after() != factory(b"A" * size).hexdigest():
        raise ValueError("incorrect benchmark input")
    output.update(before_bytes=len(before()), after_bytes=len(after()))
    case = dict(view_bytes=view.nbytes, backing_bytes=len(backing), batch=batch,
                before=[], after=[])
    sample(before, batch)
    sample(after, batch)
    for trial in range(3):
        # Alternate the order after warm-up.
        if trial % 2 == 0:
            case["before"].append(sample(before, batch))
        case["after"].append(sample(after, batch))
        if trial % 2:
            case["before"].append(sample(before, batch))
    output["cases"].append(case)


benchmark(1024, 1024)
benchmark(1024 * 1024, 8)
print(json.dumps(output))
