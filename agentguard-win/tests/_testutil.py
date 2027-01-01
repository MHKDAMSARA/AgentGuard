import contextlib
import itertools
import os
import shutil
from pathlib import Path

_BASE = Path(__file__).resolve().parent.parent / ".tmp-tests"
_COUNTER = itertools.count()


@contextlib.contextmanager
def tmpdir():
    d = _BASE / ("t%d_%d" % (os.getpid(), next(_COUNTER)))
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True, exist_ok=True)
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)
