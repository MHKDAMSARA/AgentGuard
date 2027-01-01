from __future__ import annotations

import os
import sys

if os.name == "nt":
    from . import winproc as _impl
elif sys.platform == "darwin":
    from . import macproc as _impl
else:
    from . import linuxproc as _impl

iter_processes = _impl.iter_processes
get_cmdline = _impl.get_cmdline
terminate_tree = _impl.terminate_tree
now = getattr(_impl, "now", lambda: 0)
image_path = getattr(_impl, "image_path", lambda pid: "")

IS_WINDOWS = True
REAL_WINDOWS = os.name == "nt"
