"""Linux exec wrapper: Xray cannot outlive its supervising agent.

Do not replace this with preexec_fn: the supervisor also has an HTTPS thread.
The wrapper runs before exec in a fresh, single-threaded interpreter instead.
"""

import ctypes
import os
import signal
import sys


def main() -> int:
    if sys.platform != "linux" or len(sys.argv) < 4:
        return 125
    try:
        parent = int(sys.argv[1])
        binary = sys.argv[2]
        if parent <= 1 or not os.path.isabs(binary):
            return 125
        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_PDEATHSIG. SIGKILL also closes already authenticated streams.
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
            return 125
        # Handles a parent death between fork/exec and setting PDEATHSIG.
        if os.getppid() != parent:
            return 125
        os.execv(binary, [binary, *sys.argv[3:]])
    except (OSError, ValueError):
        return 125
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
