"""Trusted Linux launch shim. Apply per-process ceilings before target startup."""
import os
import resource
import signal
import sys

LIMITS = (
    (resource.RLIMIT_AS, 768 * 1024**2, 768 * 1024**2),
    (resource.RLIMIT_CPU, 12, 13),
    (resource.RLIMIT_NOFILE, 256, 256),
    (resource.RLIMIT_CORE, 0, 0),
    (resource.RLIMIT_FSIZE, 0, 0),
)

def cap(kind, soft, hard):
    old_soft, old_hard = resource.getrlimit(kind)
    hard = min(hard, old_hard) if old_hard != resource.RLIM_INFINITY else hard
    soft = min(soft, hard)
    if old_soft != resource.RLIM_INFINITY:
        soft = min(soft, old_soft)
    resource.setrlimit(kind, (soft, hard))

if __name__ == '__main__':
    try:
        for kind, soft, hard in LIMITS:
            cap(kind, soft, hard)
        # Parent blocks these only during Popen to avoid losing its child handle.
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
        os.execv(sys.argv[1], sys.argv[1:])
    except Exception:
        os._exit(3)
