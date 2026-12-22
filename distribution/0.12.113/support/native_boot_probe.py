#!/usr/bin/env python3
"""Give the native controller one bounded startup grace period on Linux.

The three jobs still perform their own database work and report their own errors.
"""
from contextlib import closing
import http.client
import json
import signal
import sys
import time

GRACE = 20.0
MAX_BODY = 4096


class GraceExpired(Exception):
    pass


def expire(_signal, _frame):
    raise GraceExpired


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON field")
    return result


def invalid_number(_text):
    raise ValueError("Invalid JSON number")


def ready(timeout):
    """Only ask the local controller. Never follow redirects or print its reply."""
    try:
        with closing(http.client.HTTPConnection("127.0.0.1", 8080, timeout=timeout)) as conn:
            conn.request("GET", "/healthz")
            with conn.getresponse() as reply:
                if reply.status != 200:
                    return False
                length = reply.length
                if length is not None and length > MAX_BODY:
                    return False
                raw = reply.read(MAX_BODY + 1)
                if len(raw) > MAX_BODY or (length is not None and length != len(raw)):
                    return False
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_number)
        return isinstance(value, dict) and value.get("version") == "0.1.178" and value.get("status") == "ok"
    except (OSError, http.client.HTTPException, ValueError, RecursionError, OverflowError):
        return False


def main():
    deadline = time.monotonic() + GRACE
    # Socket timeouts alone reset after partial reads. Bound the entire request
    # loop as well, including HTTP header parsing and a slowly streaming body.
    previous = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, GRACE)
        while (remaining := deadline - time.monotonic()) > 0:
            if ready(min(1.0, remaining)) and time.monotonic() < deadline:
                return 0
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.5, remaining))
    except GraceExpired:
        pass
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    print("Native controller startup grace expired after 20s. Scheduled jobs will run.", file=sys.stderr)
    return 75


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Native controller startup probe failed")
