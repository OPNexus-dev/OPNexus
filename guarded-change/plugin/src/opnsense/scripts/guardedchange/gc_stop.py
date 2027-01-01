#!/usr/local/bin/python3
"""Guarded Change: what the stop hooks run at shutdown/reboot (0.1.48). Gives the reserved space of a rollback back when the
disk is short (gc_common.release_at_shutdown). Deletes only Guarded Change's own reserve files; no journal is read, no lock
is taken, nothing is waited for without a limit."""
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gc_common as C  # noqa: E402

if __name__ == "__main__":
    C.release_at_shutdown()
