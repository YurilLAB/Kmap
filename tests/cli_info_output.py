#!/usr/bin/env python3
"""Check help and version output with successful and failing stdout."""
import argparse
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = str(parser.parse_args().binary.resolve())
    env = os.environ.copy()
    env.pop("KMAP_ARGS", None)

    def run(*args, stdout=subprocess.PIPE, unbuffered=False):
        command = [binary, *args]
        if unbuffered:
            command = ["stdbuf", "-o0", *command]
        return subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                              stderr=subprocess.PIPE, timeout=10)

    for name, options, marker in (
        ("help", ("-h", "--help"), b"Usage: kmap "),
        ("help", ("--help-data",), b"Kmap saved data"),
        ("version", ("-V", "--version"), b"Kmap version "),
    ):
        expected = run(options[0])
        if expected.returncode or marker not in expected.stdout or expected.stderr:
            raise RuntimeError(f"{options[0]} failed: {expected.returncode} {expected.stderr!r}")
        for option in options:
            normal = run(option)
            if normal.returncode or normal.stdout != expected.stdout or normal.stderr:
                raise RuntimeError(f"{option} differs from {options[0]}")
            # A short buffered write can fail only at fflush. With buffering
            # off, writes fail earlier and fflush itself can report success.
            for unbuffered in (False, True):
                with open("/dev/full", "wb") as full:
                    failure = run(option, stdout=full, unbuffered=unbuffered)
                message = f"Failed to write {name} output".encode()
                if failure.returncode != 1 or message not in failure.stderr:
                    raise RuntimeError(f"{option} unbuffered={unbuffered}: "
                                       f"exit {failure.returncode}, stderr {failure.stderr!r}")

    quiet = run("-v0", "--version")
    if quiet.returncode or quiet.stdout or quiet.stderr:
        raise RuntimeError("quiet version output changed")
    print("help and version: aliases, quiet mode, buffered and immediate write errors passed")


if __name__ == "__main__":
    main()
