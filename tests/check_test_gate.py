#!/usr/bin/env python3
"""Run the real Makefile test and cleanup targets with disposable executables."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shell", default="sh")
    parser.add_argument("--makefile", type=Path, default=Path(__file__).resolve().parents[1] / "Makefile.in")
    args = parser.parse_args()
    sources = Path(__file__).resolve().parent.glob("*_test.cc")
    tests = sorted("tests/" + source.stem for source in sources)
    if len(tests) < 2:
        raise RuntimeError("expected at least two unit test sources")

    with tempfile.TemporaryDirectory(prefix="kmap-test-gate-") as tmp:
        directory = Path(tmp)
        (directory / "tests").mkdir()
        # Use existing dummy binaries, without configuring or building Kmap.
        # Suppress the dependency include and version preprocessor probe.
        make = ["make", "-s", "-f", str(args.makefile.resolve()), "-o", "makefile.dep",
                "CPP=true", "SHELL=" + args.shell, "PYTHON=./postcheck"]
        for test in tests:
            make.extend(["-o", test])
        for name in tests + ["postcheck"]:
            path = directory / name
            path.write_text('#!/bin/sh\nname=${0#./}\necho "$name" >> runs\n'
                            'if [ "$name" = "$FAIL_AT" ]; then exit 23; fi\n', encoding="utf-8")
            path.chmod(0o700)

        log = directory / "runs"

        def run(fail_at=""):
            log.write_text("", encoding="utf-8")
            result = subprocess.run(make + ["check-kmap"], cwd=directory,
                                    env=dict(os.environ, FAIL_AT=fail_at),
                                    capture_output=True, text=True, timeout=10)
            if bool(result.returncode) != bool(fail_at):
                raise RuntimeError(f"unexpected gate exit {result.returncode} for {fail_at!r}: "
                                   f"{result.stdout}{result.stderr}")
            return log.read_text(encoding="utf-8").splitlines()

        order = run()
        if sorted(order[:-1]) != tests or order[-1:] != ["postcheck"]:
            raise RuntimeError(f"check-kmap must run every unit and then the postcheck: {order}")
        for index in (0, len(order) - 2, len(order) - 1):
            if run(order[index]) != order[:index + 1]:
                raise RuntimeError(f"check-kmap did not stop at {order[index]}")

        subprocess.run(make + ["clean-tests"], cwd=directory, timeout=10, check=True)
        leftovers = [name for name in tests if (directory / name).exists()]
        if leftovers:
            raise RuntimeError(f"clean-tests missed {leftovers}")
    print(f"check-kmap gate: {len(tests)} units, fail-fast, postcheck and cleanup passed")


if __name__ == "__main__":
    main()
