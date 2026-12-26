#!/usr/bin/env python3
"""Check production fatal diagnostics in isolated output-table subprocesses."""
from pathlib import Path
import subprocess


def main():
    binary = Path(__file__).resolve().with_name("output_table_test")
    cases = {
        "dimensions": "Invalid output table dimensions: -1 x 2",
        "capacity": "Invalid output table dimensions: 2147483647 x 2147483647",
        "format": "Formatted output table items are limited to 4095 bytes.",
    }
    for mode, message in cases.items():
        result = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=10)
        if result.returncode != 1 or message not in result.stderr.splitlines():
            raise RuntimeError(f"{mode}: expected exit 1 and {message!r}, "
                               f"got {result.returncode} and {result.stderr!r}")
    print(f"output table: {len(cases)} fatal diagnostics passed")


if __name__ == "__main__":
    main()
