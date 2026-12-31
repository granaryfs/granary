#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Read the version of the server executable from its Cargo compiler artifact."""

from pathlib import Path
from runpy import run_path
import sys

executable_version = run_path(str(Path(__file__).with_name("third-party-notices.py")))["executable_version"]


def main(executable, build_output):
    """Print the version only if Cargo identifies the exact server binary."""
    try:
        version = executable_version(executable, build_output, "granary-server", "granary-server")
    except (OSError, ValueError, KeyError) as error:
        print(f"{build_output}: could not read the granary-server version: {error}", file=sys.stderr)
        return 1
    print(version)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: python3 -I {Path(__file__).name} EXECUTABLE BUILD_OUTPUT", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], Path(sys.argv[2])))
