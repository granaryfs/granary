#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Read the version of the server executable from its Cargo compiler artifact."""

from pathlib import Path
import re
from runpy import run_path
import sys

read_build_output = run_path(str(Path(__file__).with_name("third-party-notices.py")))["read_build_output"]


def main(executable, build_output):
    """Print the version only if Cargo identifies the exact server binary."""
    try:
        _, artifacts = read_build_output(build_output, "granary-server")
        identities = [row["package_id"] for row in artifacts
                      if row["executable"] == executable and row["target"]["name"] == "granary-server"
                      and row["target"]["kind"] == ["bin"]]
        if len(identities) != 1:
            raise ValueError(f"expected one compiler artifact for {executable}, found {len(identities)}")
        match = re.fullmatch(r"path\+file://[^#]+#(?:granary-server@)?"
                             r"([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+\.[0-9]+)?)", identities[0])
        if match is None:
            raise ValueError(f"unsupported package ID {identities[0]!r}")
    except (OSError, ValueError, KeyError) as error:
        print(f"{build_output}: could not read the granary-server version: {error}", file=sys.stderr)
        return 1
    print(match[1])
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: python3 -I {Path(__file__).name} EXECUTABLE BUILD_OUTPUT", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], Path(sys.argv[2])))
