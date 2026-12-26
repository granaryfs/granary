# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Print the options of the FUSE mount at a path, or exit 3 if there is none.

No built tool prints parsed mount rows, so this applies the rules of
mountinfo_rows_at in granary-fuse, and test-mount-capability-probe.py holds it
to that parser's own seeds. A table that cannot be read, holds no row, or has a
line that is not a complete row exits 1: only a whole table without the mount
means that nothing is mounted there.
"""

import os
import re
import sys
from typing import NamedTuple


class Row(NamedTuple):
    point: bytes
    options: bytes
    fstype: bytes
    super_options: bytes

    @property
    def fuse(self):
        return self.fstype == b"fuse" or self.fstype.startswith(b"fuse.")


def unescape(field):
    r"""Decode a mount point, in which every backslash must open a \ooo byte."""
    if re.search(rb"\\(?![0-3][0-7][0-7])", field):
        raise ValueError(f"malformed escape in mount point {field!r}")
    return re.sub(rb"\\([0-3][0-7][0-7])", lambda m: bytes([int(m.group(1), 8)]), field)


def is_u32(field):
    """Whether the field is an unsigned 32-bit decimal integer."""
    return re.fullmatch(rb"[0-9]+", field) is not None and int(field) < 1 << 32


def parse_row(line):
    """Parse one line, given without its newline, as a complete mountinfo row."""
    fields = line.split(b" ")
    separator = fields.index(b"-") if b"-" in fields else 0
    device = fields[2].split(b":") if len(fields) > 2 else []
    if not (separator >= 6 and len(fields) >= separator + 4
            and is_u32(fields[0]) and is_u32(fields[1]) and len(device) == 2 and all(map(is_u32, device))
            and fields[3] and fields[4].startswith(b"/")
            and fields[5].split(b",")[0] in (b"ro", b"rw")):
        raise ValueError(f"not a complete mountinfo row: {line!r}")
    return Row(unescape(fields[4]), fields[5], fields[separator + 1], fields[separator + 3])


def parse_table(table):
    """Parse every row of a mountinfo table, refusing one that is torn or empty."""
    *lines, rest = table.split(b"\n")
    if rest:
        raise ValueError("the mount table does not end with a newline")
    rows = [parse_row(line) for line in lines if line]
    if not rows:
        raise ValueError("the mount table holds no row")
    return rows


def main():
    target = os.fsencode(sys.argv[1])
    try:
        with open("/proc/self/mountinfo", "rb") as table:
            rows = parse_table(table.read())
    except (OSError, ValueError) as error:
        sys.exit(f"could not read the mount table: {error}")
    for row in rows:
        if row.point == target and row.fuse:
            sys.stdout.buffer.write(b" ".join((row.options, row.fstype, row.super_options)) + b"\n")
            return
    sys.exit(3)


if __name__ == "__main__":
    main()
