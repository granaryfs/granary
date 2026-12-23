# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Stand-in executables shared by the script test suites."""


def write_executable(path, contents, mode):
    """Write CONTENTS, the whole file with its shebang, to PATH and set its permission bits to MODE."""
    path.write_text(contents)
    path.chmod(mode)
