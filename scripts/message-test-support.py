# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Markdown fixtures shared by the message and landing test suites."""


def gfm_container_summaries(summary):
    return (
        f"{summary}\n2. Example\n\n   ~~~sh\necho example\n~~~",
        f"{summary}\n\n-\n  ~~~sh\n  make test\n    ~~~",
    )
