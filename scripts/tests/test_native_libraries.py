#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

from __future__ import annotations

from pathlib import Path

from signing.native_libraries import find_library


def test_find_library_uses_the_first_installed_candidate(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first.so"
    second = tmp_path / "second.so"
    second.touch()
    paths = (str(first), str(second))

    assert find_library(paths) == str(second)

    first.touch()

    assert find_library(paths) == str(first)


def test_find_library_returns_none_when_no_candidate_exists(
    tmp_path: Path,
) -> None:
    assert find_library((str(tmp_path / "missing.so"),)) is None
