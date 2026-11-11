#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

_LIBRARY_DIRS = tuple(
    Path(f"/usr{prefix}/lib{arch}")
    for prefix in ("/local", "")
    for arch in ("/x86_64-linux-gnu", "/aarch64-linux-gnu", "64", "")
)

SOFTHSM_MODULE_PATHS = tuple(
    str(directory / subdirectory / "libsofthsm2.so")
    for directory in _LIBRARY_DIRS
    for subdirectory in ("pkcs11", "softhsm", "")
)

OPENSSL_ENGINE_PATHS = tuple(
    str(directory / "engines-3" / filename)
    for directory in _LIBRARY_DIRS
    for filename in ("libpkcs11.so", "pkcs11.so")
)


def find_library(paths: Sequence[str]) -> str | None:
    return next((path for path in paths if Path(path).is_file()), None)
