#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

"""
Sign OTA payload digests through the release's SigningServer, or for a
SoftHSM release through the backend-neutral Python PKCS#11 layer.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_SCRIPTS_DIR))

from signing import signing_helpers
from signing.avb_signing import SHA256_DIGEST_INFO_PREFIX
from signing.key_consistency import (
    require_matching_public_key,
    require_signature_from_public_key,
)
from signing.models import KeyReference, SignRequest


def write_signature_atomically(output: Path, signature: bytes) -> None:
    """
    Replace a payload signature only after writing it successfully.

    Args:
        output: Final signature destination.
        signature: Complete signature bytes to store.

    Returns:
        None.

    Raises:
        OSError: If the temporary or final output cannot be written.
    """
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=output.parent,
            prefix=f".{output.name}.",
            delete=False,
        ) as temporary:
            temporary.write(signature)
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary_path = Path(temporary.name)
        os.replace(temporary_path, output)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def package_key_path(key_path: Path) -> Path:
    """
    Return the package key that a payload signer's -inkey names.

    releasetools passes the package key with its private key suffix to
    a payload signer ("keys/0x2000.pk8") and without one to signapk's
    external signer ("keys/0x2000").

    Args:
        key_path: Key path supplied through ``-inkey``.

    Returns:
        ``key_path`` without a trailing ``.pk8``.
    """
    return Path(str(key_path).removesuffix(".pk8"))


def public_key_file(key_path: Path) -> Path:
    """
    Find the PEM public key of a package key.

    The key directory holds the public key of package key "keys/0x2000"
    as "keys/0x2000.pem".

    Args:
        key_path: Package key path from ``package_key_path()``.

    Returns:
        ``key_path`` if it is a file, otherwise ``key_path`` with
        ``.pem`` appended.
    """
    if key_path.is_file():
        return key_path
    return Path(f"{key_path}.pem")


def build_parser() -> argparse.ArgumentParser:
    """
    Build the OpenSSL-compatible payload-signer argument parser.

    Returns:
        Parser for the input, output, and key paths used by release tools.
    """
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "-in",
        dest="input_file",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "-out",
        dest="output_file",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "-inkey",
        dest="key_file",
        type=Path,
        required=True,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """
    Run the external OTA payload-signer protocol.

    Args:
        argv: OpenSSL-style arguments, defaulting to process arguments.

    Returns:
        Zero after writing the payload signature.

    Raises:
        OSError: If input, output, or the PKCS#11 tool cannot be accessed.
        ValueError: If the payload digest is invalid.
        RuntimeError: If PKCS11_VENDOR is yubihsm and the signing server
            does not sign.
    """
    args, _ = build_parser().parse_known_args(argv)
    digest = args.input_file.read_bytes()
    if len(digest) != 32:
        raise ValueError("payload SHA-256 digest must be exactly 32 bytes")
    key_path = package_key_path(args.key_file)
    public_key = public_key_file(key_path)
    key_name = signing_helpers.key_name_from_path(key_path, os.environ)
    digest_info = SHA256_DIGEST_INFO_PREFIX + digest

    def pkcs11_sign() -> bytes:
        signer = signing_helpers.pkcs11_signer_from_environment()
        reference = KeyReference(key_name, key_name)
        require_matching_public_key(signer, reference, public_key)
        return signer.sign(SignRequest(reference, digest_info, "rsa-pkcs"))

    signature = signing_helpers.sign(key_name, digest, pkcs11_sign)
    require_signature_from_public_key(public_key, digest_info, signature)
    write_signature_atomically(args.output_file, signature)
    return 0


if __name__ == "__main__":
    signing_helpers.run_helper(main)
