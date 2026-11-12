#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from conftest import (
    PKCS11_ENGINE,
    SOFTHSM_KEY_ID,
    SOFTHSM_KEY_LABEL,
    SOFTHSM_MODULE,
    SOFTHSM_TOKEN_LABEL,
    SOFTHSM_USER_PIN,
    assert_certificate_of,
    install_executable,
    require_softhsm,
    run,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from signing.models import (
    KeyReference,
    KeySpec,
    SignRequest,
)
from signing.pkcs11 import Pkcs11Backend, Pkcs11Config
from software_rsa import der_public_key


@pytest.fixture
def pkcs11_token(
    softhsm_rsa_key: tuple[dict[str, str], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Pkcs11Backend, dict[str, str], Path]:
    require_softhsm(engine=True)
    environment, public_key = softhsm_rsa_key
    monkeypatch.setenv("SOFTHSM2_CONF", environment["SOFTHSM2_CONF"])
    backend = Pkcs11Backend(
        Pkcs11Config(
            module=SOFTHSM_MODULE,
            pin=SOFTHSM_USER_PIN,
            token_label=SOFTHSM_TOKEN_LABEL,
            openssl_engine=PKCS11_ENGINE,
            certificate_days=1,
        ),
    )
    return backend, environment, public_key


def test_pkcs11_raw_rsa_signing_contract(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, _, public_key = pkcs11_token
    digest = bytes(range(32))
    reference = KeyReference(SOFTHSM_KEY_ID, SOFTHSM_KEY_LABEL)

    signature = backend.sign(SignRequest(reference, digest, "rsa-pkcs"))

    recovered = der_public_key(public_key).recover_data_from_signature(
        signature,
        padding.PKCS1v15(),
        None,
    )
    assert recovered == digest


def test_pkcs11_raw_rsa_signing_contract_rejects_missing_key(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, _, _ = pkcs11_token
    reference = KeyReference("0xffff", SOFTHSM_KEY_LABEL)

    with pytest.raises(subprocess.CalledProcessError):
        backend.sign(SignRequest(reference, bytes(range(32)), "rsa-pkcs"))


def test_pkcs11_backend_discovers_objects(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, _, _ = pkcs11_token
    reference = KeyReference(SOFTHSM_KEY_ID, SOFTHSM_KEY_LABEL)

    assert backend.key_exists(reference)
    assert not backend.certificate_exists(reference)


def test_pkcs11_backend_rejects_invalid_id_and_mechanism(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, _, _ = pkcs11_token
    invalid_id = KeyReference("0x123", SOFTHSM_KEY_LABEL)
    valid = KeyReference(SOFTHSM_KEY_ID, SOFTHSM_KEY_LABEL)

    with pytest.raises(ValueError, match="invalid PKCS#11 key ID"):
        backend.key_exists(invalid_id)
    with pytest.raises(
        ValueError,
        match="unsupported PKCS#11 signing mechanism",
    ):
        backend.sign(SignRequest(valid, b"data", "md5"))


@pytest.mark.parametrize("key_size", (2048, 3072))
def test_pkcs11_key_generation_contract(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
    tmp_path: Path,
    key_size: int,
) -> None:
    backend, _, _ = pkcs11_token
    reference = KeyReference("0x3000", "generated-key")
    backend.generate_key(KeySpec(reference, key_size, exportable=True))

    assert backend.key_exists(reference)
    public_key = tmp_path / "generated-public.der"
    public_key.write_bytes(backend.export_public_key(reference))
    details = run(
        [
            "openssl",
            "pkey",
            "-pubin",
            "-inform",
            "DER",
            "-in",
            public_key,
            "-text",
            "-noout",
        ],
    )
    assert f"Public-Key: ({key_size} bit)" in details.stdout


def token_object_ids(environment: dict[str, str], key_id: str) -> list[str]:
    listing = run(
        [
            "pkcs11-tool",
            "--module",
            SOFTHSM_MODULE,
            "--token-label",
            SOFTHSM_TOKEN_LABEL,
            "--pin",
            "env:PKCS11_PIN",
            "--list-objects",
        ],
        env=environment,
    )
    # OpenSC before 0.24 does not filter object listings by ID.
    expected = key_id.removeprefix("0x").lower()
    matching_ids: list[str] = []
    for line in listing.stdout.splitlines():
        field, _, value = line.partition(":")
        if field.strip() != "ID":
            continue

        object_id = value.strip().lower()
        if object_id == expected:
            matching_ids.append(object_id)

    return matching_ids


def test_pkcs11_backend_rejects_duplicate_key_ids(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, environment, _ = pkcs11_token
    reference = KeyReference("0x3000", "generated-key")
    spec = KeySpec(
        reference,
        2048,
        exportable=True,
    )
    backend.generate_key(spec)
    public_key = backend.export_public_key(reference)

    with pytest.raises(ValueError, match="key already exists: 0x3000"):
        backend.generate_key(spec)

    assert backend.export_public_key(reference) == public_key
    assert len(token_object_ids(environment, "0x3000")) == 2


@pytest.mark.parametrize(
    ("key_id", "key_size"),
    (
        (SOFTHSM_KEY_ID, 2048),
        ("0x2100", 3072),
    ),
)
def test_pkcs11_certificate_contract(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
    tmp_path: Path,
    key_id: str,
    key_size: int,
) -> None:
    backend, _, _ = pkcs11_token
    reference = KeyReference(key_id, SOFTHSM_KEY_LABEL)
    spec = KeySpec(reference, key_size)
    if key_id != SOFTHSM_KEY_ID:
        backend.generate_key(spec)
    subject = "/C=US/O=Calyx Institute/CN=Shared PKCS11 certificate"
    certificate = tmp_path / "certificate.pem"
    certificate.write_bytes(backend.generate_certificate(spec, subject))

    assert backend.certificate_exists(reference)
    assert_certificate_of(
        serialization.load_der_public_key(backend.export_public_key(reference)),
        certificate,
        "CN=Shared PKCS11 certificate,O=Calyx Institute,C=US",
    )
    verified = run(
        ["openssl", "verify", "-CAfile", certificate, certificate],
        check=False,
    )
    assert verified.returncode == 0, verified.stderr


def test_pkcs11_backend_rejects_duplicate_certificates(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, environment, _ = pkcs11_token
    reference = KeyReference(SOFTHSM_KEY_ID, SOFTHSM_KEY_LABEL)
    spec = KeySpec(reference, 2048)
    first = backend.generate_certificate(spec, "/CN=First certificate")

    with pytest.raises(ValueError, match="certificate already exists"):
        backend.generate_certificate(spec, "/CN=Second certificate")

    stored = run(
        [
            "pkcs11-tool",
            "--module",
            SOFTHSM_MODULE,
            "--token-label",
            SOFTHSM_TOKEN_LABEL,
            "--pin",
            "env:PKCS11_PIN",
            "--read-object",
            "--type",
            "cert",
            "--id",
            SOFTHSM_KEY_ID.removeprefix("0x"),
        ],
        env=environment,
        text=False,
    )
    stored_pem = run(
        ["openssl", "x509", "-inform", "DER", "-outform", "PEM"],
        input=stored.stdout,
        text=False,
    )
    assert stored_pem.stdout == first


def test_backend_refuses_a_key_id_whose_private_key_exists(
    pkcs11_token: tuple[Pkcs11Backend, dict[str, str], Path],
) -> None:
    backend, environment, _ = pkcs11_token
    reference = KeyReference("0x3003", "private-key-exists-check")
    spec = KeySpec(reference, 2048)
    backend.generate_key(spec)
    run(
        [
            "pkcs11-tool",
            "--module",
            SOFTHSM_MODULE,
            "--token-label",
            SOFTHSM_TOKEN_LABEL,
            "--pin",
            "env:PKCS11_PIN",
            "--delete-object",
            "--type",
            "pubkey",
            "--id",
            "3003",
        ],
        env=environment,
    )

    with pytest.raises(ValueError, match="key already exists: 0x3003"):
        backend.generate_key(spec)

    assert len(token_object_ids(environment, "0x3003")) == 1


@pytest.mark.parametrize(
    ("listing", "listed"),
    (
        (b"Private Key Object; RSA\n  ID:         2000\n", True),
        (b"Certificate Object\n  ID:         8192 (0x20:00)\n", True),
        (b"Private Key Object; RSA\n  ID:         3000\n", False),
        (b"Certificate Object\n  label: releasekey\n", False),
    ),
    ids=("plain", "annotated", "other-id", "no-id"),
)
def test_listing_must_name_the_requested_id(
    tmp_path: Path,
    listing: bytes,
    listed: bool,
) -> None:
    (tmp_path / "listing").write_bytes(listing)
    tool = install_executable(
        tmp_path / "pkcs11-tool",
        f"#!/bin/sh\ncat {tmp_path / 'listing'}\n",
    )
    backend = Pkcs11Backend(
        Pkcs11Config(module=Path("/dev/null"), tool=str(tool)),
    )

    assert backend.key_exists(KeyReference("0x2000", "")) is listed
