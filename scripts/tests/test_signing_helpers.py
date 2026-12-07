#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

from __future__ import annotations

import fcntl
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import (
    APKSIGNER_SIGNING_HELPER,
    PAYLOAD_SIGNER,
    SIGNING_HELPER,
    install_executable,
    load_script,
    run,
    stub,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from signing import signing_helpers
from software_rsa import avb_input


@pytest.fixture
def failing_pkcs11_tool(tmp_path: Path) -> Path:
    """Emit the connector-failure message the interceptor recognizes."""
    return install_executable(
        tmp_path / "failing-pkcs11-tool",
        "#!/bin/sh\necho 'Connector operation failed: simulated' >&2\nexit 1\n",
    )


def helper_environment(tool: Path) -> dict[str, str]:
    """Configure the signing helpers to invoke one test PKCS#11 tool."""
    return {
        "PKCS11_MODULE": "/dev/null",
        "PKCS11_TOOL_BIN": str(tool),
        "KEY_DIR": "keys/",
    }


def test_avb_helper_preserves_provider_stderr(
    failing_pkcs11_tool: Path,
) -> None:
    result = run(
        [SIGNING_HELPER, "SHA256_RSA2048", "keys/0x2000.pem"],
        env=helper_environment(failing_pkcs11_tool),
        input=avb_input(bytes(range(32))),
        check=False,
        text=False,
    )

    assert result.returncode != 0
    assert b"Connector operation failed: simulated" in result.stderr
    assert b"Traceback" not in result.stderr


def test_payload_helper_preserves_provider_stderr(
    tmp_path: Path,
    failing_pkcs11_tool: Path,
) -> None:
    digest = tmp_path / "digest.bin"
    output = tmp_path / "signature.bin"
    digest.write_bytes(bytes(range(32)))
    result = run(
        [
            PAYLOAD_SIGNER,
            "-in",
            digest,
            "-out",
            output,
            "-inkey",
            "keys/0x2000.pem",
        ],
        env=helper_environment(failing_pkcs11_tool),
        check=False,
        text=False,
    )

    assert result.returncode != 0
    assert b"Connector operation failed: simulated" in result.stderr
    assert b"Traceback" not in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("server", (False, True), ids=("unset", "unreachable"))
@pytest.mark.parametrize("helper", ("avb", "payload", "apksigner"))
def test_yubihsm_helper_fails_without_the_signing_server(
    tmp_path: Path,
    helper: str,
    server: bool,
) -> None:
    called = tmp_path / "pkcs11-tool-called"
    tool = install_executable(
        tmp_path / "pkcs11-tool",
        f"#!/bin/sh\ntouch {called}\nexit 1\n",
    )
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "0x2000.x509.pem").write_text("certificate")
    digest = tmp_path / "digest.bin"
    digest.write_bytes(bytes(range(32)))
    commands: dict[str, list[str | Path]] = {
        "avb": [SIGNING_HELPER, "SHA256_RSA2048", "keys/0x2000.pem"],
        "payload": [
            PAYLOAD_SIGNER,
            "-in",
            digest,
            "-out",
            tmp_path / "signature.bin",
            "-inkey",
            "keys/0x2000",
        ],
        "apksigner": [APKSIGNER_SIGNING_HELPER, "sha256-rsa-pkcs", "0x2000"],
    }
    environment = {
        "PKCS11_VENDOR": "yubihsm",
        "PKCS11_MODULE": "/dev/null",
        "PKCS11_TOOL_BIN": str(tool),
        "KEY_DIR": "keys/",
    }
    if server:
        environment["SIGNING_SERVER_SOCKET"] = str(tmp_path / "none.sock")

    result = run(
        commands[helper],
        cwd=tmp_path,
        env=environment,
        input=avb_input(bytes(range(32))),
        check=False,
        text=False,
    )

    assert result.returncode == 1
    assert b"The signing server did not sign with 0x2000" in result.stderr
    assert b"Traceback" not in result.stderr
    assert not called.exists()


def test_avb_helper_refuses_a_signature_that_does_not_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helper = load_script(SIGNING_HELPER)
    public_key = tmp_path / "rsa-2048.pub.pem"
    public_key.write_bytes(
        rsa.generate_private_key(65537, 2048)
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )
    data = avb_input(hashlib.sha256(b"vbmeta").digest())
    monkeypatch.setattr(
        helper.signing_helpers,
        "pkcs11_signer_from_environment",
        stub(SimpleNamespace(sign=stub(bytes(256)))),
    )
    monkeypatch.setattr(helper, "require_matching_public_key", stub(None))
    monkeypatch.setattr(helper.sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))

    with pytest.raises(ValueError, match="does not verify"):
        helper.main(["SHA256_RSA2048", str(public_key)])


@pytest.mark.parametrize("size", (0, 31, 33))
def test_payload_helper_rejects_invalid_digest_size(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    size: int,
) -> None:
    helper = load_script(PAYLOAD_SIGNER)
    digest = tmp_path / "digest.bin"
    output = tmp_path / "signature.bin"
    digest.write_bytes(b"x" * size)
    monkeypatch.setattr(
        helper.signing_helpers,
        "pkcs11_signer_from_environment",
        object,
    )
    monkeypatch.setattr(helper, "require_matching_public_key", stub(None))

    with pytest.raises(ValueError, match="exactly 32 bytes"):
        helper.main(
            [
                "-in",
                str(digest),
                "-out",
                str(output),
                "-inkey",
                "keys/ota.pem",
            ],
        )
    assert not output.exists()


def test_payload_signer_refuses_a_signature_that_does_not_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helper = load_script(PAYLOAD_SIGNER)
    public_key = tmp_path / "ota.pem"
    public_key.write_bytes(
        rsa.generate_private_key(65537, 2048)
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )
    digest = tmp_path / "digest.bin"
    digest.write_bytes(hashlib.sha256(b"payload").digest())
    output = tmp_path / "signature.bin"
    monkeypatch.delenv("SIGNING_SERVER_SOCKET", raising=False)
    monkeypatch.setenv("DEBUG_PAYLOAD_SIGNER", "n")
    monkeypatch.setattr(
        helper.signing_helpers,
        "pkcs11_signer_from_environment",
        stub(SimpleNamespace(sign=stub(bytes(256)))),
    )
    monkeypatch.setattr(helper, "require_matching_public_key", stub(None))

    with pytest.raises(ValueError, match="does not verify"):
        helper.main(
            [
                "-in",
                str(digest),
                "-out",
                str(output),
                "-inkey",
                str(public_key),
            ],
        )
    assert not output.exists()


@pytest.mark.parametrize(
    "contents",
    (b"not a key\n", b"\x30\x82\x01\x22"),
    ids=("text", "der"),
)
def test_avb_helper_names_a_key_file_it_cannot_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    contents: bytes,
) -> None:
    helper = load_script(SIGNING_HELPER)
    public_key = tmp_path / "rsa-2048.pub.pem"
    public_key.write_bytes(contents)
    data = avb_input(hashlib.sha256(b"vbmeta").digest())
    monkeypatch.setattr(
        helper.signing_helpers,
        "pkcs11_signer_from_environment",
        stub(SimpleNamespace(sign=stub(bytes(256)))),
    )
    monkeypatch.setattr(helper, "require_matching_public_key", stub(None))
    monkeypatch.setattr(helper.sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))

    with pytest.raises(ValueError, match="holds no usable PEM public key"):
        helper.main(["SHA256_RSA2048", str(public_key)])


def lock_is_held(path: Path) -> bool:
    with path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True

        fcntl.flock(lock, fcntl.LOCK_UN)
        return False


def test_softhsm_signature_holds_the_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock_path = tmp_path / ".local/share/softhsm/signing.lock"
    monkeypatch.delenv("SIGNING_SERVER_SOCKET", raising=False)
    monkeypatch.setenv("PKCS11_VENDOR", "softhsm")
    monkeypatch.setenv("HOME", str(tmp_path))
    held_while_signing: list[bool] = []

    def pkcs11_sign() -> bytes:
        held_while_signing.append(lock_is_held(lock_path))
        return b"signature"

    signature = signing_helpers.sign("releasekey", b"digest", pkcs11_sign)

    assert signature == b"signature"
    assert held_while_signing == [True]
    assert not lock_is_held(lock_path)
