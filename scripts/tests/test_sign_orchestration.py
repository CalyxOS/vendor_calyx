#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

from __future__ import annotations

import hashlib
import os
import signal
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path

import pytest
from conftest import (
    BUILD_NUMBER,
    SCRIPTS_DIR,
    YUBIHSM_WRAP_ID,
    back_up_yubihsm_key_and_certificate,
    default_signal_dispositions,
    file_tree,
    install_executable,
    run,
    shipped_metadata,
)
from signing.release_execution import Abort
from signing.sign_environment import YubiHsmVendor
from signing.sign_orchestration import (
    SignDone,
    SignOrchestrator,
    SignStepError,
    load_devices_file,
)
from yubihsm.defs import COMMAND, OBJECT
from yubihsm_emulator import Connector, self_signed_certificate

OLD_BUILD_NUMBER = "2026081400"

FAKE_RELEASE_SH = """\
#!/bin/sh
set -e
device="$1"
case " ${REQUIRE_IMPORTED_KEY:-} " in
  *" $device="*)
    key_id=${REQUIRE_IMPORTED_KEY#*$device=}
    key_id=${key_id%% *}
    yubihsm-has-key "$key_id"
    ;;
esac
mkdir -p "out/release-$device-$BUILD_NUMBER"
printf '%s' "signed-$device-$BUILD_NUMBER" \\
  > "out/release-$device-$BUILD_NUMBER/output.bin"
"""

YUBIHSM_HAS_KEY = f"""#!{sys.executable}
import os
import sys

from yubihsm import YubiHsm
from yubihsm.defs import OBJECT

session = YubiHsm.connect(
    os.environ["YUBIHSM_CONNECTOR"]
).create_session_derived(
    int(os.environ["YUBIHSM_AUTHKEY"], 16), os.environ["YUBIHSM_PASSWORD"]
)
found = session.list_objects(
    object_id=int(sys.argv[1], 16), object_type=OBJECT.ASYMMETRIC_KEY
)
session.close()
sys.exit(0 if found else 1)
"""

FAKE_GENERATE_DELTA_SH = """\
#!/bin/sh
set -e
out="archive/release-$1-$3"
printf '%s' "delta-$1-$2-$3" > "$out/$1-incremental-$2-$3.zip"
"""

FAKE_DF = """\
#!/bin/sh
case "$1" in
  --output=avail) printf 'Avail\\n%s\\n' "${FAKE_DF_AVAIL:-1073741824000}" ;;
  *) printf 'Filesystem Size Used Avail Use%% Mounted on\\n' ;;
esac
"""


@pytest.fixture
def sign_tree(tmp_path: Path) -> Path:
    """
    A work directory next to fake release.sh and generate_delta.sh, so
    that `python3 -m signing sign-orchestrate` runs end to end against
    them.
    """
    install_executable(tmp_path / "fakes" / "release.sh", FAKE_RELEASE_SH)
    install_executable(
        tmp_path / "fakes" / "generate_delta.sh",
        FAKE_GENERATE_DELTA_SH,
    )
    install_executable(tmp_path / "bin" / "df", FAKE_DF)
    work = tmp_path / "work"
    (work / "tmp").mkdir(parents=True)
    return work


def _write_target_files(work: Path, device: str, build: str) -> None:
    filename = f"calyx_{device}-target_files-{build}.zip"
    (work / filename).write_bytes(b"")
    (work / f"{filename}.sha256sum").write_text(
        f"{hashlib.sha256(b'').hexdigest()}  {filename}\n",
    )


@pytest.mark.parametrize("checksum", (None, "", "invalid\n", "0" * 64))
def test_sign_orchestrate_refuses_unverified_target_files(
    sign_tree: Path,
    checksum: str | None,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    filename = f"calyx_bramble-target_files-{BUILD_NUMBER}.zip"
    checksum_file = sign_tree / f"{filename}.sha256sum"
    if checksum is None:
        checksum_file.unlink()
    else:
        checksum_file.write_text(checksum)

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y"},
    )

    assert result.returncode == 1
    assert filename in result.stderr
    assert result.stderr.startswith("error: ")
    assert (
        "Refusing to sign target files that failed verification."
        in result.stderr
    )
    assert "Ready?" not in result.stdout
    assert not (sign_tree / "archive").exists()


def _archive_previous_build(work: Path, device: str, build: str) -> None:
    directory = work / "archive" / f"release-{device}-{build}"
    directory.mkdir(parents=True)
    (directory / f"{device}-target_files-{build}.zip").write_bytes(b"")


def _sign_orchestrate_command(
    work: Path,
    devices: tuple[str, ...] | None,
    environment: Mapping[str, str | None] | None,
) -> tuple[list[str | Path], dict[str, str]]:
    devices_file = work / "devices"
    if devices is not None:
        devices_file.write_text(f"devices=({' '.join(devices)})\n")
    command: list[str | Path] = [
        sys.executable,
        "-m",
        "signing",
        "sign-orchestrate",
        "--metadata",
        SCRIPTS_DIR / "metadata.py",
        "--devices-file",
        devices_file,
        "--release-script",
        work.parent / "fakes" / "release.sh",
        "--generate-delta-script",
        work.parent / "fakes" / "generate_delta.sh",
    ]
    variables = {
        **os.environ,
        "PATH": f"{work.parent / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "PYTHONPATH": str(SCRIPTS_DIR),
        "TMPDIR": str(work / "tmp"),
        "PKCS11_VENDOR": "",
        "BUILD_NUMBER": BUILD_NUMBER,
        "PREV_BUILD_NUMBER": "",
        "NUM_SIGN_JOBS": "2",
        "NUM_INCREMENTAL_JOBS": "2",
        **(environment or {}),
    }
    return command, {
        name: value for name, value in variables.items() if value is not None
    }


def run_sign_orchestrate(
    work: Path,
    *,
    devices: tuple[str, ...] | None = ("bramble",),
    environment: Mapping[str, str | None] | None = None,
    answers: str = "",
) -> subprocess.CompletedProcess[str]:
    command, variables = _sign_orchestrate_command(work, devices, environment)
    return run(
        command,
        cwd=work,
        env=variables,
        input=answers,
        check=False,
    )


def test_sign_orchestrate_signs_into_archive_without_incrementals(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y"},
    )

    assert result.returncode == 0, result.stderr
    assert file_tree(sign_tree / "archive") == {
        f"release-bramble-{BUILD_NUMBER}/output.bin": (
            f"signed-bramble-{BUILD_NUMBER}".encode()
        ),
    }
    assert list((sign_tree / "tmp").iterdir()) == []


def test_sign_orchestrate_skips_symlinked_target_files(sign_tree: Path) -> None:
    """
    Target files and archive directories that are symlinks are not
    picked up.
    """
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    elsewhere = (
        sign_tree.parent / f"calyx_redfin-target_files-{BUILD_NUMBER}.zip"
    )
    elsewhere.write_bytes(b"")
    (sign_tree / elsewhere.name).symlink_to(elsewhere)

    result = run_sign_orchestrate(
        sign_tree,
        devices=("bramble", "redfin"),
        environment={"SIGN_ASSUME_YES": "y"},
    )

    assert result.returncode == 0, result.stderr
    assert list(file_tree(sign_tree / "archive")) == [
        f"release-bramble-{BUILD_NUMBER}/output.bin",
    ]


def test_sign_orchestrate_dry_run_stops_after_the_plan(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "PREV_BUILD_NUMBER": OLD_BUILD_NUMBER,
            "DRY_RUN": "y",
        },
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith(
        "Here's the plan:\n"
        f"Would sign release for: bramble,{BUILD_NUMBER},{BUILD_NUMBER}\n"
        "Would generate incremental updates for: "
        f"bramble,{OLD_BUILD_NUMBER},{BUILD_NUMBER}\n"
        "\n",
    )
    assert "sign_builds" not in result.stderr
    assert "upload_logs" not in result.stderr
    assert not (
        sign_tree / "archive" / f"release-bramble-{BUILD_NUMBER}"
    ).exists()


def test_sign_orchestrate_finds_no_prior_build_for_a_word_that_is_none(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "PREV_BUILD_NUMBER": f"{OLD_BUILD_NUMBER},",
            "DRY_RUN": "y",
        },
    )

    assert result.returncode == 0, result.stderr
    assert "Would sign release for: " in result.stdout
    assert "Would generate incremental updates for: " not in result.stdout


def test_sign_orchestrate_stops_without_a_devices_file(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        devices=None,
        environment={"SIGN_ASSUME_YES": "y"},
    )

    assert result.returncode == 1
    assert "devices: No such file or directory" in result.stderr
    assert (
        "Reading the devices file failed (code 1). "
        "SIGN_ASSUME_YES=y is set, not retrying."
    ) in result.stderr
    assert "Traceback" not in result.stderr
    assert not (
        sign_tree / "archive" / f"release-bramble-{BUILD_NUMBER}"
    ).exists()


def test_sign_orchestrate_generates_incremental_from_prior_build(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "PREV_BUILD_NUMBER": OLD_BUILD_NUMBER,
        },
    )

    assert result.returncode == 0, result.stderr
    incremental = (
        f"release-bramble-{BUILD_NUMBER}/"
        f"bramble-incremental-{OLD_BUILD_NUMBER}-{BUILD_NUMBER}.zip"
    )
    assert file_tree(sign_tree / "archive")[incremental] == (
        f"delta-bramble-{OLD_BUILD_NUMBER}-{BUILD_NUMBER}".encode()
    )


def test_sign_orchestrate_generates_no_incremental_for_a_rollback_build(
    sign_tree: Path,
) -> None:
    (sign_tree.parent / "fakes" / "release.sh").write_text(
        "#!/bin/sh\n"
        "set -e\n"
        "build=$((BUILD_NUMBER + 1))\n"
        'mkdir -p "out/release-$1-$build"\n'
        'printf signed > "out/release-$1-$build/output.bin"\n',
    )
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "PREV_BUILD_NUMBER": OLD_BUILD_NUMBER,
            "AVB_ROLLBACK_INDEX_OVERRIDE": "1",
        },
    )

    assert result.returncode == 0, result.stderr
    assert not [
        name
        for name in file_tree(sign_tree / "archive")
        if "incremental" in name
    ]


def test_sign_orchestrate_takes_no_previous_build_newer_than_the_one_signed(
    sign_tree: Path,
) -> None:
    newer = str(int(BUILD_NUMBER) + 100)
    between = str(int(BUILD_NUMBER) + 50)
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _write_target_files(sign_tree, "bramble", newer)
    _archive_previous_build(sign_tree, "bramble", between)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "BUILD_NUMBER": BUILD_NUMBER,
            "PREV_BUILD_NUMBER": between,
        },
    )

    assert result.returncode == 0, result.stderr
    assert not [
        name
        for name in file_tree(sign_tree / "archive")
        if "incremental" in name
    ]


def test_sign_orchestrate_offers_no_previous_build_newer_than_the_one_signed(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _write_target_files(sign_tree, "bramble", str(int(BUILD_NUMBER) + 100))
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", str(int(BUILD_NUMBER) + 50))

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "PREV_BUILD_NUMBER": None},
        answers="\n",
    )

    assert result.returncode == 0, result.stderr
    assert (
        f"Generating incremental updates for: bramble,{OLD_BUILD_NUMBER},"
        f"{BUILD_NUMBER}"
    ) in result.stdout


def test_sign_orchestrate_asks_for_no_previous_build_for_a_rollback_build(
    sign_tree: Path,
) -> None:
    (sign_tree.parent / "fakes" / "release.sh").write_text(
        "#!/bin/sh\n"
        "set -e\n"
        "build=$((BUILD_NUMBER + 1))\n"
        'mkdir -p "out/release-$1-$build"\n'
        'printf "%s" "${PREV_BUILD_NUMBER-unset}" '
        '> "out/release-$1-$build/output.bin"\n',
    )
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "AVB_ROLLBACK_INDEX_OVERRIDE": "1",
            "PREV_BUILD_NUMBER": None,
        },
        answers=f"{OLD_BUILD_NUMBER}\n",
    )

    assert result.returncode == 0, result.stderr
    output = sign_tree / "archive" / f"release-bramble-{int(BUILD_NUMBER) + 1}"
    assert (output / "output.bin").read_text() == "unset"


@pytest.mark.parametrize(
    ("first", "second"),
    (
        ("steps", "SIGTERM"),
        ("steps", "SIGINT"),
        ("between", ""),
    ),
)
def test_sign_orchestrate_finishes_its_cleanup_after_a_second_signal(
    tmp_path: Path,
    first: str,
    second: str,
) -> None:
    cleaned = tmp_path / "cleaned"

    result = run(
        [
            sys.executable,
            "-c",
            "import contextlib, os, signal, sys\n"
            "from pathlib import Path\n"
            "from signing import sign_orchestration\n"
            "from signing.sign_orchestration import SignOrchestrator\n"
            "first, second = sys.argv[2:]\n"
            "exit_on_signals = sign_orchestration.exit_on_signals\n"
            "@contextlib.contextmanager\n"
            "def signal_after_exit_on_signals():\n"
            "    try:\n"
            "        with exit_on_signals():\n"
            "            yield\n"
            "    finally:\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "if first == 'between':\n"
            "    sign_orchestration.exit_on_signals = (\n"
            "        signal_after_exit_on_signals\n"
            "    )\n"
            "orchestrator = SignOrchestrator.__new__(SignOrchestrator)\n"
            "def steps():\n"
            "    if first == 'steps':\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "def cleanup():\n"
            "    if second:\n"
            "        os.kill(os.getpid(), getattr(signal, second))\n"
            "    Path(sys.argv[1]).write_text('cleaned')\n"
            "orchestrator._run_steps = steps\n"
            "orchestrator.cleanup = cleanup\n"
            "sys.exit(orchestrator.run())\n",
            cleaned,
            first,
            second,
        ],
        env={"PYTHONPATH": str(SCRIPTS_DIR)},
        check=False,
    )

    assert result.returncode == (130 if second == "SIGINT" else -15)
    assert "Traceback" not in result.stderr
    assert cleaned.read_text() == "cleaned"


@pytest.mark.parametrize("rollback", (False, True))
def test_sign_orchestrate_skips_setup_for_an_archived_build(
    sign_tree: Path,
    rollback: bool,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    archived_build = str(int(BUILD_NUMBER) + int(rollback))
    _archive_previous_build(sign_tree, "bramble", archived_build)
    before = file_tree(sign_tree / "archive")

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "PKCS11_VENDOR": "yubihsm",
            "NUM_SIGN_JOBS": None,
            "NUM_INCREMENTAL_JOBS": None,
            "AVB_ROLLBACK_INDEX_OVERRIDE": "1" if rollback else "",
        },
    )

    assert result.returncode == 0, result.stderr
    assert "There is nothing left to sign." in result.stdout
    assert "NUM_SIGN_JOBS" not in result.stdout
    assert "YUBIHSM_AUTHKEY" not in result.stdout
    assert "Ready?" not in result.stdout
    assert file_tree(sign_tree / "archive") == before
    assert list((sign_tree / "tmp").iterdir()) == []


def test_sign_orchestrate_generates_incrementals_for_an_archived_build(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "bramble", OLD_BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "PREV_BUILD_NUMBER": OLD_BUILD_NUMBER,
        },
    )

    assert result.returncode == 0, result.stderr
    current = sign_tree / "archive" / f"release-bramble-{BUILD_NUMBER}"
    incremental = (
        current / f"bramble-incremental-{OLD_BUILD_NUMBER}-{BUILD_NUMBER}.zip"
    )
    assert (
        incremental.read_text()
        == f"delta-bramble-{OLD_BUILD_NUMBER}-{BUILD_NUMBER}"
    )
    assert not (current / "output.bin").exists()


def test_sign_orchestrate_exits_cleanly_with_nothing_to_sign(
    sign_tree: Path,
) -> None:
    (sign_tree / "archive").mkdir()

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y"},
    )

    assert result.returncode == 0, result.stderr
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_aborts_when_missing_target_files_declined(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        devices=("bramble", "redfin"),
        answers="n\nn\n",
    )

    assert result.returncode != 0
    assert "redfin" in result.stdout
    assert "Ready?" not in result.stdout
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_asks_for_yubihsm_credentials_after_free_space(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    install_executable(sign_tree / "logs" / "upload.py", "#!/bin/sh\n")
    environment = {
        "PKCS11_VENDOR": "yubihsm",
        "NEVER_START_YUBIHSM_CONNECTOR": "y",
        "YUBIHSM_AUTHKEY": "0x0001",
    }

    result = run_sign_orchestrate(
        sign_tree,
        environment=environment,
        answers="secret\nn\nn\n",
    )

    output = result.stdout.lower()
    assert "free space" in output
    assert "yubihsm_authkey" in output
    assert output.index("free space") < output.index("yubihsm_authkey")


def test_sign_orchestrate_aborts_on_insufficient_free_space(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "FAKE_DF_AVAIL": str(5 << 30)},
    )

    assert result.returncode != 0
    assert "Only 5GB free" in result.stderr
    assert "20GB is needed" in result.stderr
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_accepts_enter_for_final_confirmation(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(sign_tree, answers="\n")

    assert result.returncode == 0, result.stderr
    assert "Ready? (Y/n)" in result.stdout
    assert (
        sign_tree / "archive" / f"release-bramble-{BUILD_NUMBER}" / "output.bin"
    ).read_text() == f"signed-bramble-{BUILD_NUMBER}"


def test_sign_orchestrate_aborts_when_final_confirmation_declined(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(sign_tree, answers="n\nn\n")

    assert result.returncode != 0
    assert "Ready?" in result.stdout
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_rejects_empty_upload_script(sign_tree: Path) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    (sign_tree / "logs").mkdir()
    (sign_tree / "logs" / "upload.py").touch()

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "PKCS11_VENDOR": "yubihsm"},
    )

    assert result.returncode == 1
    assert "is not the expected git repository" in result.stderr
    assert "Traceback" not in result.stderr
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_treats_every_softhsm_device_as_loaded(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    install_executable(sign_tree / "logs" / "upload.py", "#!/bin/sh\n")

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "PKCS11_VENDOR": "softhsm",
            "PKCS11_MODULE": "/dev/null",
        },
    )

    assert result.returncode == 0, result.stderr
    assert file_tree(sign_tree / "archive") == {
        f"release-bramble-{BUILD_NUMBER}/output.bin": (
            f"signed-bramble-{BUILD_NUMBER}".encode()
        ),
    }


def test_sign_orchestrate_reports_unsupported_vendor(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    install_executable(sign_tree / "logs" / "upload.py", "#!/bin/sh\n")

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "PKCS11_VENDOR": "acme"},
    )

    assert result.returncode == 1
    assert "PKCS11_VENDOR='acme' is not supported" in result.stderr
    assert "Traceback" not in result.stderr
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_signs_nothing_for_a_build_word_that_is_no_number(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "BUILD_NUMBER": f"{BUILD_NUMBER},",
        },
    )

    assert result.returncode == 0, result.stderr
    assert "There is nothing left to sign." in result.stdout
    assert "Traceback" not in result.stderr
    assert file_tree(sign_tree / "archive") == {}


def test_sign_orchestrate_refuses_a_rollback_build_that_is_no_number(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "BUILD_NUMBER": "eng",
            "AVB_ROLLBACK_INDEX_OVERRIDE": "1",
        },
    )

    assert result.returncode != 0
    assert "BUILD_NUMBER eng is not a number" in result.stderr
    assert "Traceback" not in result.stderr


def test_sign_orchestrate_survives_an_upload_script_it_cannot_run(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    (sign_tree / "logs").mkdir()
    (sign_tree / "logs" / "upload.py").write_text("#!/bin/sh\n")

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "PKCS11_VENDOR": "acme"},
    )

    assert result.returncode == 1
    assert "Permission denied" in result.stderr
    assert "Traceback" not in result.stderr


def test_sign_orchestrate_loads_missing_keys_before_signing_their_devices(
    sign_tree: Path,
    yubihsm: Connector,
) -> None:
    for name in ("bramble", "redfin"):
        _write_target_files(sign_tree, name, BUILD_NUMBER)
    keymap_file = sign_tree / "keymap.tsv"
    keymap_file.write_text(
        "ID\tDevice\tKey Type\tKey\n"
        "0x2000\tbramble\tavb\tvbmeta\n"
        "0x2100\tredfin\tavb\tvbmeta\n",
    )
    device = yubihsm.device
    device.put_authentication_key(0x0001, "secret")
    device.put_wrap_key(YUBIHSM_WRAP_ID)
    device.put_asymmetric_key(0x2000)
    device.put_certificate(0x2000, self_signed_certificate())
    key_dir = sign_tree / "keys"
    key_dir.mkdir()
    back_up_yubihsm_key_and_certificate(device, key_dir, 0x2100, loaded=False)
    install_executable(sign_tree / "logs" / "upload.py", "#!/bin/sh\n")
    install_executable(
        sign_tree.parent / "bin" / "yubihsm-has-key",
        YUBIHSM_HAS_KEY,
    )

    result = run_sign_orchestrate(
        sign_tree,
        devices=("bramble", "redfin"),
        environment={
            "SIGN_ASSUME_YES": "y",
            "PKCS11_VENDOR": "yubihsm",
            "PKCS11_MODULE": "/dev/null",
            "PKCS11_VENDOR_INITIALIZED": "y",
            "PKCS11_VENDOR_INITIALIZED_INTERACTIVE": "y",
            "KEYMAP_FILE": str(keymap_file),
            "KEY_DIR": str(key_dir),
            "YUBIHSM_EXPORTABLE_DOMAIN": "1",
            "YUBIHSM_ONDEMAND_DOMAIN": "3",
            "YUBIHSM_KEY_CAPABILITIES": "sign-pkcs",
            "YUBIHSM_AUTHKEY": "0x0001",
            "YUBIHSM_PASSWORD": "secret",
            "SKIP_LOG_UPLOAD": "true",
            "YUBIHSM_CONNECTOR": yubihsm.url,
            "REQUIRE_IMPORTED_KEY": "redfin=0x2100",
        },
    )

    assert result.returncode == 0, result.stderr
    assert device.get(0x2100, OBJECT.ASYMMETRIC_KEY) is not None
    assert [
        target
        for command, target in device.history
        if command == COMMAND.IMPORT_WRAPPED
    ] == [(YUBIHSM_WRAP_ID, 0x2100)]
    (load_keys_log,) = (sign_tree / "logs").glob("*/*-load-keys.log")
    assert [
        line.split(" ", 2)[2]
        for line in load_keys_log.read_text().splitlines()
        if line.startswith("# ")
    ] == ["Function: ensure_key_is_available Key: 0x2100 Result: 0"]
    assert set(file_tree(sign_tree / "archive")) == {
        f"release-bramble-{BUILD_NUMBER}/output.bin",
        f"release-redfin-{BUILD_NUMBER}/output.bin",
    }


def test_sign_orchestrate_leaves_a_signed_device_without_keys_alone(
    sign_tree: Path,
    yubihsm: Connector,
) -> None:
    for name in ("bramble", "redfin"):
        _write_target_files(sign_tree, name, BUILD_NUMBER)
    _archive_previous_build(sign_tree, "redfin", BUILD_NUMBER)
    signed = file_tree(sign_tree / "archive")
    keymap_file = sign_tree / "keymap.tsv"
    keymap_file.write_text(
        "ID\tDevice\tKey Type\tKey\n"
        "0x2000\tbramble\tavb\tvbmeta\n"
        "0x2100\tredfin\tavb\tvbmeta\n",
    )
    device = yubihsm.device
    device.put_authentication_key(0x0001, "secret")
    device.put_wrap_key(YUBIHSM_WRAP_ID)
    device.put_asymmetric_key(0x2000)
    device.put_certificate(0x2000, self_signed_certificate())
    key_dir = sign_tree / "keys"
    key_dir.mkdir()
    install_executable(sign_tree / "logs" / "upload.py", "#!/bin/sh\n")

    result = run_sign_orchestrate(
        sign_tree,
        devices=("bramble", "redfin"),
        environment={
            "SIGN_ASSUME_YES": "y",
            "PKCS11_VENDOR": "yubihsm",
            "PKCS11_MODULE": "/dev/null",
            "PKCS11_VENDOR_INITIALIZED": "y",
            "PKCS11_VENDOR_INITIALIZED_INTERACTIVE": "y",
            "KEYMAP_FILE": str(keymap_file),
            "KEY_DIR": str(key_dir),
            "YUBIHSM_EXPORTABLE_DOMAIN": "1",
            "YUBIHSM_ONDEMAND_DOMAIN": "3",
            "YUBIHSM_AUTHKEY": "0x0001",
            "YUBIHSM_PASSWORD": "secret",
            "SKIP_LOG_UPLOAD": "true",
            "YUBIHSM_CONNECTOR": yubihsm.url,
        },
    )

    assert result.returncode == 0, result.stderr
    manifest = file_tree(sign_tree / "archive")
    assert {
        name: data for name, data in manifest.items() if "redfin" in name
    } == signed
    assert f"release-bramble-{BUILD_NUMBER}/output.bin" in manifest
    assert COMMAND.IMPORT_WRAPPED not in [
        command for command, _ in device.history
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        ("devices=(bramble redfin)\n", ("bramble", "redfin")),
        ("devices=()\n", ()),
        ("other=(bramble)\n", ()),
    ),
)
def test_load_devices_file_reads_the_devices_array(
    tmp_path: Path,
    text: str,
    expected: tuple[str, ...],
) -> None:
    devices_file = tmp_path / "devices"
    devices_file.write_text(text)

    assert load_devices_file(devices_file) == expected


def test_load_devices_file_gives_bash_no_standard_input(tmp_path: Path) -> None:
    stdin = tmp_path / "stdin"
    devices_file = tmp_path / "devices"
    devices_file.write_text(
        f'readlink /proc/$$/fd/0 > "{stdin}"\ndevices=(bramble)\n',
    )
    read_end, write_end = os.pipe()
    saved = os.dup(0)
    os.dup2(read_end, 0)
    try:
        devices = load_devices_file(devices_file)
    finally:
        os.dup2(saved, 0)
        for fd in (saved, read_end, write_end):
            os.close(fd)

    assert devices == ("bramble",)
    assert stdin.read_text() == "/dev/null\n"


def _orchestrator(
    tmp_path: Path,
    environment: dict[str, str],
) -> SignOrchestrator:
    return SignOrchestrator(
        environment,
        cwd=tmp_path,
        devices_file=tmp_path / "devices",
        metadata=shipped_metadata(),
        release_script=tmp_path / "release.sh",
        generate_delta_script=tmp_path / "generate_delta.sh",
    )


def test_try_fails_fast_under_sign_assume_yes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    orchestrator = _orchestrator(tmp_path, {"SIGN_ASSUME_YES": "y"})
    calls: list[int] = []

    def always_fails() -> None:
        calls.append(1)
        raise SignStepError("always fails")

    with pytest.raises(Abort) as aborted:
        orchestrator.try_("always_fails", always_fails)

    assert aborted.value.code == 1
    assert calls == [1]
    assert "not retrying" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("devices", "available", "passes", "message"),
    (
        (2, 999 << 30, True, "Free space check passed, 999GB available"),
        (2, 5 << 30, False, "Only 5GB free, but an estimated 40GB is needed"),
        (1, (20 << 30) - 1, False, "Only 19GB free"),
        (1, 20 << 30, True, "Free space check passed, 20GB available"),
    ),
)
def test_check_free_space_needs_20gb_per_device(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    devices: int,
    available: int,
    passes: bool,
    message: str,
) -> None:
    orchestrator = _orchestrator(tmp_path, {})
    orchestrator.state.device_to_next_build = {
        f"device{index}": index for index in range(devices)
    }

    def fake_run(
        argv: list[str],
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        stdout = f"Avail\n{available}\n" if "--output=avail" in argv else ""
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr("signing.sign_orchestration.subprocess.run", fake_run)

    if passes:
        orchestrator.check_free_space()
    else:
        with pytest.raises(SignStepError):
            orchestrator.check_free_space()

    captured = capsys.readouterr()
    assert message in (captured.out if passes else captured.err)


def test_sign_orchestrate_skips_previous_builds_matching_the_build_number(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    _archive_previous_build(sign_tree, "redfin", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        devices=("bramble", "redfin"),
        environment={"SIGN_ASSUME_YES": "y", "PREV_BUILD_NUMBER": BUILD_NUMBER},
    )

    assert result.returncode == 0, result.stderr
    assert "  None." in result.stdout
    assert f"  {BUILD_NUMBER}: redfin" not in result.stdout


def test_sign_orchestrate_refuses_a_malformed_job_count(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "NUM_SIGN_JOBS": "many"},
    )

    assert result.returncode == 1
    assert "NUM_SIGN_JOBS must be a positive number, not 'many'" in (
        result.stderr
    )
    assert "Traceback" not in result.stderr


def test_sign_orchestrate_reports_an_unreadable_keymap_file(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={
            "SIGN_ASSUME_YES": "y",
            "KEYMAPPER": "static",
            "KEYMAP_FILE": str(sign_tree / "missing-keymap.tsv"),
        },
    )

    assert result.returncode == 1
    assert "missing-keymap.tsv" in result.stderr
    assert "Traceback" not in result.stderr


def test_sign_orchestrate_reuses_its_tmpdir_when_initialization_is_retried(
    tmp_path: Path,
) -> None:
    (tmp_path / "tmp").mkdir()
    orchestrator = _orchestrator(
        tmp_path,
        {
            "TMPDIR": str(tmp_path / "tmp"),
            "PKCS11_VENDOR": "yubihsm",
            "NEVER_START_YUBIHSM_CONNECTOR": "y",
            "YUBIHSM_AUTHKEY": "0x0001",
            "YUBIHSM_PASSWORD": "password",
        },
    )
    orchestrator.vendor = YubiHsmVendor()

    for _ in range(2):
        with pytest.raises(SignStepError):
            orchestrator.initialize()
    created = list((tmp_path / "tmp").glob("signing_tmp.*"))
    orchestrator.cleanup()

    assert len(created) == 1
    assert not list((tmp_path / "tmp").glob("signing_tmp.*"))


def _wait_until_reading_stdin(pid: int) -> None:
    """
    Wait until the process blocks in read() on its standard input. A
    signal that arrives after input() writes its prompt but before it
    reads leaves the handler pending until the read returns.
    """
    read = {"x86_64": 0, "aarch64": 63}[os.uname().machine]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        fields = Path(f"/proc/{pid}/syscall").read_text().split()
        if fields[:2] == [str(read), "0x0"]:
            return
        time.sleep(0.01)
    pytest.fail("the process never blocked reading its standard input")


@pytest.mark.parametrize(
    "signum",
    (signal.SIGTERM, signal.SIGHUP),
    ids=("sigterm", "sighup"),
)
def test_sign_orchestrate_cleans_up_when_terminated(
    sign_tree: Path,
    signum: signal.Signals,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)
    command, variables = _sign_orchestrate_command(
        sign_tree,
        ("bramble",),
        None,
    )
    process = subprocess.Popen(
        command,
        cwd=sign_tree,
        env=variables,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=default_signal_dispositions,
    )
    assert process.stdin is not None and process.stdout is not None
    output = ""
    while "Ready?" not in output:
        character = process.stdout.read(1)
        assert character, output
        output += character
    assert list((sign_tree / "tmp").glob("signing_tmp.*"))

    _wait_until_reading_stdin(process.pid)
    process.send_signal(signum)

    assert process.wait(timeout=30) == 128 + signum
    assert not list((sign_tree / "tmp").glob("signing_tmp.*"))


def test_sign_orchestrate_reports_an_unreadable_free_space(
    sign_tree: Path,
) -> None:
    _write_target_files(sign_tree, "bramble", BUILD_NUMBER)

    result = run_sign_orchestrate(
        sign_tree,
        environment={"SIGN_ASSUME_YES": "y", "FAKE_DF_AVAIL": "unknown"},
    )

    assert result.returncode != 0
    assert "Could not read the free space" in result.stderr
    assert "Traceback" not in result.stderr


def test_sign_orchestrate_reports_bad_metadata_without_a_traceback(
    tmp_path: Path,
) -> None:
    metadata = tmp_path / "metadata.py"
    metadata.write_text("KEYS_AVB = ()\n")

    result = run(
        [
            sys.executable,
            "-m",
            "signing",
            "sign-orchestrate",
            "--metadata",
            metadata,
        ],
        cwd=tmp_path,
        env={"PYTHONPATH": str(SCRIPTS_DIR)},
        check=False,
    )

    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "error: " in result.stderr


def test_sign_orchestrate_cleans_up_under_the_inherited_signal_handlers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = _orchestrator(tmp_path, {})
    handlers: list[object] = []

    def run_steps() -> None:
        raise SignDone

    monkeypatch.setattr(orchestrator, "_run_steps", run_steps)
    monkeypatch.setattr(
        orchestrator,
        "cleanup",
        lambda: handlers.append(signal.getsignal(signal.SIGTERM)),
    )
    previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        assert orchestrator.run() == 0
    finally:
        signal.signal(signal.SIGTERM, previous)

    assert handlers == [signal.SIG_IGN]
