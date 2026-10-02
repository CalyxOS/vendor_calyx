#!/bin/bash
#
# SPDX-FileCopyrightText: The Calyx Institute
# SPDX-License-Identifier: Apache-2.0
#

set -euo pipefail

if [ "${USE_PYTHON_SIGN_ORCHESTRATION:-}" = "y" ]; then
  _sign_orchestrate_scriptpath=$(cd "$(dirname "$0")";pwd -P)
  PYTHONPATH="$_sign_orchestrate_scriptpath${PYTHONPATH:+:$PYTHONPATH}" \
    exec python3 -P -m signing sign-orchestrate
fi

readonly sign_pkcs11_scriptpath=$(cd "$(dirname "$0")/pkcs11";pwd -P)
readonly sign_scriptpath=$(cd "$(dirname "$0")";pwd -P)
readonly sign_devices_path=$(realpath "${DEVICES_FILE:-$sign_scriptpath/../../../calyx/scripts/vars/devices}")

ORIGINAL_TMPDIR=${TMPDIR:-/dev/shm}
TMPDIR=
STATEDIR=
no_sign=
no_incremental=
maybe_dry_run=
PYTHON_SIGNING_OUTPUT=

declare -ga signable_devices=()
declare -ga target_files=()
declare -gA device_to_next_build=()
declare -gA next_build_to_devices=()
declare -gA device_to_preexisting_build=()
declare -gA preexisting_build_to_devices=()
declare -gA device_to_prev_build=()
declare -gA prev_build_to_devices=()
declare -ga prev_builds_sorted=()
declare -ga devices_with_loaded_keys=()
declare -ga devices_without_loaded_keys=()
declare -ga sign_pairs_with_loaded_keys=()
declare -ga sign_pairs_without_loaded_keys=()
declare -ga incremental_triples_with_loaded_keys=()
declare -ga incremental_triples_without_loaded_keys=()

source_includes() {
  source "$sign_scriptpath/common.include.sh" || return $?
  source "$sign_devices_path" || return $?
  source "$sign_scriptpath/metadata" || return $?
}

# Leaves the output in PYTHON_SIGNING_OUTPUT, so that the caller sees the
# planner's exit status, which a process substitution would hide.
run_python_signing() {
  PYTHON_SIGNING_OUTPUT=$(mktemp -p "$ORIGINAL_TMPDIR" python_signing.XXXXXXXX) \
    || return $?
  PYTHONPATH="$sign_scriptpath${PYTHONPATH:+:$PYTHONPATH}" python3 -P -m signing "$@" \
    > "$PYTHON_SIGNING_OUTPUT"
}

prompt_missing_variables() {
  ask_variable PKCS11_VENDOR "" n n || return $?
  local deduced
  deduced=$(deduce_build_number) || return $?
  ask_variable BUILD_NUMBER "$deduced" n y || return $?
  if [ -n "${AVB_ROLLBACK_INDEX_OVERRIDE:-}" ]; then
    echo "Build number overriden to $((10#$BUILD_NUMBER + 1)) for AVB Rollback Index override build"
    no_incremental=y
  else
    deduced=$(deduce_prev_build_number) || return $?
    ask_variable PREV_BUILD_NUMBER "$deduced" n n || return $?
    if [ -z "${PREV_BUILD_NUMBER:-}" ]; then
      no_incremental=y
    fi
  fi
  ask_variable NUM_SIGN_JOBS "3" n y || return $?
  ask_variable NUM_INCREMENTAL_JOBS "3" n y || return $?
}

main() {
  trap sign_cleanup EXIT
  try find_target_files || return $?
  try check_target_files_sha256sum || return $?
  try find_prev_signed_device_builds || return $?
  try source_includes || return $?
  try setup_log_dir || return $?
  try gather_signable_devices_from_metadata || return $?
  try gather_latest_device_builds || return $?
  try prompt_missing_variables || return $?
  try gather_device_builds_to_sign || return $?
  # Again, as now we want to limit it to PREV_BUILD_NUMBER and to builds
  # older than the ones to sign.
  try find_prev_signed_device_builds || return $?
  try maybe_ask_about_prev_signed_device_builds || return $?
  try load_keymapper_and_maybe_pkcs11 || return $?
  try maybe_handle_already_existing_builds || return $?
  try maybe_ask_about_missing_target_files || return $?
  try check_free_space || return $?
  try initialize || return $?
  try sort_and_separate_devices_by_key_availability || return $?
  try final_confirmation || return $?

  do_or_show || return $?

  finish || return $?
}

do_or_show() {
  # Sign and generate incrementals for devices with keys already loaded in the HSM.
  if [ "$no_sign" != "y" ] && [ "${#sign_pairs_with_loaded_keys[@]}" -gt 0 ]; then
    $maybe_dry_run sign_builds "${sign_pairs_with_loaded_keys[@]}" || return $?
    $maybe_dry_run upload_logs || true
  fi

  if [ "$no_incremental" != "y" ] && [ ${#incremental_triples_with_loaded_keys[@]} -gt 0 ]; then
    $maybe_dry_run generate_incrementals "${incremental_triples_with_loaded_keys[@]}" || return $?
    $maybe_dry_run upload_logs || true
  fi

  # Sign and generate incrementals for devices with keys not yet loaded in the HSM.
  if [ "${#devices_without_loaded_keys[@]}" -gt 0 ]; then
    try $maybe_dry_run ensure_all_keys_available_for_devices "${devices_without_loaded_keys[@]}" \
      || return $?
    try $maybe_dry_run upload_logs || true
  fi

  if [ "$no_sign" != "y" ] && [ "${#sign_pairs_without_loaded_keys[@]}" -gt 0 ]; then
    $maybe_dry_run sign_builds "${sign_pairs_without_loaded_keys[@]}" || return $?
    $maybe_dry_run upload_logs || true
  fi

  if [ "$no_incremental" != "y" ] && [ ${#incremental_triples_without_loaded_keys[@]} -gt 0 ]; then
    $maybe_dry_run generate_incrementals "${incremental_triples_without_loaded_keys[@]}" \
      || return $?
    $maybe_dry_run upload_logs || true
  fi
}

finish() {
  echo
  echo "Done signing and/or generating incrementals for: $BUILD_NUMBER"
}

# Each job records its shell, which leads the job's process group, so that a
# second signal can kill the group even after --termseq has ended the shell.
declare -ga parallel_job_prefix=('echo $$ >> "$TMPDIR/parallel_job_groups"' '&&')

kill_parallel_job_groups() {
  local groups=$TMPDIR/parallel_job_groups
  [ -f "$groups" ] || return 0
  local session group
  session=$(ps -o sid= -p $$) || return 0
  while read -r group; do
    # Only a group still in sign.sh's session, not one whose ID was reused.
    if pgrep -s "${session// /}" -g "$group" >/dev/null; then
      kill -KILL -- "-$group" 2>/dev/null || true
    fi
  done < "$groups"
}

forward_parallel_signal() {
  parallel_signal=$1
  parallel_signals=$((parallel_signals + 1))
  if [ -z "$parallel_pid" ]; then
    return 0
  fi
  if [ "$parallel_signals" -eq 1 ]; then
    kill -TERM "$parallel_pid" 2>/dev/null || true
  else
    kill_parallel_job_groups
  fi
}

run_parallel() {
  # In the background, so that a signal sent to sign.sh alone reaches parallel,
  # and with a long first --termseq wait, so that the jobs finish their own
  # cleanup before sign.sh runs its own. A second signal kills the jobs.
  local status= result sleeper
  parallel_signal=
  parallel_signals=0
  parallel_pid=
  trap 'forward_parallel_signal INT' INT
  trap 'forward_parallel_signal TERM' TERM
  trap 'forward_parallel_signal HUP' HUP
  PARALLEL_SHELL=/bin/bash parallel --termseq TERM,3600000,KILL,25 "$@" &
  parallel_pid=$!
  while [ -z "$status" ]; do
    if [ -z "$parallel_signal" ]; then
      wait "$parallel_pid"
      result=$?
      if ! kill -0 "$parallel_pid" 2>/dev/null; then
        status=$result
      fi
      continue
    fi
    # parallel ignores a TERM that arrives while it starts up.
    kill -TERM "$parallel_pid" 2>/dev/null || true
    # In the background, as a trap waits for a foreground command to end,
    # so that two signals within a second run the trap twice.
    sleep 1 &
    sleeper=$!
    wait "$sleeper" || kill "$sleeper" 2>/dev/null || true
    if ! kill -0 "$parallel_pid" 2>/dev/null; then
      wait "$parallel_pid"
      status=$?
    fi
  done
  trap - INT TERM HUP
  parallel_pid=
  return "$status"
}

sign_builds() {
  # Sign
  if [ "${USE_PYTHON_SIGN_EXECUTION:-}" = "y" ]; then
    PYTHONPATH="$sign_scriptpath${PYTHONPATH:+:$PYTHONPATH}" \
      python3 -P -m signing sign-builds --jobs "$NUM_SIGN_JOBS" \
        --release-script "$sign_scriptpath/release.sh" \
        --original-tmpdir "${ORIGINAL_TMPDIR:-/dev/shm}" --pairs "$@"
    return $?
  fi

  local err=
  echo
  echo "Signing release for: $*"
  local -x TMPDIR
  TMPDIR=$(mktemp -d -p "${ORIGINAL_TMPDIR:-/dev/shm}" sign_tmp.XXXXXXXX) || return $?
  # We already make sure keys are available in advance, so no need to try and load per process.
  export ENSURE_KEY_IS_AVAILABLE=n
  run_parallel -j "$NUM_SIGN_JOBS" --colsep ',' --tag --line-buffer \
    "${parallel_job_prefix[@]}" \
    "BUILD_NUMBER={2}" "$sign_scriptpath/release.sh" "{1}" \
      "calyx_{1}-target_files-{2}.zip" \
    "&&" rm -rf "archive/.release-{1}-{3}.partial" \
    "&&" mv -T "out/release-{1}-{3}" "archive/.release-{1}-{3}.partial" \
    "&&" mv -T "archive/.release-{1}-{3}.partial" "archive/release-{1}-{3}" \
    ::: "$@" || err=$?

  if [ -n "$err" ] && [ -z "$parallel_signal" ]; then
    echo >&2
    echo "Signing failed for $err devices." >&2
    echo "You can run this script again to sign the devices that failed." >&2
  fi

  rm -rf "$TMPDIR" || return $?
  [ -z "$err$parallel_signal" ] || return 1
}

generate_incrementals() {
  if [ "${USE_PYTHON_SIGN_EXECUTION:-}" = "y" ]; then
    PYTHONPATH="$sign_scriptpath${PYTHONPATH:+:$PYTHONPATH}" \
      python3 -P -m signing generate-incrementals --jobs "$NUM_INCREMENTAL_JOBS" \
        --generate-delta-script "$sign_scriptpath/generate_delta.sh" \
        --original-tmpdir "${ORIGINAL_TMPDIR:-/dev/shm}" --triples "$@"
    return $?
  fi

  local err=
  # Deltas
  local -x TMPDIR
  TMPDIR=$(mktemp -d -p "${ORIGINAL_TMPDIR:-/dev/shm}" incremental_tmp.XXXXXXXX) || return $?
  # We already make sure keys are available in advance, so no need to try and load per process.
  export ENSURE_KEY_IS_AVAILABLE=n
  echo
  echo "Generating incremental updates for: $*"

  run_parallel -j "$NUM_INCREMENTAL_JOBS" --colsep ',' --tag --line-buffer \
    "${parallel_job_prefix[@]}" \
    "BUILD_NUMBER={3}_{2}" "$sign_scriptpath/generate_delta.sh" "{1}" "{2}" "{3}" \
    ::: "$@" || err=$?

  if [ -n "$err" ] && [ -z "$parallel_signal" ]; then
    echo >&2
    echo "Generating incrementals failed for $err devices." >&2
    echo "You can run this script again to generate incrementals for the devices that failed." >&2
  fi

  rm -rf "$TMPDIR" || return $?
  [ -z "$err$parallel_signal" ] || return 1
}

initialize() {
  export TMPDIR=$(mktemp -d -p "$ORIGINAL_TMPDIR" signing_tmp.XXXXXXXX)
  export STATEDIR=$(mktemp -d -p /dev/shm signing_state.XXXXXXXX)
  echo
  if ! is_vendor_initialization_needed; then
    echo "Initializing..."
    populate_devices_with_loaded_keys_arrays() {
      # Default behavior when PKCS#11 is not in use.
      # This function will be overridden when PKCS#11 is in use.
      devices_with_loaded_keys+=("$@")
    }
  else
    echo "Initializing PKCS#11 and related components..."
    try maybe_initialize_vendor_interactive || return $?
    try maybe_initialize_vendor || return $?
  fi
  # Needed even without incrementals because we move the signed dirs in there.
  mkdir -p archive || return $?
}

sign_cleanup() {
  common_cleanup_with_vendor || true
  upload_logs || true
  rm -rf "$TMPDIR" || true
  rm -rf "$STATEDIR" || true
  trap "" EXIT
}

check_free_space() {
  # Estimating 20GB required per device.
  echo
  local estimated_required_free_space=$((20 * ${#device_to_next_build[@]}))
  local available_bytes
  available_bytes=$(df --output=avail -B1 . | tail -n1 | tr -d ' ') || return $?
  local available_space=$((available_bytes >> 30))
  df -h .
  echo
  if [ "$available_bytes" -lt $((estimated_required_free_space << 30)) ]; then
    echo "ERROR: Only ${available_space}GB free, but an estimated" \
      "${estimated_required_free_space}GB is needed" \
      "(20GB x ${#device_to_next_build[@]} device(s))." >&2
    return 1
  fi
  echo "Free space check passed," \
    "${available_space}GB available, ${estimated_required_free_space}GB estimated required."
}

gather_signable_devices_from_metadata() {
  if [ "${USE_PYTHON_SIGN_PLANNING:-}" = "y" ]; then
    local err=
    run_python_signing gather-signable-devices --devices "${devices[@]}" \
      --all-devices "${all_devices[@]}" || err=$?
    if [ -z "$err" ]; then
      mapfile -d "" -t signable_devices < "$PYTHON_SIGNING_OUTPUT" || err=$?
    fi
    rm -f "$PYTHON_SIGNING_OUTPUT"
    return "${err:-0}"
  fi
  mapfile -d "" -t signable_devices < \
    <(comm -z --nocheck-order -12 \
      <(printf '%s\0' "${devices[@]}" | sort -z) \
      <(printf '%s\0' "${all_devices[@]}" | sort -z)
     ) || return $?
}

gather_latest_device_builds() {
  if [ "${USE_PYTHON_SIGN_PLANNING:-}" = "y" ]; then
    device_to_next_build=()
    local err=
    run_python_signing gather-device-builds --target-files "${target_files[@]}" \
      || err=$?
    if [ -z "$err" ]; then
      while IFS= read -r -d '' device && IFS= read -r -d '' build; do
        device_to_next_build[$device]=$build
      done < "$PYTHON_SIGNING_OUTPUT"
    fi
    rm -f "$PYTHON_SIGNING_OUTPUT"
    [ -z "$err" ] || return "$err"
    _update_next_builds
    return $?
  fi
  local file
  for file in "${target_files[@]}"; do
    local build=${file##*-}
    build=${build%.zip}
    local device=${file#calyx_}
    device=${device%-target_files-*.zip}
    local next_build=${device_to_next_build[$device]:-}
    local prev_build=${device_to_prev_build[$device]:-}
#    if { [ -z "$prev_build" ] || [ "$prev_build" -lt "$build" ]; } && \
#       { [ -z "$next_build" ] || [ "$build" -gt "$next_build" ]; }; then
     if { [ -z "$next_build" ] || [ "$build" -gt "$next_build" ]; }; then
      device_to_next_build[$device]=$build
    fi
  done
  _update_next_builds || return $?
}

gather_device_builds_to_sign() {
  device_to_next_build=()
  if [ "${USE_PYTHON_SIGN_PLANNING:-}" = "y" ]; then
    local err=
    run_python_signing gather-device-builds --target-files "${target_files[@]}" \
      --build-numbers $BUILD_NUMBER || err=$?
    if [ -z "$err" ]; then
      while IFS= read -r -d '' device && IFS= read -r -d '' build; do
        device_to_next_build[$device]=$build
      done < "$PYTHON_SIGNING_OUTPUT"
    fi
    rm -f "$PYTHON_SIGNING_OUTPUT"
    [ -z "$err" ] || return "$err"
    _update_next_builds
    return $?
  fi
  local file
  for file in "${target_files[@]}"; do
    local build=${file##*-}
    build=${build%.zip}
    local found=
    local buildnum
    for buildnum in $BUILD_NUMBER; do
      if [ "$build" = "$buildnum" ]; then
        found=y
      fi
    done
    if [ "$found" != "y" ]; then
      continue
    fi
    local device=${file#calyx_}
    device=${device%-target_files-*.zip}
    local next_build=${device_to_next_build[$device]:-}
    if [ -z "$next_build" ] || [ "$build" -gt "$next_build" ]; then
      device_to_next_build[$device]=$build
    fi
  done
  _update_next_builds || return $?
}

_update_next_builds() {
  next_build_to_devices=()
  local device
  for device in "${!device_to_next_build[@]}"; do
    local build=${device_to_next_build[$device]}
    local current=${next_build_to_devices[$build]:-}
    if [ -n "$current" ]; then
      next_build_to_devices[$build]="$current,$device"
    else
      next_build_to_devices[$build]="$device"
    fi
  done
  mapfile -d "" -t next_builds_sorted < <(printf '%s\0' "${!next_build_to_devices[@]}" | sort -z -n)
}

maybe_ask_about_missing_target_files() {
  local -a missing_target_files
  mapfile -d "" -t missing_target_files < <(comm -z --nocheck-order -23 \
    <(printf "%s\0" "${signable_devices[@]}" | sort -z) \
    <(printf "%s\0" "${!device_to_next_build[@]}" | sort -z)) || return $?
  if [ "${#missing_target_files[@]}" -gt 0 ]; then
    echo
    echo "Out of ${#signable_devices[@]} signable devices, only found "\
"${#device_to_next_build[@]} target files to sign:"
    printf "  %s\n" "${!device_to_next_build[*]}"
    echo "These target files are missing for the selected build number(s):"
    printf "  %s\n" "${missing_target_files[*]}"
    echo
    confirm "Continue?" || return $?
  fi
}

maybe_handle_already_existing_builds() {
  local buildnum
  local any_already_signed=
  for buildnum in $BUILD_NUMBER; do
    if [ -n "${preexisting_build_to_devices[$buildnum]:-}" ]; then
      any_already_signed=y
    fi
  done
  if [ "$any_already_signed" = "y" ]; then
    echo
    echo "The following devices appear to already be signed (in archive/):"
    for buildnum in $BUILD_NUMBER; do
      local devices_to_show=${preexisting_build_to_devices[$buildnum]:-}
      [ -n "$devices_to_show" ] || continue
      printf " %s: %s\n" "$buildnum" "$devices_to_show"
    done
    echo
    echo "If you continue, these device/build pairs will not be signed again."
    echo "(If you want them to be signed again, remove them from archive/ first.)"
    echo
    confirm "Continue?" || return $?
  fi
  local device
  if [ "${#device_to_next_build[@]}" = "0" ]; then
    echo
    echo "There is nothing left to sign."
    no_sign=y
    if [ "$no_incremental" != "y" ]; then
      confirm "Continue anyway for incremental build generation?" || return $?
    else
      echo "There are also no incremental builds to generate, so there is nothing to do."
      echo "Bye!"
      exit 0
    fi
  fi
}

setup_log_dir() {
  if is_vendor_initialization_needed; then
    YUBIHSM_LOGS_DIR="$(pwd)/logs"
    if [ ! -s "$YUBIHSM_LOGS_DIR/upload.py"  ]; then
      printf "\n" >&2
      echo "YUBIHSM_LOGS_DIR ($YUBIHSM_LOGS_DIR) is not the expected git repository." >&2
      echo "Are you sure you are calling this script from the right place?" >&2
      echo "Did you clone the audit log git repository already?" >&2
      return 1
    fi
    export YUBIHSM_LOGS_DIR
  fi
}

upload_logs() {
  if [[ "${SKIP_LOG_UPLOAD:-}" == "true" ]]; then
    return 0
  fi
  if is_vendor_initialization_needed; then
    "$YUBIHSM_LOGS_DIR/upload.py" --upload-all-new || return $?
  fi
}

find_target_files() {
  mapfile -d "" -t target_files < \
    <(find -maxdepth 1 -type f -regextype posix-extended \
        -regex '\./calyx_.+-target_files-[0-9]+\.zip' -printf '%f\0' | sort -z -n)
}

check_target_files_sha256sum() {
  local -a missing_checksums=()
  local -a mismatched_files=()
  local file sumfile expected actual
  for file in "${target_files[@]}"; do
    sumfile="$file.sha256sum"
    if [ ! -f "$sumfile" ]; then
      missing_checksums+=("$sumfile")
      continue
    fi
    expected=
    read -r expected _ < "$sumfile" || true
    if [ -z "$expected" ]; then
      missing_checksums+=("$sumfile")
      continue
    fi
    actual=$(sha256sum "$file" | cut -d' ' -f1) || {
      mismatched_files+=("$file")
      continue
    }
    if [ "$actual" != "$expected" ]; then
      mismatched_files+=("$file")
    fi
  done
  local failed=
  if [ "${#missing_checksums[@]}" -gt 0 ]; then
    failed=y
    echo >&2
    echo "ERROR: The following target files are missing a valid .sha256sum:" >&2
    printf "  %s\n" "${missing_checksums[@]}" >&2
  fi
  if [ "${#mismatched_files[@]}" -gt 0 ]; then
    failed=y
    echo >&2
    echo "ERROR: The following target files do not match their .sha256sum:" >&2
    printf "  %s\n" "${mismatched_files[@]}" >&2
  fi
  if [ -n "$failed" ]; then
    echo >&2
    echo "Refusing to sign target files that failed verification." >&2
    return 1
  fi
}

find_prev_signed_device_builds() {
  if [ ! -d archive ]; then
    return 0
  fi
  local -a prev_signed_dirs
  mapfile -d "" -t prev_signed_dirs < \
    <(find archive -maxdepth 1 -type d -regextype posix-extended \
        -regex 'archive/release-.+-[0-9]+' -printf '%f\0')

  if [ "${USE_PYTHON_SIGN_PLANNING:-}" = "y" ]; then
    local -a device_next_build_flags=()
    local device
    for device in "${!device_to_next_build[@]}"; do
      device_next_build_flags+=(--device-next-build="$device=${device_to_next_build[$device]}")
    done
    local -a build_number_flags=()
    [ -z "${BUILD_NUMBER:-}" ] || build_number_flags=(--build-numbers $BUILD_NUMBER)
    local -a prev_build_number_flags=()
    [ -z "${PREV_BUILD_NUMBER:-}" ] || prev_build_number_flags=(--prev-build-numbers $PREV_BUILD_NUMBER)
    local -a rollback_flag=()
    [ -z "${AVB_ROLLBACK_INDEX_OVERRIDE:-}" ] \
      || rollback_flag=(--avb-rollback-index-override "$AVB_ROLLBACK_INDEX_OVERRIDE")

    device_to_prev_build=()
    prev_builds_sorted=()
    local err=
    run_python_signing find-prev-builds \
      --archive-dirs "${prev_signed_dirs[@]}" \
      "${device_next_build_flags[@]}" \
      "${build_number_flags[@]}" \
      "${prev_build_number_flags[@]}" \
      "${rollback_flag[@]}" || err=$?
    if [ -z "$err" ]; then
      while IFS= read -r -d '' tag; do
        case "$tag" in
          prev)
            IFS= read -r -d '' device
            IFS= read -r -d '' build
            device_to_prev_build[$device]=$build
            ;;
          preexisting)
            IFS= read -r -d '' device
            IFS= read -r -d '' build
            device_to_preexisting_build[$device]=$build
            ;;
          sorted)
            IFS= read -r -d '' build
            prev_builds_sorted+=("$build")
            ;;
        esac
      done < "$PYTHON_SIGNING_OUTPUT"
    fi
    rm -f "$PYTHON_SIGNING_OUTPUT"
    [ -z "$err" ] || return "$err"

    prev_build_to_devices=()
    for device in "${!device_to_prev_build[@]}"; do
      local build=${device_to_prev_build[$device]}
      local current=${prev_build_to_devices[$build]:-}
      if [ -n "$current" ]; then
        prev_build_to_devices[$build]="$current,$device"
      else
        prev_build_to_devices[$build]="$device"
      fi
    done
    preexisting_build_to_devices=()
    for device in "${!device_to_preexisting_build[@]}"; do
      local buildnum=${device_to_preexisting_build[$device]}
      local current=${preexisting_build_to_devices[$buildnum]:-}
      if [ -n "$current" ]; then
        preexisting_build_to_devices[$buildnum]="$current,$device"
      else
        preexisting_build_to_devices[$buildnum]="$device"
      fi
    done
    return 0
  fi
  local dir
  device_to_prev_build=()
  for dir in "${prev_signed_dirs[@]}"; do
    local build=${dir##*-}
    local device=${dir#release-}
    device=${device%-*}
    if [ -n "${BUILD_NUMBER:-}" ]; then
      local buildnum
      for buildnum in $BUILD_NUMBER; do
        local expected_build=$buildnum
        if [ -n "${AVB_ROLLBACK_INDEX_OVERRIDE:-}" ]; then
          expected_build=$((expected_build + 1))
        fi
        if [ "$build" = "$expected_build" ]; then
          device_to_preexisting_build[$device]=$buildnum
          local current=${preexisting_build_to_devices[$buildnum]:-}
          if [ -n "$current" ]; then
            preexisting_build_to_devices[$buildnum]="$current,$device"
          else
            preexisting_build_to_devices[$buildnum]="$device"
          fi
          break
        fi
      done
    fi
    if [ -n "${PREV_BUILD_NUMBER:-}" ]; then
      local matches=
      local buildnum
      for buildnum in $PREV_BUILD_NUMBER; do
        if [ "$build" = "$buildnum" ]; then
          matches=y
          break
        fi
      done
      if [ -z "$matches" ]; then
        continue
      fi
    fi
    if [ -f "archive/$dir/$device-target_files-$build.zip" ]; then
      local prev_build=${device_to_prev_build[$device]:-}
      local next_build=${device_to_next_build[$device]:-}
      if [ -z "$prev_build" ] || [ "$build" -gt "$prev_build" ] && \
         { [ -z "$next_build" ] || [ "$build" -lt "$next_build" ] ; }; then
        device_to_prev_build[$device]=$build
      fi
    fi
  done
  prev_build_to_devices=()
  local device
  for device in "${!device_to_prev_build[@]}"; do
    local build=${device_to_prev_build[$device]}
    local current=${prev_build_to_devices[$build]:-}
    if [ -n "$current" ]; then
      prev_build_to_devices[$build]="$current,$device"
    else
      prev_build_to_devices[$build]="$device"
    fi
  done
  mapfile -d "" -t prev_builds_sorted < <(printf '%s\0' "${!prev_build_to_devices[@]}" | sort -z -n)
}

maybe_ask_about_prev_signed_device_builds() {
  if [ "$no_incremental" = "y" ]; then
    return 0
  fi
  if [ ! -d archive ]; then
    echo
    echo "Could not find an archive/ directory."
    echo "If you proceed, we will create it, but we will not be able to generate incrementals."
    echo "If this is a mistake, please ensure you are running this script from the proper"
    echo "directory, which should contain an archive/ subdirectory."
    echo
    confirm "WARNING: Create archive/ and continue without incrementals?" || return $?
    no_incremental=y
    mkdir archive || return $?
    return 0
  fi
  local any_found=
  echo
  printf "%s\n" "Found the following previous builds:"
  local build
  for build in "${prev_builds_sorted[@]}"; do
    [ -n "$build" ] || continue
    if [ "$BUILD_NUMBER" = "$build" ]; then
      # We'll deal with previous builds matching our current build later.
      continue
    fi
    any_found=y
    printf "  %s: %s\n" "$build" "${prev_build_to_devices[$build]}"
  done
  if [ -z "$any_found" ]; then
    echo "  None."
    echo
    confirm "WARNING: Proceed without generating any incremental builds?" \
      || return $?
    no_incremental=y
    return 0
  fi
  local -a missing_prior_builds=()
  for device in "${!device_to_next_build[@]}"; do
    if [ -z "${device_to_prev_build[$device]:-}" ]; then
      missing_prior_builds+=("$device")
    fi
  done
  if [ "${#missing_prior_builds[@]}" -gt 0 ]; then
    echo
    echo "Found no prior builds for ${#missing_prior_builds[@]} devices we plan to sign:"
    printf "  %s\n" "${missing_prior_builds[*]}"
    echo
    confirm "WARNING: Continue without incremental builds for these devices?" || return $?
  fi
}

sort_and_separate_devices_by_key_availability() {
  local device
  local -a device_to_next_build_sorted

  # 1. Sort devices by their order in all_devices
  for device in "${all_devices[@]}"; do
    [ -n "$device" ] || continue
    if [ -n "${device_to_next_build[$device]:-}" ]; then
      device_to_next_build_sorted+=("$device")
    fi
  done

  # 2. Separate into keys that are loaded or not loaded in the HSM.
  local err=
  populate_devices_with_loaded_keys_arrays "${device_to_next_build_sorted[@]}" || err=$?
  if [ -n "$err" ]; then
    {
      echo "Could not determine which devices have keys loaded."
    } >&2
    return $err
  fi

  if [ "${USE_PYTHON_SIGN_PLANNING:-}" = "y" ]; then
    local -a next_build_flags=()
    for device in "${!device_to_next_build[@]}"; do
      next_build_flags+=(--device-next-build="$device=${device_to_next_build[$device]}")
    done
    local -a prev_build_flags=()
    for device in "${!device_to_prev_build[@]}"; do
      prev_build_flags+=(--device-prev-build="$device=${device_to_prev_build[$device]}")
    done
    local -a preexisting_build_flags=()
    for device in "${!device_to_preexisting_build[@]}"; do
      preexisting_build_flags+=(--device-preexisting-build="$device=${device_to_preexisting_build[$device]}")
    done
    local -a rollback_flag=()
    [ -z "${AVB_ROLLBACK_INDEX_OVERRIDE:-}" ] \
      || rollback_flag=(--avb-rollback-index-override "$AVB_ROLLBACK_INDEX_OVERRIDE")

    local err=
    run_python_signing partition-signing-plan \
      --devices-with-loaded-keys "${devices_with_loaded_keys[@]}" \
      --devices-without-loaded-keys "${devices_without_loaded_keys[@]}" \
      "${next_build_flags[@]}" \
      "${prev_build_flags[@]}" \
      "${preexisting_build_flags[@]}" \
      "${rollback_flag[@]}" || err=$?
    if [ -z "$err" ]; then
      while IFS= read -r -d '' bucket && IFS= read -r -d '' value; do
        case "$bucket" in
          sign_with) sign_pairs_with_loaded_keys+=("$value") ;;
          sign_without) sign_pairs_without_loaded_keys+=("$value") ;;
          incr_with) incremental_triples_with_loaded_keys+=("$value") ;;
          incr_without) incremental_triples_without_loaded_keys+=("$value") ;;
        esac
      done < "$PYTHON_SIGNING_OUTPUT"
    fi
    rm -f "$PYTHON_SIGNING_OUTPUT"
    return "${err:-0}"
  fi

  for device in "${devices_with_loaded_keys[@]}"; do
    local next_build=${device_to_next_build[$device]:-}
    local next_target=$next_build
    if [ -n "${AVB_ROLLBACK_INDEX_OVERRIDE:-}" ]; then
      next_target=$((next_target + 1))
    fi
    local preexisting_build=${device_to_preexisting_build[$device]:-}
    if [ -n "$next_build" ] && [ "$next_build" != "$preexisting_build" ]; then
      sign_pairs_with_loaded_keys+=("$device,$next_build,$next_target")
    fi
    local prev_build=${device_to_prev_build[$device]:-}
    if [ -n "$prev_build" ]; then
      incremental_triples_with_loaded_keys+=("$device,$prev_build,$next_build")
    fi
  done
  for device in "${devices_without_loaded_keys[@]}"; do
    local next_build=${device_to_next_build[$device]:-}
    local next_target=$next_build
    if [ -n "${AVB_ROLLBACK_INDEX_OVERRIDE:-}" ]; then
      next_target=$((next_target + 1))
    fi
    local preexisting_build=${device_to_preexisting_build[$device]:-}
    if [ -n "$next_build" ] && [ "$next_build" != "$preexisting_build" ]; then
      sign_pairs_without_loaded_keys+=("$device,$next_build,$next_target")
    fi
    local prev_build=${device_to_prev_build[$device]:-}
    if [ -n "$prev_build" ]; then
      incremental_triples_without_loaded_keys+=("$device,$prev_build,$next_build")
    fi
  done
}

final_confirmation() {
  echo
  echo "Here's the plan:"
  maybe_dry_run=echo do_or_show
  echo
  confirm "Ready?" || return $?
}

deduce_build_number() {
  printf "%s\n" "${next_builds_sorted[*]}"
}

deduce_prev_build_number() {
  # Again, so that it factors in our chosen BUILD_NUMBER.
  gather_device_builds_to_sign || return $?
  find_prev_signed_device_builds || return $?
  printf "%s\n" "${prev_builds_sorted[*]}"
}

populate_devices_with_loaded_keys_arrays() {
  # This function will be overridden if a PKCS#11 vendor file is not used.
  echo "Vendor must override populate_devices_with_loaded_keys_arrays" >&2
  return 1
}

confirm() {
  while true; do
    printf "%s" "$1 (Y/N) "
    local response
    read -r response || [ -n "$response" ] || return 1
    case "$response" in
      Y|y)
        break ;;
      N|n)
        return 1 ;;
      *)
        echo "Please enter Y or N." >&2 ;;
    esac
  done
}

try() {
  local failed_again=
  while true; do
    local err=
    "$@" || err=$?
    if [ -n "$err" ]; then
      if [ "${SIGN_ASSUME_YES:-}" = "y" ]; then
        echo "$* failed (code $err). SIGN_ASSUME_YES=y is set, not retrying." >&2
        return $err
      fi
      if ! confirm "$(printf "%s failed%s (code %s). Try again?" "$1" "$failed_again" "$err")"; then
        echo "$* failed (code $err). Giving up..." >&2
        return $err
      fi
    else
      return 0
    fi
  done
}

err=0
parallel_signal=
main "$@" || err=$?
sign_cleanup || true
if [ -n "$parallel_signal" ]; then
  kill -s "$parallel_signal" $$
fi
exit $err
