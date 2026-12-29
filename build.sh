#!/bin/bash
set -euo pipefail

make clean
make all FINALPACKAGE=1 PROFILE_COMMAND_SECRET="${PROFILE_COMMAND_SECRET:-fuckos-profile-local-v1}"

# Второй продукт: ручное меню поверх Instagram (отдельная dylib).
make -C spoof_ui clean
make -C spoof_ui all FINALPACKAGE=1

OUTPUT_DIR="${PWD}/artifact"
rm -rf "${OUTPUT_DIR}"
mkdir -p "${OUTPUT_DIR}"

find_dylib() {
  local name="$1"
  while IFS= read -r candidate; do
    if file "${candidate}" | grep -q "dynamically linked shared library"; then
      echo "${candidate}"
      return 0
    fi
  done < <(find "${PWD}" -type f -name "${name}" ! -path '*.dSYM/*' 2>/dev/null)
  return 1
}

DYLIB_PATH="$(find_dylib spoof.dylib || true)"
UI_DYLIB_PATH="$(find_dylib spoof_ui.dylib || true)"

if [[ -z "${DYLIB_PATH}" ]]; then
  echo "spoof.dylib was not produced"
  exit 1
fi
if [[ -z "${UI_DYLIB_PATH}" ]]; then
  echo "spoof_ui.dylib was not produced"
  exit 1
fi

cp "${DYLIB_PATH}" "${OUTPUT_DIR}/spoof.dylib"
cp "${UI_DYLIB_PATH}" "${OUTPUT_DIR}/spoof_ui.dylib"
file "${OUTPUT_DIR}/spoof.dylib"
file "${OUTPUT_DIR}/spoof_ui.dylib"
shasum -a 256 "${OUTPUT_DIR}/spoof.dylib" "${OUTPUT_DIR}/spoof_ui.dylib"
