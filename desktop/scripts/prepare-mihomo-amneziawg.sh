#!/usr/bin/env bash
set -euo pipefail

CORE_DIR="$1"
PATCH="$2"
STAGE="$3"
MODULE="github.com/metacubex/amneziawg-go"

SOURCE="$(cd "${CORE_DIR}/Clash.Meta" && go mod download "${MODULE}" &&
  go list -m -f '{{.Dir}}' "${MODULE}")"
test -n "${SOURCE}"
DEST="${STAGE}/amneziawg"
if command -v cygpath >/dev/null 2>&1; then
  SOURCE="$(cygpath -u "${SOURCE}")"
fi
mkdir -p "${DEST}"
cp -R "${SOURCE}/." "${DEST}"
chmod -R u+w "${DEST}"
sed 's/\r$//' "${PATCH}" | git -C "${DEST}" apply

# Keep the v1/v2 fork adapters and use the v3.1.20261221 update in the same build.
MODFILE="${STAGE}/mihomo.mod"
cp "${CORE_DIR}/go.mod" "${MODFILE}"
cp "${CORE_DIR}/go.sum" "${STAGE}/mihomo.sum"
if command -v cygpath >/dev/null 2>&1; then
  DEST="$(cygpath -m "${DEST}")"
fi
go -C "${CORE_DIR}" mod edit -modfile="${MODFILE}" -replace="${MODULE}=${DEST}"