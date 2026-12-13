#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="x86_64-pc-windows-gnu"
OUTPUT_DIR="${ARXIR_OUTPUT_DIR:-$HOME/Downloads}"

NAMES=(
  arxir-core
  arxir-file-audit
  arxir-application-investigation
  arxir-audit-correlate
  arxir-trust-review
  arxir-kernel-review
  arxir-driver-trust
  arxir-process-integrity
  arxir-network-exposure
  arxir-investigation-state
  arxir-response-plan
  arxir-evidence-review
  arxir-network-service-review
  arxir-boot-chain-review
  arxir-code-integrity-investigation
  arxir-sensitive-baseline
  arxir-correlation-score
  arxir-hardware-advisory
  arxir-threat-hypotheses
  arxir-reasoning-web
  arxir-forensic-export
  arxir-behavior-hunt
  arxir-defender-evidence
  arxir-defender-tamper-review
  arxir-persistence-execution-review
  arxir-memory-execution-review
  arxir-kernel-runtime-integrity
  arxir-firmware-identity-review
  arxir-runtime-resource-review
  arxir-collection-integrity-review
  arxir-network-identity-review
  arxir-network-deep-review
  arxir-privilege-surface-review
  arxir-telemetry-integrity-review
  arxir-security-controls-review
  arxir-remote-access-review
  arxir-execution-policy-review
  arxir-identity-access-review
  arxir-platform-hardening-review
  arxir-virtualization-boundary-review
  arxir-observation-integrity-review
  arxir-user-scope-access-review
  arxir-user-exposure-audit
  arxir-admin-exposure-audit
  arxir-standard-user-response-plan
  arxir-developer-credential-view
)

for command in cargo file sha256sum zip unzip mktemp base64 sed grep; do
  command -v "$command" >/dev/null ||
    { echo "ARXIR_RELEASE_BUILD_ERROR=missing_command:$command"; exit 1; }
done

mkdir -p "$OUTPUT_DIR"

# Remove local build paths from compiler-generated strings and metadata.
# Rust applies the last matching remap, so the project rule follows HOME.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/build --remap-path-prefix=$PROJECT_ROOT=/src"

for name in "${NAMES[@]}"; do
  cargo build --manifest-path "$PROJECT_ROOT/Cargo.toml" \
    --locked \
    --release \
    --target "$TARGET" \
    --bin "$name"
done

TEMP_DIR="$(mktemp -d)"
PACKAGE_NAME="arxir"
ROOT="$TEMP_DIR/$PACKAGE_NAME"
BIN="$ROOT/bin"
OUT="$OUTPUT_DIR/$PACKAGE_NAME.cmd"
ARCHIVE="$TEMP_DIR/$PACKAGE_NAME.zip"

cleanup() {
  rm -rf "$TEMP_DIR"
}
trap cleanup EXIT

mkdir -p "$BIN" "$ROOT/scripts" "$ROOT/output"

for name in "${NAMES[@]}"; do
  source_file="$PROJECT_ROOT/target/$TARGET/release/$name.exe"

  if ! file "$source_file" | grep -qiE 'PE32.*(Windows.*x86-64|x86-64.*Windows)'; then
    file "$source_file"
    echo "ARXIR_RELEASE_BUILD_ERROR=invalid_windows_pe:$name"
    exit 1
  fi

  cp "$source_file" "$BIN/$name.exe"
done

cp "$PROJECT_ROOT/installer/windows/Run-Arxir-Complete-Investigation.ps1" \
  "$ROOT/scripts/Run-Arxir-Complete-Investigation.ps1"

cp "$PROJECT_ROOT/installer/windows/Invoke-Arxir-Mission.ps1" \
  "$ROOT/scripts/Invoke-Arxir-Mission.ps1"


cp "$PROJECT_ROOT/installer/windows/Run-Arxir-User-Scope-Review.ps1" \
  "$ROOT/scripts/Run-Arxir-User-Scope-Review.ps1"

cp "$PROJECT_ROOT/installer/windows/Run-Arxir-User-Exposure-Audit.ps1" \
  "$ROOT/scripts/Run-Arxir-User-Exposure-Audit.ps1"

cp "$PROJECT_ROOT/installer/windows/Run-Arxir-Standard-User-Audit.ps1" \
  "$ROOT/scripts/Run-Arxir-Standard-User-Audit.ps1"

cp "$PROJECT_ROOT/installer/windows/Run-Arxir-Developer-Exposure-View.ps1" \
  "$ROOT/scripts/Run-Arxir-Developer-Exposure-View.ps1"

cp "$PROJECT_ROOT/installer/windows/Run-Arxir-Administrator-Exposure-Audit.ps1" \
  "$ROOT/scripts/Run-Arxir-Administrator-Exposure-Audit.ps1"
cp "$PROJECT_ROOT/installer/windows/Run-Arxir-Network-Deep-Review.ps1" \
  "$ROOT/scripts/Run-Arxir-Network-Deep-Review.ps1"

cp "$PROJECT_ROOT/installer/windows/Run-Arxir.ps1" \
  "$ROOT/scripts/Run-Arxir.ps1"

cp "$PROJECT_ROOT/installer/windows/arxir.ps1" \
  "$ROOT/arxir.ps1"
cp "$PROJECT_ROOT/installer/windows/arxir.cmd" \
  "$ROOT/arxir.cmd"


cp "$PROJECT_ROOT/installer/windows/Run-Arxir-Layer.ps1" \
  "$ROOT/scripts/Run-Arxir-Layer.ps1"
cp "$PROJECT_ROOT/installer/windows/Write-Arxir-Terminal-Results.ps1" \
  "$ROOT/scripts/Write-Arxir-Terminal-Results.ps1"

cp "$PROJECT_ROOT/installer/windows/Arxir-COMMANDS.txt" \
  "$ROOT/Arxir-COMMANDS.txt"

cp "$PROJECT_ROOT/README.md" "$ROOT/README.md"
cp "$PROJECT_ROOT/Commands.md" "$ROOT/Commands.md"
cp "$PROJECT_ROOT/Changelog.md" "$ROOT/Changelog.md"
cp "$PROJECT_ROOT/LICENSE" "$ROOT/LICENSE"

UNIX_HOME_PREFIX="/""home/"
if LC_ALL=C grep -aEq "${UNIX_HOME_PREFIX}|/Users/|DESKTOP-" "$BIN"/*.exe; then
  echo "ARXIR_RELEASE_BUILD_ERROR=local_build_path_detected"
  exit 1
else
  scan_status=$?
  if (( scan_status != 1 )); then
    echo "ARXIR_RELEASE_BUILD_ERROR=binary_path_scan_failed:$scan_status"
    exit 1
  fi
fi

(
  cd "$ROOT"
  sha256sum \
    bin/*.exe \
    arxir.ps1 \
    arxir.cmd \
    scripts/*.ps1 \
    Arxir-COMMANDS.txt \
    README.md \
    Commands.md \
    Changelog.md \
    LICENSE \
    > SHA256SUMS.txt
)

(
  cd "$TEMP_DIR"
  zip -qr "$ARCHIVE" "$PACKAGE_NAME"
)

unzip -t "$ARCHIVE" >/dev/null
{
  cat "$PROJECT_ROOT/installer/windows/arxir-unzip.cmd"
  printf ':ARXIR_ARCHIVE_BASE64\n'
  base64 "$ARCHIVE" | sed 's/^/::/'
} > "$TEMP_DIR/$PACKAGE_NAME.cmd"
mv -f "$TEMP_DIR/$PACKAGE_NAME.cmd" "$OUT"

echo "ARXIR_RELEASE_BUILD_PASS=true"
echo "BINARIES_PACKAGED=${#NAMES[@]}"
echo "SELF_EXTRACTING_PACKAGE=$OUT"
