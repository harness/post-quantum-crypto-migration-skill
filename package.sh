#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SKILL_DIR="$ROOT_DIR/skills/post-quantum-crypto-migration"
OUTPUT="${1:-$ROOT_DIR/dist/post-quantum-crypto-migration.zip}"

if [[ "$OUTPUT" != /* ]]; then
  OUTPUT="$PWD/$OUTPUT"
fi

if [[ ! -f "$SKILL_DIR/SKILL.md" ]]; then
  echo "error: skill manifest not found: $SKILL_DIR/SKILL.md" >&2
  exit 1
fi

if ! command -v zip >/dev/null 2>&1; then
  echo "error: the packaging script requires the system 'zip' command" >&2
  exit 1
fi

case "$OUTPUT" in
  "$SKILL_DIR"/*)
    echo "error: output archive cannot be inside the skill directory" >&2
    exit 1
    ;;
esac

mkdir -p -- "$(dirname -- "$OUTPUT")"
rm -f -- "$OUTPUT"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/post-quantum-crypto-migration-package.XXXXXX")"
trap 'rm -rf -- "$STAGE_DIR"' EXIT
mkdir -p -- "$STAGE_DIR/post-quantum-crypto-migration"
cp -R -- "$SKILL_DIR"/. "$STAGE_DIR/post-quantum-crypto-migration"/
cp -- "$ROOT_DIR/LICENSE" "$STAGE_DIR/post-quantum-crypto-migration/LICENSE"

(
  cd "$STAGE_DIR"
  zip -q -r "$OUTPUT" post-quantum-crypto-migration
)

if command -v unzip >/dev/null 2>&1; then
  unzip -t "$OUTPUT" >/dev/null
fi

printf 'Created %s\n' "$OUTPUT"
