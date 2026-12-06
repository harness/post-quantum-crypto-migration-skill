#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SKILL_DIR="$ROOT_DIR/skills/post-quantum-crypto-migration"
MODE="install"
if [[ "${1:-}" == "--uninstall" ]]; then
  MODE="--uninstall"
fi
if [[ "$MODE" == "--uninstall" ]]; then
  INSTALL_ROOT="${2:-$ROOT_DIR/.agents/skills}"
elif [[ "$MODE" == "install" ]]; then
  INSTALL_ROOT="${1:-$ROOT_DIR/.agents/skills}"
else
  echo "Usage: ./install.sh [destination-root]" >&2
  echo "       ./install.sh --uninstall [destination-root]" >&2
  exit 2
fi
if [[ "$MODE" == "install" && "$#" -gt 1 ]] || [[ "$MODE" == "--uninstall" && "$#" -gt 2 ]]; then
  echo "error: too many arguments" >&2
  exit 2
fi

if [[ "$INSTALL_ROOT" != /* ]]; then
  INSTALL_ROOT="$PWD/$INSTALL_ROOT"
fi

if [[ ! -f "$SKILL_DIR/SKILL.md" ]]; then
  echo "error: skill manifest not found: $SKILL_DIR/SKILL.md" >&2
  exit 1
fi

mkdir -p -- "$INSTALL_ROOT"
INSTALL_ROOT="$(cd -- "$INSTALL_ROOT" && pwd -P)"
TARGET_DIR="$INSTALL_ROOT/post-quantum-crypto-migration"

case "$TARGET_DIR" in
  "$SKILL_DIR"|"$SKILL_DIR"/*)
    echo "error: installation destination cannot be the skill source or inside it" >&2
    exit 1
    ;;
esac

if [[ -L "$TARGET_DIR" ]]; then
  echo "error: installation destination cannot be a symbolic link: $TARGET_DIR" >&2
  exit 1
fi

if [[ -e "$TARGET_DIR" && ! -d "$TARGET_DIR" ]]; then
  echo "error: installation destination is not a directory: $TARGET_DIR" >&2
  exit 1
fi

if [[ "$MODE" == "--uninstall" ]]; then
  if [[ -d "$TARGET_DIR" ]]; then
    rm -rf -- "$TARGET_DIR"
  fi
  printf 'Uninstalled %s\n' "$TARGET_DIR"
  exit 0
fi

STAGE_DIR="$(mktemp -d "$INSTALL_ROOT/.post-quantum-crypto-migration.install.XXXXXX")"
trap 'rm -rf -- "$STAGE_DIR"' EXIT
cp -R -- "$SKILL_DIR"/. "$STAGE_DIR"/
cp -- "$ROOT_DIR/LICENSE" "$STAGE_DIR/LICENSE"

if [[ -d "$TARGET_DIR" ]]; then
  rm -rf -- "$TARGET_DIR"
fi

mv -- "$STAGE_DIR" "$TARGET_DIR"
trap - EXIT

printf 'Installed %s\n' "$TARGET_DIR"
