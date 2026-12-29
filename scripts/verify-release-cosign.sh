#!/usr/bin/env bash
# Zero-Python release verification helper for Veil OSS Cosign-signed releases (Lv 48).
# Verifies SHA256SUMS + Sigstore Cosign bundle identity and OIDC issuer fail-closed.
set -euo pipefail
shopt -s nullglob

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "Usage: $0 <repo> <tag> <artifact_dir> [workflow_file]" >&2
  echo "Example: $0 mt4110/veil-proxy v0.7.0 ./downloads release.yml" >&2
  exit 2
fi

REPO="$1"
TAG="$2"
DIR="$3"
WORKFLOW="${4:-release.yml}"

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ || "$REPO" == *".."* ]]; then
  echo "ERROR: invalid repo format (expected owner/name): $REPO" >&2
  exit 2
fi

if [[ ! "$TAG" =~ ^v[A-Za-z0-9._+-]+$ || "$TAG" == *".."* ]]; then
  echo "ERROR: invalid tag format (expected v...): $TAG" >&2
  exit 2
fi

if [[ ! "$WORKFLOW" =~ ^[A-Za-z0-9._-]+\.ya?ml$ || "$WORKFLOW" == *".."* ]]; then
  echo "ERROR: invalid workflow filename (expected *.yml or *.yaml): $WORKFLOW" >&2
  exit 2
fi

OIDC_ISSUER="https://token.actions.githubusercontent.com"
IDENTITY="https://github.com/${REPO}/.github/workflows/${WORKFLOW}@refs/tags/${TAG}"

if ! command -v cosign >/dev/null 2>&1; then
  echo "ERROR: cosign is required for signature verification" >&2
  exit 2
fi

if [[ ! -d "$DIR" || -L "$DIR" ]]; then
  echo "ERROR: artifact_dir must be a regular non-symlink directory: $DIR" >&2
  exit 2
fi

cd -- "$DIR"

for required in SHA256SUMS SHA256SUMS.sigstore.json; do
  if [[ ! -f "$required" || -L "$required" ]]; then
    echo "ERROR: missing or symlink required release artifact: $required" >&2
    exit 1
  fi
done

if [[ ! -s SHA256SUMS ]]; then
  echo "ERROR: SHA256SUMS must not be empty" >&2
  exit 1
fi

if [[ -e SHA256SUMS.txt || -L SHA256SUMS.txt ]]; then
  if [[ ! -f SHA256SUMS.txt || -L SHA256SUMS.txt ]]; then
    echo "ERROR: SHA256SUMS.txt must be a regular non-symlink file" >&2
    exit 1
  fi
  if ! cmp -s -- SHA256SUMS SHA256SUMS.txt; then
    echo "ERROR: SHA256SUMS.txt does not match SHA256SUMS" >&2
    exit 1
  fi
fi

echo "[1/3] Verifying Cosign signature on SHA256SUMS (${IDENTITY})..."
cosign verify-blob \
  --bundle ./SHA256SUMS.sigstore.json \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  -- SHA256SUMS

echo "[2/3] Verifying SHA-256 checksums..."
SUM_LINE_RE='^[0-9a-fA-F]{64} [ *]([A-Za-z0-9._][A-Za-z0-9._+-]*)$'
SAFE_NAME_RE='^[A-Za-z0-9._][A-Za-z0-9._+-]*$'
sum_entries=()
sum_tarballs=()
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ ! "$line" =~ $SUM_LINE_RE ]]; then
    echo "ERROR: invalid or path-traversing entry in SHA256SUMS: $line" >&2
    exit 1
  fi
  entry="${BASH_REMATCH[1]}"
  if [[ "$entry" == *".."* || ! -f "$entry" || -L "$entry" ]]; then
    echo "ERROR: checksum target missing, symlink, or unsafe: $entry" >&2
    exit 1
  fi
  sum_entries+=("$entry")
  if [[ "$entry" == *.tar.gz ]]; then
    sum_tarballs+=("$entry")
  fi
done < SHA256SUMS

if [[ ${#sum_entries[@]} -eq 0 ]]; then
  echo "ERROR: SHA256SUMS contains no checksum entries" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum --strict -c -- SHA256SUMS
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 --strict -c -- SHA256SUMS
else
  echo "ERROR: neither sha256sum nor shasum is available" >&2
  exit 2
fi

echo "[3/3] Verifying tarball parity and all Cosign bundles..."
tarballs=( *.tar.gz )
if [[ ${#tarballs[@]} -eq 0 ]]; then
  echo "ERROR: no *.tar.gz release artifacts found in $DIR" >&2
  exit 1
fi

in_list() {
  local needle="$1"
  shift
  local item
  for item in "$@"; do
    if [[ "$item" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

# Bidirectional parity: every *.tar.gz in $DIR must appear in SHA256SUMS and vice versa.
if [[ ${#sum_tarballs[@]} -eq 0 ]]; then
  echo "ERROR: SHA256SUMS contains no *.tar.gz release tarball entries" >&2
  exit 1
fi
for target in "${tarballs[@]}"; do
  if [[ ! -f "$target" || -L "$target" ]]; then
    echo "ERROR: tarball must be a regular non-symlink file: $target" >&2
    exit 1
  fi
  if ! in_list "$target" "${sum_tarballs[@]}"; then
    echo "ERROR: release tarball missing from SHA256SUMS: $target" >&2
    exit 1
  fi
  bundle="${target}.sigstore.json"
  if [[ ! -f "$bundle" || -L "$bundle" ]]; then
    echo "ERROR: missing or symlink Cosign bundle for tarball: $bundle" >&2
    exit 1
  fi
done

for target in "${sum_tarballs[@]}"; do
  if ! in_list "$target" "${tarballs[@]}"; then
    echo "ERROR: SHA256SUMS tarball missing from artifact directory: $target" >&2
    exit 1
  fi
done

# Verify every *.sigstore.json bundle present (tarballs, BINARIES.SHA256SUMS, Cargo.lock.sbom, etc.).
bundles=( *.sigstore.json )
verified_bundles=0
for bundle in "${bundles[@]}"; do
  if [[ ! -f "$bundle" || -L "$bundle" ]]; then
    echo "ERROR: symlink or non-regular Cosign bundle: $bundle" >&2
    exit 1
  fi
  target="${bundle%.sigstore.json}"
  if [[ ! "$target" =~ $SAFE_NAME_RE || "$target" == *".."* || ! -f "$target" || -L "$target" ]]; then
    echo "ERROR: orphan, symlink, or unsafe Cosign bundle target: $bundle -> $target" >&2
    exit 1
  fi
  if [[ "$bundle" == "SHA256SUMS.sigstore.json" ]]; then
    verified_bundles=$((verified_bundles + 1))
    continue
  fi
  cosign verify-blob \
    --bundle "./${bundle}" \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$OIDC_ISSUER" \
    -- "$target"
  verified_bundles=$((verified_bundles + 1))
done

echo "COSIGN_VERIFY_PASS repo=${REPO} tag=${TAG} tarballs=${#tarballs[@]} bundles=${verified_bundles}"
