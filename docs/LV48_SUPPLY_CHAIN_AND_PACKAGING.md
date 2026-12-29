# Veil Suite Lv 48 — Supply-Chain Audit, Cosign Verification & Packaging Policy

## 1. Zero-Python Supply-Chain Verification

All 10 active Veil repositories (`veil-presign`, `veil-warden`, `veil-amnesia`, `veil-tell`, `veil-proxy`, `veil-arena`, `veil-db-guard`, `veil-blackhole`, `veil-gate`, `veil-mesh-consensus`) adhere to:
- **Zero Python** across product code, tests, build scripts, CI workflows, and operational helpers.
- **OSV-Scanner clean (`0` unfiltered advisories)** across all `Cargo.lock` files.
- **40-character commit-SHA pinned GitHub Actions**, `permissions: {}` least-privilege defaults, and pre-build `v$(cargo metadata version) == $GITHUB_REF_NAME` tag-parity gates for tagged release builds.
- **Sigstore/Cosign keyless OIDC signing** + `SHA256SUMS` + `Cargo.lock.sbom` provenance on official binary GitHub Releases (e.g., `veil-arena` publishes `veil-arena`, `veil-arena-resilience`, and `veil-status` via `release-build.yml`). Repositories focused on local verification and source distribution (such as `veil-gate`) follow the same zero-Python, pinned-Actions, and OSV-clean standards without shipping standalone prebuilt binary release tarballs.

Verify any downloaded GitHub Release directory without Python using the repository's actual published tag and release workflow filename (for example, `veil-arena` uses `release-build.yml`, while other binary-release repositories use `release.yml`):
```bash
chmod +x scripts/verify-release-cosign.sh
./scripts/verify-release-cosign.sh mt4110/veil-arena v0.22.0 ./downloads release-build.yml
# Example for repositories publishing via release.yml (replace <tag> with the actual release tag):
./scripts/verify-release-cosign.sh mt4110/veil-proxy v0.7.0 ./downloads release.yml
```

## 2. Homebrew Distribution Status (Deferred Until `0.99.9`)

- Per project release policy, **public Homebrew Tap distribution (e.g., `mt4110/homebrew-veil`) is intentionally deferred until the stack reaches `v0.99.9` maturity**.
- The existing reference formula at `packaging/homebrew/veil-suite.rb` is preserved for internal packaging verification and SHA-256 parity checks without creating or publishing a dedicated external Tap repository prematurely.
