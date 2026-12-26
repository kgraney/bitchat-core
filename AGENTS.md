# AGENTS.md

Instructions for AI coding agents and contributors working in `bitchat-core`.

## Formatting & Linting (Mandatory Before Every Commit)

Always format and lint the entire workspace before committing:

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

CI runs `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` as hard gates—never commit unformatted Rust code or clippy warnings.

## Architectural Invariants

All changes must preserve these CI-enforced invariants (`./scripts/check-invariants.sh`):

1. **Synchronous, Sans-I/O Design:** Zero async runtimes (`tokio`, `async-std`, `smol`), zero BLE/network/disk I/O, and explicit caller-supplied timestamps (`now_ms` / `now_secs`) for deterministic testing and formal verification.
2. **Pure-Rust Cryptography:** Zero C crypto dependencies (`secp256k1-sys` and `openssl-sys` are forbidden) to avoid symbol collisions on Apple platforms and keep builds reproducible.
3. **Strict Crate DAG:**
   - `crates/bitchat-wire` — leaf crate (outer framing, TLV codecs, media/Cashu/group/voice codecs).
   - `crates/bitchat-crypto`, `crates/bitchat-nostr`, `crates/bitchat-protocol` — depend only on `bitchat-wire` (never on each other).
   - `crates/bitchat-ffi` — thin UniFFI 0.33 facade depending on all four core crates; stateful engines are wrapped in `std::sync::Mutex`.
4. **Mobile Size Budget:** Release builds use `opt-level = "z"`, LTO, `panic = "abort"`, and stripping. CI enforces a **5 MiB** ceiling on the host Linux release `cdylib` (`.github/workflows/ci.yml`), and `scripts/verify-artifacts.sh android` enforces a **10 MiB** per-ABI ceiling on Android JNI `.so` libraries (linked with `--pack-dyn-relocs=android` and `--icf=all`).

## UniFFI Bindings & Golden Snapshots

- Generated language bindings under `bindings/` are gitignored (except `bindings/swift/Package.swift`).
- Checked-in golden snapshots live in `tests/golden_bindings/` so every FFI surface change is intentional and reviewable.
- Whenever you modify exported types, functions, or objects in `crates/bitchat-ffi`:
  ```sh
  python3 tests/test_golden_bindings.py --update
  ```
- Verify generated bindings match the golden copy byte-for-byte:
  ```sh
  python3 tests/test_golden_bindings.py
  ```

## Verification & Testing Checklist

Before finishing non-trivial changes, run the applicable checks:

```sh
./scripts/check-invariants.sh   # Enforce zero async runtime & zero C crypto
./scripts/test-all.sh           # Rust unit/golden/negative/E2E + golden bindings diff + Python FFI E2E
./scripts/verify-formal.sh      # 3-layer formal verification: Proptest + TLA+/TLC + Kani CBMC
./scripts/coverage.sh           # LLVM line coverage report (enforces >= 85% floor)
```

When adding security-critical, parsing, rate-limiting, or arithmetic logic:
- Add unit tests (including negative/boundary/truncation cases).
- Add Kani CBMC proof harnesses (`#[kani::proof]` in the crate's `src/kani_proofs.rs`) for overflow-freedom, panic-freedom, and security policy invariants.
- Update or add TLA+ specs under `formal/tla/` and `proptest` refinement suites when introducing distributed protocol state machines.

## Reproducible Native Artifacts

Always build vendored artifacts from a **clean git working tree** (`git status` clean, `git_dirty_files: 0` in `PROVENANCE.json`):

```sh
# 4-ABI 16 KiB-aligned Android bundle (pinned Docker NDK r27d + Rust toolchain)
./scripts/rebuild-android-in-container.sh
./scripts/verify-artifacts.sh android

# Apple XCFramework + SwiftPM bundle (macOS + Xcode)
./scripts/build-apple.sh
./scripts/verify-artifacts.sh apple
```

## Documentation Conventions

- Keep `README.md` and `docs/` updated when adding FFI modules/objects, Kani harnesses, or TLA+ specs.
- Do not reference historical development phases ("Slices"); keep historical iOS/Android divergence rationale confined to `docs/MOTIVATION.md`.
- Use GitHub-compatible Mermaid diagrams and GitHub MathJax syntax (` ```math ` blocks and `` $`...`$ `` inline).
