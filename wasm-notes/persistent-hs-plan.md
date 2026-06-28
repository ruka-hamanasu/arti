# Plan: persistent hidden-service support on wasm, for voltrevo/arti

Target repo: `github.com/voltrevo/arti`, branch off `voltrevo/main`. Consumed by
`github.com/privacy-ethereum/tor-js` (pins `voltrevo/main` @ `68c56a58`).
Arti (`tpo/core/arti`) upstreaming is out of scope here.

> **Rev 2** — corrections from code review folded in. Headline changes: the
> `tor_persist::state_dir` module is fs-only and is depended on **unconditionally**
> by tor-hsservice — making it the core of PR 1, not a footnote. `voltrevo/main`
> has **no `MemoryStateMgr`**, so the non-fs path uses `AnyStateMgr` directly. The
> client already retains+locks an `AnyStateMgr`, simplifying PR 3.

## Goal & persistence model

Host a **persistent** onion service from a wasm browser build: the `.onion`
address (and the descriptor it republishes) survives page reloads — important
for mobile, where background pages are unloaded aggressively.

| State | Reload behaviour | Backend |
|---|---|---|
| HsId identity key + descriptor-signing keys | **persist** (stable `.onion`) | new KeyValueStore-backed `Keystore` in `KeyMgr` |
| IPT set: chosen intro relays + per-IPT keys + publish records | **persist** (republish identical descriptor) | injected `AnyStateMgr` (`DynStorageHandle`) |
| Guards / netdir / dir-cache | already persisted | voltrevo `.storage()` split |
| IPT replay log + PoW nonces | in-memory, rebuilt | non-fs path (`raw_subdir` → `None`); PoW off on wasm |

Unavoidable on reload regardless of persistence: the live intro-point **circuits**
die with the page and are rebuilt. Persisting IPT identity/keys means we
re-establish to the *same* relays and republish the *same* descriptor, so cached
clients aren't disrupted and keys are never regenerated.

`voltrevo/main` has **no `#1186`/onion-service-on-wasm work** — stock upstream
tor-hsservice + a 5-line pow cfg fix. We port the reusable `#1186` plumbing from
`wasm-hidden-services` and add the wasm-persistent parts. PRs are dependency-ordered.

---

## PR 1 — make `tor-hsservice` build & link on wasm  ← the hard one

**Core problem (review finding):** `tor_persist::state_dir` is gated
`#[cfg(feature = "state-dir")]` and is built entirely on `std::fs` +
`fs_mistrust` + `fslock_guard` + `filetime` (`tor-persist/src/state_dir.rs`,
`lib.rs:64`). It will not compile on `wasm32-unknown-unknown`. Yet
`tor-hsservice/Cargo.toml:133` depends on `tor-persist` with
`features=["state-dir"]` unconditionally, `arti-client`'s `onion-service-service`
pulls `tor-persist/state-dir` (`arti-client/Cargo.toml:116`), and `svc_state.rs`
names `state_dir::{StateDirectory, InstanceStateHandle, InstanceRawSubdir,
StorageHandle}` unconditionally.

**Approach: keep `state_dir` native-only; cfg-gate every fs/Persistent path in
tor-hsservice off wasm.** (Making `state_dir` itself wasm-buildable would require
`fs_mistrust`/`fslock_guard`/`filetime` to build on wasm — not viable.) On wasm,
the only `HsInstanceState` variant is the `AnyStateMgr`-backed one; the
`Persistent(InstanceStateHandle)` fs variant is `#[cfg(not(target_family="wasm"))]`.

Port the reusable half of `wasm-hidden-services` commit `8393be7ade`, with these
files (crates/tor-hsservice/src):
- `internal_prelude.rs:~28` — gate `std::fs`/`File`/`OpenOptions` imports behind
  `#[cfg(not(target_family="wasm"))]`.
- `svc_state.rs` (**new**, ported + adapted):
  - `use tor_persist::state_dir::*` and the `Persistent` variant →
    `#[cfg(not(target_family="wasm"))]`.
  - **Drop `MemoryStateMgr`** (absent on voltrevo/main — `tor-persist/lib.rs:73`
    has no `memory` module/export). Replace the throwaway `Ephemeral(MemoryStateMgr)`
    variant with `StateMgr(AnyStateMgr)`. The injected store is the persistent-wasm
    case (`AnyStateMgr::from_custom(injected)`); a fresh in-memory `KeyValueStore`
    wrapped in `from_custom` covers the no-injection fallback.
  - `storage_handle` on the StateMgr path must take the **`HsNickname`** and build
    a namespaced key `hss/<nickname>/<key>` (see Namespacing). Fix the stale doc
    comment that claims "key must satisfy slug restrictions" — raw StateMgr keys
    are **not** slug-validated (review confirmed), so the `/`-separated key is fine.
  - `raw_subdir` returns `None` on the StateMgr path → replay/PoW in memory.
- `ipt_set.rs:6` — `IptSetStorageHandle` → `HsStorageHandle<StateRecord>` (the
  "ipts" publication-record slot). **(was missing from rev 1)**
- `ipt_mgr.rs` — `replay_log_dir: Option<InstanceRawSubdir>` (~79); branch
  `IptReplayLog::new_ephemeral()` vs `new_logged()` (~465); **and** gate the
  replay-log GC `fs::read_dir`/`remove_file` at **~1376** behind
  `if let Some(replay_log_dir) = …`. **(GC path was missing from rev 1)**
- `replay.rs:~120,~158` — real public `new_ephemeral()`; `OpenOptions` path stays
  behind the persistent/native branch.
- `pow/v1.rs`, `pow/v1_stub.rs`, and the `raw_subdir("pow_nonces")` call site in
  `lib.rs:~326` — accept `Option<InstanceRawSubdir>`; full-PoW rejects no-dir
  (`StartupError::EphemeralWithPowV1`). PoW stays off in the wasm build.
- `config/restricted_discovery/key_provider.rs:~8,~148` — gate the
  `fs::read_dir` `DirectoryKeyProvider` behind `not(wasm)`; `StaticKeyProvider`
  is the wasm-usable variant.
- `lib.rs` — `state_dir: Option<StateDirectory>` (`#[builder(default)]`, fs type
  cfg-gated); builder selects `HsInstanceState` (see PR 3 for the injected setter).

**Feature wiring (folded in from old PR 4 — not separable; the wasm build can't
link without it):**
- `tor-hsservice/Cargo.toml` — make the `tor-persist/state-dir` dep
  `[target.'cfg(not(target_family="wasm"))'.dependencies]` (or a feature the wasm
  build omits).
- `arti-client/Cargo.toml:116` — restructure `onion-service-service` so the wasm
  build gets `tor-hsservice` + `keymgr` + the kvstore keystore **without**
  `tor-persist/state-dir`.

Skipped from `8393be7ade`: the public ephemeral-service *option* and
ephemeral-only test helpers (unless voltrevo asks).

Verify: `cargo check/clippy -p tor-hsservice --target wasm32-unknown-unknown
--no-default-features`; native `cargo test -p tor-hsservice` unchanged.

---

## PR 2 — KeyValueStore-backed `Keystore` (key persistence)

- crates/tor-keymgr — port `encode_key_to_bytes`/`decode_key_from_bytes` + the
  `RawEntryId` re-export from `wasm-hidden-services` (`keystore/arti.rs:115,133`,
  the !4169 carve-out). They encode `KeystoreItem::Key` as OpenSSH-string bytes
  and `::Cert` as raw bytes — the exact set HS uses (ed25519/expanded HsId,
  x25519, descriptor-signing key as Keys; descriptor-signing cert as Cert),
  identical to `ArtiNativeKeystore`. Decode is symmetric.
- crates/tor-keymgr/src/keystore/kvstore.rs (**new**) — `KvKeystore` implementing
  `Keystore` (keystore.rs:20): `id/contains/get/insert/remove/list`. Model on
  `ArtiEphemeralKeystore` (`keystore/ephemeral.rs:21,60-129`) but back the map with
  `Arc<dyn KeyValueStore>` under a `keys:` prefix.
  - **Store key must encode BOTH `ArtiPath` AND `KeystoreItemType`** (review
    finding): the native store uses the item-type as a file extension, ephemeral
    keys its map on the `(ArtiPath, KeystoreItemType)` tuple. Without the type,
    distinct items at one path collide and `list()` can't reconstruct the type.
  - `list()` must be a **real** implementation (not a stub): key-expiry calls
    `list_matching("hss/<nickname>/*")` (`lib.rs:690`
    `KeyPathPattern::Arti(format!("hss/{}/*", nickname))`).
  - `raw_entry_id`/`remove_unchecked` are `#[cfg(onion-service-cli-extra)]` — out
    of scope, leave under that cfg.
- `KeystoreId` e.g. `"kvstore"`.

Verify: round-trip unit tests (ed25519 + expanded HsId keypair, x25519,
descriptor-signing cert) against an in-memory `KeyValueStore` stub; `list_matching`
returns the inserted entries; native build unaffected.

---

## PR 3 — wasm keymgr + onion-service launch wiring (arti-client)

Most state plumbing already exists on voltrevo; this PR is smaller than rev 1 assumed.

**Already present (reuse, don't rebuild):** `TorClient` holds `statemgr:
AnyStateMgr` (`client.rs:150`), locked once at `client.rs:972`; the builder has a
`state_mgr(AnyStateMgr)` setter (`builder.rs:182`), a `storage()` unified split
(`builder.rs:204-206`), and `resolve_statemgr` already errors on wasm if none was
injected (`builder.rs:275-286`). So `launch_onion_service` can read
`self.client.statemgr` directly — **no new client field for state**.

Work:
- arti-client `storage.rs` — `split_storage` already builds `shared: Arc<dyn
  KeyValueStore>` internally (`storage.rs:41`); widen it to also **return that Arc**
  (or build the `KvKeystore` there) so the keystore can share the one store. The
  raw store is the **only** thing not currently retained.
- arti-client `builder.rs` — in `storage()` (204) stash the shared
  `Arc<dyn KeyValueStore>` (`self.kvstore = Some(...)`); thread it into client
  creation. (`state_mgr`/`dir_store` setters unchanged.)
- arti-client `client.rs` `create_keymgr` (**311**, currently `return Ok(None)` on
  wasm at 313-317) — when a `KeyValueStore` was injected, build `KeyMgr` with
  `KvKeystore` (PR 2) as primary store instead of `None`. Thread
  `Option<Arc<dyn KeyValueStore>>` into `InertTorClient::new`/`create_keymgr`.
- arti-client `client.rs:1860` `launch_onion_service` — the two `TODO #1186`
  comments at **1895/1897** mark the spots. On wasm pass `self.client.statemgr`
  (the injected `AnyStateMgr`) to the OnionServiceBuilder instead of a
  `StateDirectory`.
- tor-hsservice OnionServiceBuilder — add an optional injected-state-manager input
  (e.g. `state_mgr: Option<AnyStateMgr>`) alongside the cfg-gated `state_dir`.
  Selection: `state_dir` Some (native) → fs; else `state_mgr` Some → injected
  persistent; else fresh-in-memory throwaway.

**Locking (review finding):** client, dir cache, keystore, and all HS handles
share one `Arc<dyn KeyValueStore>`; the client already holds the lock
(`AlreadyHeld` on re-`try_lock`, `can_store()==true`), so HS stores succeed. The
injected-state ctor must **NOT** call `unlock()` (would unlock client state too)
and must not rely on drop-release — `AnyStateMgr` has no `Drop`. Lock lifecycle
stays owned by the client.

Verify: `arti-client --no-default-features --features
onion-service-service,experimental-api --target wasm32` builds + clippy; native
integration test: launch a service against an in-memory `KeyValueStore`, drop it,
rebuild `create_keymgr` from the same store, confirm the **same HsId** recovers.

---

## Storage namespacing (whole-store key map)

One injected `KeyValueStore` backs everything:
- `state:*` — client state (`AnyStateMgr` prepends `state:`, e.g. `state:guards`)
- `dir:*` — directory cache
- `keys:*` — `KvKeystore` (encodes ArtiPath + item-type)
- `state:hss/<nickname>/*` — HS instance state (via the shared StateMgr's
  `create_handle("hss/<nickname>/<key>")`; `<nickname>` segment prevents collision
  with `state:guards`). Confirmed safe: raw StateMgr keys are not slug-validated.

---

## tor-js side (after the arti PRs land — separate effort)

- `rust/src/lib.rs` — OnionService hosting API: `launch_onion_service`, expose the
  `.onion`, pump `RendRequest` → `StreamRequest`s to JS. `CachedJsStorage` already
  impls `KeyValueStore`, so the same `.storage()` feeds keys + HS state.
- `rust/Cargo.toml` — enable `onion-service-service`; bump the `voltrevo` rev.
- TS bindings + example.

---

## Review verdict (rev 1 → rev 2)

- Risk 1 (`AnyStateMgr::create_handle`→`DynStorageHandle`): **Confirmed** —
  `create_handle` is a default `StateMgr` method (`tor-persist/lib.rs:127`);
  `AnyStateMgr` is `Clone+Send+Sync+'static`. No change to `HsStorageHandle`.
- Risk 3 (`/` namespacing): **OK** — raw StateMgr keys bypass slug validation
  (validation lives only in `state_dir`). `hss/<nick>/ipts` works.
- Risk 4 (keystore round-trip): **Confirmed** — `KeyMgr` routes via
  `KeySpecifier::arti_path()`; helpers cover all HS item types. Must encode
  item-type in the store key + real `list()`.
- Risk 5 (single shared lock): **Confirmed correct** — one advisory lock, client
  owns lifecycle; don't `unlock()` from HS, no drop-release on `AnyStateMgr`.
- Risk 2 (other fs touch-points): **the big one** — `state_dir` is fs-only and
  unconditionally depended on; `ipt_set`/`ipt_mgr`-GC were missing. Folded into PR 1.

**Biggest remaining risk:** the breadth of cfg-gating in PR 1 to keep `state_dir`
out of the wasm build — every `Persistent`/`state_dir`-typed path in tor-hsservice
must be gated, and the feature graph (`arti-client onion-service-service` →
`tor-persist/state-dir`) restructured so wasm omits it. This is mechanical but
wide; do it first and confirm a bare `cargo check --target wasm32` links before
PR 2/3.
