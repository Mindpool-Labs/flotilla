# Flotilla

Flotilla is an open, Apache-2.0, token-free USDC settlement network with three explicit, honestly labeled lanes backed by isolated on-chain vaults:

1. **`P0` — Open Compute (Inference):** Open-weights inference on consumer and prosumer hardware (`llama.cpp`, `MLX`, `vLLM`, `SGLang`) behind an OpenAI-compatible API. Explicitly non-private: hardware owners can inspect prompts and responses. Intended only for public, synthetic, or non-sensitive batch and interactive workloads.
2. **`P1` — Confidential Compute (Private Decentralized Inference):** Hardware-attested decentralized inference on AMD SEV-SNP (ABI v2/v3) + NVIDIA Confidential Computing (DMTF SPDM 1.1) nodes with client-verified **RFC 9180 HPKE** (`X25519` and Post-Quantum Hybrid **`X-Wing`** KEM `0x647A`), per-vendor X.509 v2 CRL revocation, authenticated padding profiles, fail-fast `503` routing (never silently downgrades to `P0`), and single-core Private SDKs (Rust + authenticated `flotilla-proxy`, TypeScript WASM, Python C-ABI).
3. **Verifiable Bounties (Skill-Based Work):** On-chain-funded, clean-room technical bounties (deterministic RL tasks, benchmark harnesses, agent security repros) verified by isolated host-measured runners and settled on an isolated USDC vault (`FlotillaBountySettlement.sol`) with true deferred holdback vesting anchored to on-chain time.

> **Developer Preview — Breaking Changes Expected**
>
> Flotilla is an active Mindpool Labs incubation in **early testnet preview**. Things **will break**: HTTP/WebSocket wire formats, EIP-712 receipt schemas, SDK bindings, and smart contract interfaces may change without backwards-compatibility guarantees or migration paths.
>
> - **Do not deploy to mainnet or commit real funds.** Smart contracts, cryptographic envelopes, and verifier harnesses have not yet undergone a formal external security audit.
> - **Hardware & economics status:** `P1` confidential inference is verified against unit/loopback test PKI fixtures pending live AMD SEV-SNP + NVIDIA H100 CC hardware soak testing; `P0` and Verifiable Bounties are testnet-only.
> - **No native token, no staking, no slashing.** Settlement is 6-decimal USDC on **Base** (Base Sepolia `84532` testnet preview; Base `8453` target mainnet) via cumulative Merkle claims protected by a 24-hour guardian veto timelock.

## Workspace Architecture

### Smart Contracts (`contracts/src/`)
- **`FlotillaVaultBase.sol`** — Abstract non-upgradeable Solidity `0.8.20` vault combining write-once permissionless epoch receipt anchors, cumulative USDC Merkle claims (permissionless third-party claims allowing gas sponsorship), a 24-hour pause-frozen guardian veto clock, daily delta caps, 100% USDC backing invariant, and canonical low-`s` secp256k1 signature recovery.
- **`FlotillaSettlement.sol`** — Isolated inference vault verifying dual-signed EIP-712 `Receipt` records.
- **`FlotillaBountySettlement.sol`** — Isolated bounty vault with front-run-proof on-chain `fundCampaign(campaignIdHash, amount)`, per-campaign sponsor pinning, locked coordinator rotation after history, and dual-signed EIP-712 `BountyReceipt` verification.

### Rust Crates (`crates/`)
- **`flotilla-settlement-core`** — Pure Rust (`#![forbid(unsafe_code)]`, zero I/O): SHA-256 Merkle & cumulative payout trees, micro-USD `split_gross`, parameterized `Eip712Domain`, and canonical low-`s` ECDSA signing/recovery.
- **`flotilla-protocol`** — Pure Rust (`#![forbid(unsafe_code)]`): inference & bounty EIP-712 structs, AMD SEV-SNP + NVIDIA SPDM 1.1 attestation verification with RFC 5280 v2 CRL checks, RFC 9180 HPKE (`X25519` & `X-Wing` `0x647A`) + traffic-padding framing, wire messages, canary/logprob verification, and ETA scheduling.
- **`flotilla-agent`** — Pure inference provider binary (`P0` and `P1` with ephemeral in-memory `X25519` + `X-Wing` job keys, GPU CC state monitoring, owner concurrency/schedule guardrails).
- **`flotilla-coordinator`** — Pure inference coordinator server (`/v1/chat/completions`, `/v1/batches`, `/v1/sealed/providers`, `/v1/sealed/chat/completions`, `/v1/models`, `/v1/receipts/{job_hash}`, `/v1/epochs/{epoch}`, `/v1/canaries`, `/healthz`).
- **`flotilla-client`** — Single audited Client Private SDK (local attestation & CRL verification, post-quantum `X-Wing` enforcement, v3 authenticated terminal-chunk streaming) plus localhost-only authenticated `flotilla-proxy` (`FLOTILLA_PROXY_TOKEN` or `0600` token file, loopback `Host`/`Origin` validation).
- **`flotilla-wasm` & `flotilla-ffi`** — Thin WASM and C-ABI bindings over `flotilla-protocol` so the TypeScript and Python SDKs share the exact same audited Rust cryptographic and attestation engine with zero duplicated parsers.
- **`flotilla-bounty`** — Standalone Verifiable Bounties coordinator, atomic SQLite ledger, sponsor-signed `TaskAuthorization`, isolated host-measured `IsolatedProcessVerifier`, deferred holdback vesting, and streaming epoch bundler.
- **`flotilla-chain`** — Native `alloy` EVM settlement client, streaming bundle verifier, and credential-free independent guardian watcher supporting `--lane inference` and `--lane bounty`.

### Drop-In Client SDKs (`sdks/`)
- **`sdks/typescript`** (`@mindpool/flotilla-private`) — OpenAI-compatible TypeScript client backed by `flotilla-wasm` or authenticated `flotilla-proxy`.
- **`sdks/python`** (`flotilla-private`) — OpenAI-compatible Python client backed by `libflotilla_ffi` (`ctypes`) or authenticated `flotilla-proxy`.

## Privacy Classes & Honest Boundaries

Every inference request resolves to a privacy class. The coordinator fails fast (`503 no_eligible_capacity`) when no eligible capacity exists — it never silently downgrades.

| Lane / Class | Confidentiality Guarantee | Residual Visible Metadata |
|---|---|---|
| **`P0` — Open Compute** | **None.** Hardware owner and coordinator can read plaintext prompts and responses. | Full plaintext. Use only for public, synthetic, or non-sensitive workloads. |
| **`P1` — Confidential Compute** (via `flotilla-client` / Private SDKs) | Neither hardware owner nor coordinator reads request or response bodies (AMD SEV-SNP + NVIDIA CC + client-verified RFC 9180 HPKE `X25519` / `X-Wing`). | Coordinator still observes model ID, consumer account, matched provider, padded bucket sizes (`4096B`/`256B` Standard or `16384B`/`1024B` Strict), and request timing. |
| **Verifiable Bounties** | Clean-room OSI-licensed or synthetic tasks only — no private user prompts. | Public task hashes, verifier digests, artifact hashes, and on-chain USDC funding/payout anchors. |

See [docs/threat-model.md](./docs/threat-model.md), [docs/architecture.md](./docs/architecture.md), [docs/bounties.md](./docs/bounties.md), and [docs/deployment.md](./docs/deployment.md).

## Verification

```bash
# Rust workspace (formatting, lint, unit & integration tests, license/advisory check)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# WASM & FFI client cores
cargo check --target wasm32-unknown-unknown -p flotilla-wasm
cargo build -p flotilla-ffi

# Client SDKs
node --test sdks/typescript/client.test.mjs
python3 -m unittest discover -s sdks/python/tests

# Solidity contracts & ABI snapshot verification
cd contracts && forge fmt --check && forge build && forge test
```

## License

Apache-2.0. See [LICENSE](./LICENSE).
