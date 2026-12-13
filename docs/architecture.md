# Flotilla Architecture

Flotilla separates **workload execution** from **verifiable USDC settlement** so each lane keeps a minimal, auditable trust surface and strictly isolated on-chain funds.

```text
                ┌───────────────────────────────────────────────────────┐
                │            Shared Settlement & Audit Core             │
                │  • FlotillaVaultBase.sol (Anchors, USDC Merkle Pull,  │
                │    24h Pause-Frozen Guardian Veto, Daily Cap)         │
                │  • flotilla-settlement-core (Merkle, Payout, EIP-712) │
                │  • flotilla-chain (--lane inference | --lane bounty)  │
                └──────────────┬─────────────────────────┬──────────────┘
                               │                         │
         ┌─────────────────────▼───────┐       ┌─────────▼────────────────────────┐
         │   Inference Vault & Stack   │       │     Bounty Vault & Stack         │
         │  • FlotillaSettlement.sol   │       │  • FlotillaBountySettlement.sol  │
         │  • flotilla-coordinator     │       │    (fundCampaign + sponsor pin)  │
         │  • flotilla-agent (P0 / P1) │       │  • flotilla-bounty               │
         │  • flotilla-client / proxy  │       │    (atomic SQLite + isolated     │
         │  • flotilla-wasm / ffi SDKs │       │     host-measured verifier)      │
         └─────────────────────────────┘       └──────────────────────────────────┘
```

## 1. Inference Lane (`P0` Open Compute & `P1` Confidential Compute)

- **Provider enrollment (`flotilla-agent`):** Outbound WebSocket connection with signed EIP-712 `SessionAuth` / `SessionAck` handshake, local hardware profiling, and owner concurrency/schedule guardrails.
- **P1 sealed path (`/v1/sealed/*`):**
  1. `flotilla-agent` generates fresh in-memory ephemeral `X25519` and `X-Wing` (`ML-KEM-768 + X25519`) keypairs at session start and binds `hpke_pubkey` and `sha256(xwing_pubkey)` into `report_data[0..32]` of its AMD SEV-SNP report, alongside DMTF SPDM 1.1 NVIDIA CC GPU measurements in `report_data[32..64]`.
  2. Consumers call `GET /v1/sealed/providers?model=...` through `flotilla-client` (or `flotilla-wasm` / `flotilla-ffi` / `flotilla-proxy`).
  3. The client locally verifies the AMD and NVIDIA X.509 certificate chains, per-vendor RFC 5280 v2 CRLs, TCB SPL floors, GPU CC mode, and `report_data` key bindings against pinned vendor roots — never relying on the coordinator's attestation check.
  4. The client seals the request with RFC 9180 HPKE (`X-Wing` `0x647A` by default, or explicit `X25519`), binding `suite`, `padding_profile`, `provider`, `session_id`, `job_id`, and `model` in AEAD AAD.
  5. The coordinator relays opaque ciphertext both ways, enforces `UNIQUE(job_hash)` across in-flight and settled jobs, and meters against bounded ciphertext lengths.
  6. The agent decrypts inside the attested enclave, streams chunks encrypted under the RFC 9180 exported `ResponseKey` with `last: bool` authenticated in chunk AAD, and signs an EIP-712 `Receipt`.

## 2. Verifiable Bounties Lane (`flotilla-bounty`)

- **On-chain campaign funding:** Sponsors fund campaigns directly on `FlotillaBountySettlement.sol` via `fundCampaign(campaignIdHash, amount)`, which derives `campaignHash = keccak256(abi.encode(msg.sender, campaignIdHash))` on-chain so no third party can front-run or hijack a sponsor's campaign identifier.
- **Sponsor-authorized tasks:** Every published task carries a sponsor-signed EIP-712 `TaskAuthorization` pinning `verifierHash`, `verifierSigner`, `maxGrossMicroUsd`, and `expiresAt`.
- **Host-measured isolated verification:** The host harness hashes submitted artifacts and checks pinned verifier executable digests before spawning an isolated sandboxed runner (scrubbed environment, bounded process-group kill on timeout/exit, zero signing keys, zero writable database handle), computing `evidenceHash` strictly outside the grading child.
- **Deferred holdback vesting:** At receipt epoch `E`, only `available_micro_usd` enters the cumulative payout Merkle tree. Unvested `holdback_micro_usd` vests in a later epoch `E_later` only once `anchorOf(coordinator, E_later).anchoredAt >= anchorOf(coordinator, E).anchoredAt + holdback_window_secs` and no anchored `ForfeitRecord` (`0x03` leaf) was recorded before that deadline. Unused campaign funds return to `campaignSponsor[campaignHash]` strictly as watcher-verified `CampaignRefund` (`0x04` leaf) payouts.

## 3. Shared Settlement & Independent Guardian Watcher (`flotilla-chain`)

- **Primary settlement rail:** **Base** (OP Stack Ethereum L2 — Base Sepolia `chain_id = 84532` for testnet preview, native Circle USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e`; Base Mainnet `8453` target, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`). Contracts are chain-agnostic EVM Solidity `0.8.20` and portable to secondary EVM rails if demand warrants.
- Both `FlotillaSettlement.sol` and `FlotillaBountySettlement.sol` inherit `FlotillaVaultBase.sol` while holding separate USDC reserves, `dailyCap` limits, coordinator slots, and guardian controls.
- `flotilla-chain` supports `--lane inference` and `--lane bounty` and checks the target contract's EIP-712 `DOMAIN_SEPARATOR()` before every operation so inference and bounty commands cannot cross lanes.
- Claims (`claim(index, account, cumulativeAmount, proof)`) are permissionless and always transfer USDC directly to `account`, allowing coordinators or sponsors to sponsor transaction gas on behalf of providers and contributors.
