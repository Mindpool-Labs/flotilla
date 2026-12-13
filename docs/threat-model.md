# Flotilla Threat Model

Honesty about trust boundaries is a core protocol feature. Every lane states exactly what cryptography and hardware prove, and what remains visible or assumed.

## 1. Inference Lane (`P0` vs. `P1`)

### `P0` — Open Compute
- **Confidentiality:** **None.** The hardware owner has full OS/hardware control and can read every prompt and generated token. The coordinator also sees plaintext on the relayed path for routing and token counting.
- **Integrity bounds:** Economic, not cryptographic proof of inference — bounded by coordinator token counting, dual-signed EIP-712 receipts, asynchronous canary/logprob spot-checks, rolling 7-day holdbacks, and guardian-watched cumulative payout roots.
- **Rule:** Never route sensitive, proprietary, or regulated prompts to `P0`.

### `P1` — Confidential Compute
- **What is protected:** When called through `flotilla-client` (or the WASM/FFI/proxy SDKs), request and response bodies are encrypted end-to-end with RFC 9180 HPKE (`X-Wing` `0x647A` post-quantum hybrid or explicit `X25519`) directly to ephemeral keys generated inside an AMD SEV-SNP + NVIDIA Confidential Computing enclave. Neither the hardware owner nor the coordinator can decrypt prompts or completions.
- **What remains visible to the coordinator:**
  - Model identifier, consumer API key account, matched provider address, session ID, and `job_id`.
  - Padded request/chunk bucket sizes (`Standard`: 4096B request / 256B chunk; `Strict`: 16384B request / 1024B chunk), chunk counts, and inter-chunk timing.
- **Hardware & PKI assumptions:**
  - Relies on AMD SEV-SNP ABI v2/v3 silicon root of trust (VCEK X.509 chain, TCB SPL floors, `SEV_POLICY_DEBUG == 0`, pinned guest `MEASUREMENT`) and DMTF SPDM 1.1 NVIDIA CC attestation (`SPDM_CC_MODE_ON`).
  - **Revocation coverage:** AMD publishes ARK-signed CRLs covering ASK intermediates (VCEK leaves are covered via TCB SPL floors); `flotilla-client` enforces `IntermediatesOnly` for AMD by default. NVIDIA reference verifiers primarily use OCSP rather than static CRLs; `nvidia_crl_coverage` defaults to `BestEffort` unless operator-pinned CRLs are supplied, while any signature-verified CRL naming a revoked serial always fails closed regardless of CRL expiry or coverage mode.
  - **Quote freshness:** Hardware quotes bind the session registration nonce, TCB floors, and CRL validity windows checked at the client's trusted wall-clock time. Per-request hardware re-quoting with a client-supplied challenge is not part of v1.
  - **Local proxy (`flotilla-proxy`):** Binds strictly to loopback (`127.0.0.1`), requires a bearer token loaded from `FLOTILLA_PROXY_TOKEN` or a `0600` token file (never CLI flags), enforces constant-time token comparison, validates loopback `Host` and `Origin` headers against DNS rebinding and browser CSRF, and surfaces truncated streams as errors rather than `[DONE]`.

## 2. Verifiable Bounties Lane

- **Vault isolation:** `FlotillaBountySettlement.sol` is deployed independently from `FlotillaSettlement.sol`. Campaign deposits are bound on-chain via `campaignHash = keccak256(abi.encode(msg.sender, campaignIdHash))` and protected from `sweepSurplus()` by `_reservedLiability()`. Coordinator rotation is permanently locked once payout history exists.
- **Sponsor authorization:** The guardian watcher rejects any `BountyReceipt` lacking a valid sponsor-signed EIP-712 `TaskAuthorization` matching on-chain `campaignSponsor[campaignHash]`, `verifierHash`, `maxGrossMicroUsd`, and on-chain `anchorOf(coordinator, epoch).anchoredAt <= expiresAt`.
- **Verifier confinement:** `IsolatedProcessVerifier` requires a configured sandbox launcher in production (refusing unsandboxed execution by default), verifies artifact and verifier executable SHA-256 digests outside the child process, kills the entire process group on exit or timeout, enforces a unified deadline over pipe capture, and fails closed on capture I/O errors.
- **Holdback & forfeiture:** Unvested holdbacks do not enter cumulative payout trees until `anchorOf(coordinator, E_later).anchoredAt >= anchorOf(coordinator, r.epoch).anchoredAt + holdback_window_secs`. Forfeitures (`0x03` leaves) are valid only if included in an epoch anchored strictly before that deadline and remain uncredited to campaign balance until the forfeit epoch anchor finalizes.

## 3. On-Chain Settlement Invariants

- **No native token, no staking, no slashing.** All payouts settle in 6-decimal USDC.
- **24-hour pause-frozen veto clock:** Every posted cumulative payout root waits 24 hours of unpaused time while independent, credential-free guardian watchers recompute the root from published bundles and can veto any mismatch.
- **100% USDC backing:** `postPayoutRoot` reverts `Underfunded` unless the vault holds at least `newCumulativeTotal - totalClaimed` USDC.
