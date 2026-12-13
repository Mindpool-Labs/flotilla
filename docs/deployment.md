# Deploying Flotilla Vaults to Base Sepolia

This guide deploys **both** isolated Flotilla settlement vaults—`FlotillaSettlement` (inference) and `FlotillaBountySettlement` (verifiable bounties)—to the **Base Sepolia** test network (`chain_id = 84532`) and runs end-to-end verification cycles with `flotilla-chain`. The same steps apply to Base Mainnet (`8453`) or another EVM chain by changing the chain id, RPC endpoint, and USDC address.

## Roles and keys

| Role | Holds | Does |
|---|---|---|
| Deployer | A funded account | Sends the deployment transaction. Keeps no rights in either vault. |
| Coordinator | The coordinator key | Anchors receipt roots and posts payout roots. Use separate keys per vault. |
| Guardian | The guardian key | Vetoes a pending root, pauses the contract, and manages caps/surplus. |
| Sponsor | Sponsor wallet (bounty lane) | Calls `fundCampaign(campaignIdHash, amount)` and signs `TaskAuthorization`. |
| Provider / Contributor | Its own key | Claims payouts (or receives gas-sponsored third-party claims). |
| Watcher | No key | Independently rebuilds every posted root from published bundles. |

Use a different account for the coordinator and the guardian. The deployment scripts refuse to assign both roles to one address.

`flotilla-chain` reads a private key from a file holding 64 hexadecimal digits (optional `0x` prefix), mode `0600` or `0400`, regular file (never a symlink):

```bash
umask 077
cast wallet new > coordinator.wallet
awk '/^Private key:/ {print $3}' coordinator.wallet > coordinator.key
awk '/^Address:/ {print $2}' coordinator.wallet
rm coordinator.wallet
chmod 600 coordinator.key
```

## Network values for Base (Rail #1)

| Value | Base Sepolia (Testnet) | Base (Mainnet — future, post-audit) |
|---|---|---|
| Chain id | `84532` | `8453` |
| RPC endpoint | `https://sepolia.base.org` | `https://mainnet.base.org` |
| Block explorer | `https://sepolia.basescan.org/` | `https://basescan.org/` |
| Gas token | Sepolia ETH | ETH |
| Native Circle USDC | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |

Always verify the Circle USDC address against Circle's official documentation before deploying. Each account sending transactions needs Sepolia ETH on Base Sepolia.

## 1. Build, test, and verify ABI snapshot

```bash
cd contracts
forge fmt --check && forge build && forge test
diff -u abi-snapshots/FlotillaSettlement.abi.json <(forge inspect FlotillaSettlement abi)
```

## 2. Deploy the isolated vaults

Both scripts read four environment variables (`DAILY_CAP` is in 6-decimal USDC base units: `1000000000` = 1,000 USDC).

```bash
export RPC=https://sepolia.base.org
export USDC_ADDRESS=0x036CbD53842c5426634e7929541eC2318f3dCF7e
export COORDINATOR_ADDRESS=<coordinator address>
export GUARDIAN_ADDRESS=<guardian address>
export DAILY_CAP=1000000000

# Store deployer key in an encrypted Foundry keystore, never on the command line.
cast wallet import flotilla-deployer --interactive

# 2A. Inference vault (FlotillaSettlement.sol)
forge script script/DeployFlotillaSettlement.s.sol:DeployFlotillaSettlement \
  --rpc-url "$RPC" --account flotilla-deployer
forge script script/DeployFlotillaSettlement.s.sol:DeployFlotillaSettlement \
  --rpc-url "$RPC" --account flotilla-deployer --broadcast --verify

# 2B. Isolated bounty vault (FlotillaBountySettlement.sol)
forge script script/DeployFlotillaBountySettlement.s.sol:DeployFlotillaBountySettlement \
  --rpc-url "$RPC" --account flotilla-deployer
forge script script/DeployFlotillaBountySettlement.s.sol:DeployFlotillaBountySettlement \
  --rpc-url "$RPC" --account flotilla-deployer --broadcast --verify
```

Both scripts fail closed before broadcasting if any address is zero, `USDC_ADDRESS` has no code, `DAILY_CAP` is zero, or `COORDINATOR_ADDRESS == GUARDIAN_ADDRESS`, and verify stored values post-deploy. Record each contract address and deployment block number for the independent watcher.

## 3. Check both deployments

```bash
export INFERENCE_VAULT=<FlotillaSettlement address>
export BOUNTY_VAULT=<FlotillaBountySettlement address>

for V in "$INFERENCE_VAULT" "$BOUNTY_VAULT"; do
  echo "=== $V ==="
  cast call "$V" 'USDC()(address)'        --rpc-url "$RPC"
  cast call "$V" 'coordinator()(address)' --rpc-url "$RPC"
  cast call "$V" 'guardian()(address)'    --rpc-url "$RPC"
  cast call "$V" 'dailyCap()(uint256)'    --rpc-url "$RPC"
  cast call "$V" 'DOMAIN_SEPARATOR()(bytes32)' --rpc-url "$RPC"
done
```

Neither contract is upgradeable. A new version is a new deployment.

## 4. Inference lane settlement cycle (`--lane inference`)

Write a pinned pricing policy (`pricing.json`):

```json
{
  "fee_bps": 500,
  "holdback_bps": 1000,
  "models": {
    "llama-3.1-8b-instruct": {
      "input_micro_usd_per_million": 1000000,
      "output_micro_usd_per_million": 2000000
    }
  }
}
```

Fund `INFERENCE_VAULT` with Base Sepolia USDC, then run the epoch cycle:

```bash
cast send "$USDC_ADDRESS" 'transfer(address,uint256)' "$INFERENCE_VAULT" 100000000 \
  --rpc-url "$RPC" --account <funding account>

INF_COMMON=(--lane inference --rpc-url "$RPC" --chain-id 84532 --contract "$INFERENCE_VAULT")

flotilla-chain anchor "${INF_COMMON[@]}" --key coordinator.key --bundles ./inference-bundles \
  --epoch 0 --bundle-uri https://bundles.example.org/inference/0 --pricing pricing.json

flotilla-chain post-root "${INF_COMMON[@]}" --key coordinator.key --bundles ./inference-bundles \
  --epoch 0 --pricing pricing.json

# Independent keyless watcher (separate host + separate RPC)
flotilla-chain watch "${INF_COMMON[@]}" --bundles ./inference-bundles \
  --checkpoint ./watch-inference.checkpoint --coordinator "$COORDINATOR_ADDRESS" \
  --scan-from-block <inference deployment block> --pricing pricing.json

# After 24-hour veto window (permissionless; can be gas-sponsored by a third party)
flotilla-chain activate "${INF_COMMON[@]}" --key coordinator.key
flotilla-chain claim "${INF_COMMON[@]}" --key provider.key --bundles ./inference-bundles --epoch 0
```

## 5. Verifiable Bounties lane settlement cycle (`--lane bounty`)

Write a pinned bounty policy (`bounty-policy.json`):

```json
{
  "fee_bps": 0,
  "fee_address": "0x0000000000000000000000000000000000000000",
  "holdback_bps": 2000,
  "holdback_window_secs": 604800
}
```

Sponsor funds a campaign on-chain (deriving `campaignHash = keccak256(abi.encode(sponsor, keccak256(campaignId)))` inside the contract so no third party can front-run it):

```bash
BNT_COMMON=(--lane bounty --rpc-url "$RPC" --chain-id 84532 --contract "$BOUNTY_VAULT")

# 1. Sponsor approves USDC and calls fundCampaign(campaignIdHash, amount)
cast send "$USDC_ADDRESS" 'approve(address,uint256)' "$BOUNTY_VAULT" 100000000 \
  --rpc-url "$RPC" --account <sponsor account>

flotilla-chain fund-campaign "${BNT_COMMON[@]}" --key sponsor.key \
  --campaign-id "cohort-1-evals" --amount 100000000

# 2. Coordinator anchors epoch 0 (0x00 receipts + 0x03 forfeits + 0x04 refunds) & posts payout root
flotilla-chain anchor "${BNT_COMMON[@]}" --key bounty-coordinator.key --bundles ./bounty-bundles \
  --epoch 0 --bundle-uri https://bundles.example.org/bounties/0 --bounty-policy bounty-policy.json

flotilla-chain post-root "${BNT_COMMON[@]}" --key bounty-coordinator.key --bundles ./bounty-bundles \
  --epoch 0 --bounty-policy bounty-policy.json

# 3. Independent keyless watcher (separate host + separate RPC)
flotilla-chain watch "${BNT_COMMON[@]}" --bundles ./bounty-bundles \
  --checkpoint ./watch-bounty.checkpoint --coordinator "$BOUNTY_COORDINATOR_ADDRESS" \
  --scan-from-block <bounty deployment block> --bounty-policy bounty-policy.json

# 4. After 24-hour veto window: activate & claim (permissionless; sponsorable gas)
flotilla-chain activate "${BNT_COMMON[@]}" --key bounty-coordinator.key
flotilla-chain claim "${BNT_COMMON[@]}" --key contributor.key --bundles ./bounty-bundles --epoch 0
```

> **Note:** On `FlotillaBountySettlement.sol`, `setCoordinator` is permanently locked once payout history exists (`CoordinatorLockedAfterHistory`) so cumulative anchor continuity cannot be split across coordinator keys.

## 6. Guardian procedures

### Veto a pending root

```bash
flotilla-chain veto "${INF_COMMON[@]}" --key guardian.key \
  --expected-epoch 0 --expected-root <pending root>
```

### Pause, resume, surplus sweep, and handover

```bash
cast send "$INFERENCE_VAULT" 'pause()'   --rpc-url "$RPC" --account <guardian account>
cast send "$INFERENCE_VAULT" 'unpause()' --rpc-url "$RPC" --account <guardian account>

cast call "$INFERENCE_VAULT" 'surplus()(uint256)' --rpc-url "$RPC"
cast send "$INFERENCE_VAULT" 'sweepSurplus(address,uint256)' <recipient> <amount> \
  --rpc-url "$RPC" --account <guardian account>

cast send "$INFERENCE_VAULT" 'setDailyCap(uint256)' <new cap> --rpc-url "$RPC" --account <guardian account>

cast send "$INFERENCE_VAULT" 'transferGuardian(address)' <new guardian> --rpc-url "$RPC" --account <guardian account>
cast send "$INFERENCE_VAULT" 'acceptGuardian()'                         --rpc-url "$RPC" --account <new guardian account>
```

## Common revert selectors

| Error | Selector | Cause |
|---|---|---|
| `Underfunded` | `0xe1a8ca9e` | Vault USDC balance does not cover unpaid cumulative total. |
| `CapExceeded` | `0xa4875a49` | Daily delta exceeds `dailyCap` for current UTC day. |
| `PendingRootExists` | `0x1c84c1c7` | Prior pending root has not matured or been vetoed. |
| `NotYetClaimable` | `0xe111d412` | 24-hour unpaused veto window has not elapsed. |
| `EpochNotAnchored` | `0x8f71f267` | Anchor the epoch before calling `post-root`. |
| `AlreadyAnchored` | `0xa0094ce3` | Epoch already anchored with a different root or count. |
| `IsPaused` | `0x1309a563` | Guardian paused the vault. |
| `CoordinatorLockedAfterHistory` | *(bounty vault)* | `setCoordinator` called after payout history exists. |
