# Deploying the settlement contract

This guide deploys `FlotillaSettlement` to the Polygon Amoy test network and runs one
settlement cycle with `flotilla-chain`. The same steps apply to another EVM chain; change the
chain id, the RPC endpoint, and the USDC address.

## Roles and keys

| Role | Holds | Does |
|---|---|---|
| Deployer | A funded account | Sends the deployment transaction. It keeps no rights in the contract. |
| Coordinator | The coordinator key | Anchors receipt roots and posts payout roots. |
| Guardian | The guardian key | Vetoes a pending root, pauses the contract, and changes its settings. |
| Provider | Its own key | Claims its payout. |
| Watcher | No key | Rebuilds every posted root from the published bundles. |

Use a different account for the coordinator and the guardian. The guardian is the check on the
coordinator, and the deployment script refuses to give both roles to one address.

`flotilla-chain` reads a private key from a file. The file holds 64 hexadecimal digits, with
an optional `0x` prefix and surrounding whitespace, and nothing else. It must be a regular file,
not a symbolic link, and the group and other users must have no access to it (mode `0600` or
`0400`).

The commands below write a new key to a file without putting the key on the command line.

```bash
umask 077
cast wallet new > coordinator.wallet
awk '/^Private key:/ {print $3}' coordinator.wallet > coordinator.key
awk '/^Address:/ {print $2}' coordinator.wallet     # the coordinator address
rm coordinator.wallet
chmod 600 coordinator.key
```

## Network values for Polygon Amoy

| Value | Setting |
|---|---|
| Chain id | `80002` |
| RPC endpoint | `https://polygon-amoy.drpc.org` |
| Block explorer | `https://amoy.polygonscan.com/` |
| Gas token | POL |
| Test USDC | `0x41E94Eb019C0762f9Bfcf9Fb1E58725BfB0e7582` |

Check the USDC address against the list that Circle publishes before you deploy. Each account
that sends a transaction needs test POL for gas.

## 1. Build and test

```bash
cd contracts
forge fmt --check && forge build && forge test
```

## 2. Deploy

The script reads four environment variables. `DAILY_CAP` is in USDC base units: USDC has six
decimals, so `1000000000` is 1,000 USDC.

```bash
export USDC_ADDRESS=0x41E94Eb019C0762f9Bfcf9Fb1E58725BfB0e7582
export COORDINATOR_ADDRESS=<coordinator address>
export GUARDIAN_ADDRESS=<guardian address>
export DAILY_CAP=1000000000

# Store the deployer key in an encrypted keystore, not on the command line.
cast wallet import flotilla-deployer --interactive

# Dry run: no transaction is sent.
forge script script/DeployFlotillaSettlement.s.sol:DeployFlotillaSettlement \
  --rpc-url https://polygon-amoy.drpc.org --account flotilla-deployer

# Deploy.
forge script script/DeployFlotillaSettlement.s.sol:DeployFlotillaSettlement \
  --rpc-url https://polygon-amoy.drpc.org --account flotilla-deployer --broadcast
```

The script stops before it sends a transaction when:

- an address is zero;
- `USDC_ADDRESS` has no contract code on the chain;
- `DAILY_CAP` is zero;
- the coordinator and the guardian are the same address.

The script also reads the four values back from the new contract and fails if one of them
differs. `forge script` runs this check in its simulation, before it sends the transaction. Step 3
checks the contract on the chain.

Record the contract address and the block of the deployment. The watcher needs that block.

## 3. Check the deployment

```bash
export SETTLEMENT=<contract address>
export RPC=https://polygon-amoy.drpc.org
cast call $SETTLEMENT 'USDC()(address)'        --rpc-url $RPC
cast call $SETTLEMENT 'coordinator()(address)' --rpc-url $RPC
cast call $SETTLEMENT 'guardian()(address)'    --rpc-url $RPC
cast call $SETTLEMENT 'dailyCap()(uint256)'    --rpc-url $RPC
```

The contract has no owner and no upgrade path. A new version is a new deployment.

## 4. Write the pricing policy

The pricing policy states the fee rate, the holdback rate, and the price of each model.
`flotilla-chain` checks the amounts of every receipt against it. The file accepts no other
field.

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

Each party keeps its own copy of the policy. A watcher must not take the policy from the
coordinator that it checks.

## 5. Fund the contract

The contract posts a payout root only when its USDC balance covers every unpaid amount. Send
USDC to the contract address before you post a root.

```bash
cast send $USDC_ADDRESS 'transfer(address,uint256)' $SETTLEMENT 100000000 \
  --rpc-url $RPC --account <funding account>
```

## 6. Run one settlement cycle

The coordinator writes one bundle directory for each epoch:

```text
<bundles>/<epoch>/manifest.json        the roots, the counts, and the totals of the epoch
<bundles>/<epoch>/receipts.jsonl       one dual-signed receipt on each line
<bundles>/<epoch>/payout_proofs.json   one cumulative payout proof for each account
```

Epochs start at `0`. To verify epoch `E`, `flotilla-chain` replays the bundles of every epoch
from `0` to `E`, so all of those directories must be present. `post-root` also requires an
on-chain anchor for each of those epochs. The first cycle below uses epoch `0`.

The four steps run in this order.

```text
anchor ──> post-root ──> (24 hours, guardian may veto) ──> activate ──> claim
```

```bash
COMMON=(--rpc-url "$RPC" --chain-id 80002 --contract "$SETTLEMENT")

# Coordinator: verify the bundle, then anchor its receipt root.
flotilla-chain anchor "${COMMON[@]}" --key coordinator.key --bundles ./bundles --epoch 0 \
  --bundle-uri https://example.org/bundles/0 --pricing pricing.json

# Coordinator: verify the bundles through the epoch, then post the cumulative payout root.
flotilla-chain post-root "${COMMON[@]}" --key coordinator.key --bundles ./bundles --epoch 0 \
  --pricing pricing.json

# Any account, after the 24-hour delay: make the pending root the active root.
flotilla-chain activate "${COMMON[@]}" --key coordinator.key

# Provider: claim the unpaid amount of its account.
flotilla-chain claim "${COMMON[@]}" --key provider.key --bundles ./bundles --epoch 0
```

`COMMON` is an array, so the same lines work in bash and in zsh. A claim or a new `post-root`
also activates a pending root whose delay is complete, so `activate` is optional.

An anchor is written once. A second anchor with the same root and count does nothing, and a
different root or count fails. The payout root is cumulative: each leaf holds the total that an
account has earned, and a claim pays the part that is not yet paid.

Check one receipt at any time:

```bash
flotilla-chain verify-receipt "${COMMON[@]}" --bundles ./bundles --epoch 0 --job-hash <job hash> \
  --pricing pricing.json
```

## 7. Run the watcher

The watcher holds no key. It reads the posted roots from the chain, rebuilds each root from the
published bundles, and reports a difference.

```bash
flotilla-chain watch "${COMMON[@]}" --bundles ./bundles --checkpoint ./watch.checkpoint \
  --coordinator $COORDINATOR_ADDRESS --scan-from-block <deployment block> \
  --pricing pricing.json
```

With `--once`, the watcher runs one time and exits. Exit code `2` means that the watcher
recommends a veto. Run the watcher on a machine that the coordinator does not control.

## 8. Guardian procedures

### Veto a pending root

A pending root becomes claimable 24 hours after it is posted. In that time the guardian can
remove it. The command names the epoch and the root that the guardian checked, and the contract
refuses the veto if the pending root is a different one.

```bash
flotilla-chain veto "${COMMON[@]}" --key guardian.key \
  --expected-epoch 0 --expected-root <pending root>
```

### Pause and resume

A pause stops new payout roots, activation, and claims. The guardian can still veto during a
pause. The time under pause does not count toward the 24-hour delay.

```bash
cast send $SETTLEMENT 'pause()'   --rpc-url $RPC --account <guardian account>
cast send $SETTLEMENT 'unpause()' --rpc-url $RPC --account <guardian account>
```

### Remove surplus USDC

The surplus is the balance above every unpaid amount. The guardian can move the surplus only.

```bash
cast call $SETTLEMENT 'surplus()(uint256)' --rpc-url $RPC
cast send $SETTLEMENT 'sweepSurplus(address,uint256)' <recipient> <amount> \
  --rpc-url $RPC --account <guardian account>
```

### Change settings

```bash
cast send $SETTLEMENT 'setCoordinator(address)' <new coordinator> --rpc-url $RPC --account <guardian account>
cast send $SETTLEMENT 'setDailyCap(uint256)'    <new cap>         --rpc-url $RPC --account <guardian account>
```

### Hand over the guardian role

The handover has two steps. The new guardian must accept the role, so the role cannot pass to
an address that nobody controls. Until the new guardian accepts, the current guardian can name a
different address, or the zero address to cancel the handover.

```bash
cast send $SETTLEMENT 'transferGuardian(address)' <new guardian> --rpc-url $RPC --account <guardian account>
cast send $SETTLEMENT 'acceptGuardian()'                         --rpc-url $RPC --account <new guardian account>
```

## Common failures

`flotilla-chain` reports a contract revert with its raw revert data. The first four bytes of
that data are the error selector in this table.

| Error | Selector | Cause |
|---|---|---|
| `Underfunded` | `0xe1a8ca9e` | The USDC balance does not cover the unpaid part of the new cumulative total. Fund the contract. |
| `CapExceeded` | `0xa4875a49` | The new root, with the roots already posted this UTC day, adds more than the daily cap allows. Wait for the next day, or raise the cap. |
| `PendingRootExists` | `0x1c84c1c7` | A root is pending and its delay is not complete. Wait for the delay, or ask the guardian to veto it. |
| `NotYetClaimable` | `0xe111d412` | `activate` ran before the 24-hour delay was complete. |
| `EpochNotAnchored` | `0x8f71f267` | The coordinator has not anchored the posted epoch. Run `anchor` first. `post-root` checks every epoch from `0` before it sends, and names a missing anchor itself. |
| `AlreadyAnchored` | `0xa0094ce3` | The epoch has an anchor with a different root or count. |
| `IsPaused` | `0x1309a563` | The guardian paused the contract. |
