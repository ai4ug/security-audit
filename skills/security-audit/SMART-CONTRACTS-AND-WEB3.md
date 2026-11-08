# Smart Contracts and Web3 Hunting

#### When to use this file

Reach for this file when the target contains on-chain programs or off-chain Web3 signing/indexing infrastructure: Solidity/Vyper EVM contracts, Solana (Anchor/native Rust) programs, Move/CosmWasm/Cairo modules, upgradeable proxies, token/vault/AMM/lending protocols, bridges, relayers, oracle consumers, or wallet/EIP-712 signing flows.

Use `ATTACK-CLASSES.md` for general business logic and `CRYPTOGRAPHY-AND-KEY-MANAGEMENT.md` for off-chain key handling and signature primitives. On-chain execution is adversarial by default: callers control transaction ordering, gas, flash-loaned capital, callback contracts, and every public entrypoint argument.

## Core discipline (include in every agent prompt for this domain)

```
- Assume the attacker can deploy arbitrary contracts, borrow unbounded flash-loan liquidity within a single transaction, observe and sandwich public mempool transactions, and call any `public`/`external` function or program instruction in any order.
- Accounting invariants are security boundaries: total shares vs. underlying assets, debt vs. collateral, minted vs. burned supply, and escrowed vs. claimable balances must hold across rounding, fees, rebasing, and callbacks.
- External calls (`call`, safe transfer hooks, ERC-777/ERC-721/ERC-1155 callbacks, CPIs) hand control to untrusted code unless the target contract is strictly immutable and trusted. Check state updates and read-only views consumed by other contracts during the callback.
- Distinguish privileged governance powers from vulnerabilities. If a documented admin/timelock role acts within its intended design, it is not an exploit unless an unprivileged caller can invoke it, bypass the timelock, or brick user funds through a broken modifier or initialization path.
- Classify as `confirmed` only when source trace and a bounded local test (Foundry/Hardhat/Anchor/unit harness or exact state-transition math) prove the invariant break. Use `needs_validation` when live on-chain storage state, external oracle configuration, or unverified external contract bytecode is required.
```

## Callback, reentrancy, and execution-order attack classes (subagent_type: `general`)

**Single-function, cross-function, and cross-contract reentrancy**
An external call (`call{value: ...}`, `_safeMint`, `safeTransferFrom`, ERC-1363/ERC-777 hooks, flash-loan callbacks, or untrusted token interaction) executes before state balances, shares, debt, or nonces are updated, allowing re-entry into the same function, a sibling function sharing state, or a separate protocol contract reading stale state.

**Read-only reentrancy**
During an external callback (for example, mid-deposit, mid-burn, or native-asset transfer in a pool/vault), internal balances and total supply are temporarily out of sync while a `nonReentrant` lock only guards mutating functions. A third-party or sibling contract calls a `view` function (such as `get_virtual_price`, `previewRedeem`, or share price) and acts on the transiently inflated or deflated price.

**MEV, front-running, and slippage/deadline omission**
Swaps, deposits, liquidations, auctions, or mints hardcode `amountOutMin = 0`, compute minimum output on-chain from the current manipulable spot reserve, or set `deadline = block.timestamp`, allowing sandwich attacks or stale-transaction execution at arbitrary loss to the user.

## Accounting, oracle, and economic-invariant attack classes (subagent_type: `general`)

**ERC-4626 / vault share inflation and rounding direction errors**
First-depositor donation or direct token transfer inflates the asset-per-share ratio so subsequent depositors round down to `0` shares, or deposit/mint/withdraw/redeem rounds in the user's favor instead of the vault's favor, allowing repeated small operations to drain funds.

**Spot-reserve and manipulable oracle pricing**
Valuation, collateralization, or minting reads AMM spot reserves (`balanceOf`, `getReserves`, single-block slot0) or a shallow TWAP manipulable within one transaction via flash loans, or consumes Chainlink/Pyth feeds without checking `updatedAt` staleness, `answer <= 0`, price confidence intervals, L2 sequencer uptime, or decimal scaling differences (`6` vs `8` vs `18` decimals).

**Non-standard token semantics (fee-on-transfer, rebasing, pausable, blacklists, multiple entrypoints)**
Accounting credits `amount` passed as a parameter instead of measuring `balanceAfter - balanceBefore`, breaks when `transfer` returns `false` without reverting or returns no boolean (USDT-style), locks batch liquidations/withdrawals when one recipient is blacklisted or reverts on native ETH transfer (push vs. pull payments), or miscalculates decimals across heterogeneous tokens.

## Access control, proxy, and signature attack classes (subagent_type: `general`)

**Unprotected initializer, proxy storage collision, and `delegatecall` hijack**
`initialize()` lacks `initializer` protection, an implementation contract is left uninitialized (`_disableInitializers()` missing) where `delegatecall` or `selfdestruct` can be triggered, storage layouts between proxy and implementation or across upgrades collide, or user input controls a `delegatecall` target or arbitrary router call (`token.call(userData)` while holding user allowances).

**Signature replay, EIP-712 domain mismatch, and `ecrecover` pitfalls**
Signed permits, meta-transactions, or bridge/claim vouchers omit nonce, chainId, contract address, deadline, or action parameters; fail to increment or invalidate the nonce on use; accept `ecrecover(...) == address(0)` when an invalid signature matches an uninitialized signer variable; or allow signature malleability / cross-fork replay when `DOMAIN_SEPARATOR` is cached at deployment without recomputing on `block.chainid` change.

**Solana / Anchor account-validation and CPI confusion**
Instructions accept attacker-supplied accounts without verifying owner program, PDA seeds and canonical bump, signer status, writable flags, token-mint/authority associations, or sysvar addresses; allow arbitrary Cross-Program Invocation (CPI) program IDs; fail to reload accounts after a CPI mutates them; or leave closed accounts vulnerable to same-transaction revival or discriminator confusion.

## Universal moves (apply across the above)

- Write down the core conservation equation of the protocol (for example, $\sum \text{userShares} = \text{totalShares}$ and $\text{vaultAssets} \ge \text{convertToAssets(totalShares)}$) and check every state-changing path for rounding, fee, donation, and callback violations.
- Trace every token and native-asset flow: check `approve`/`transferFrom` allowances left on routers, `msg.value` reused across loop iterations (`multicall` / batching with `delegatecall`), and pull-vs-push withdrawal griefing.
- For Solana/Anchor, build an account table per instruction: account name, expected owner, signer?, mutable?, PDA seeds, and cross-account constraints (`has_one`, `constraint`).

## Validation rules (apply before reporting ANY finding here)

1. State the attacker's starting capabilities (unprivileged address, flash loan, token holder, or specific role), the exact transaction or instruction sequence, the violated accounting or authorization invariant, and the concrete impact (stolen funds, frozen funds, unauthorized state transition, or insolvent accounting).
2. Check Solidity version and compiler semantics (`>=0.8.0` checked arithmetic vs `unchecked` blocks, custom casting truncation `uint128(x)`).
3. Reproduce the exploit or invariant violation with a bounded local test (Foundry, Hardhat, Anchor, or a deterministic state-transition script) whenever the toolchain is available in the sandbox.
4. Use `needs_validation` when the finding depends on live proxy implementation addresses, off-chain relayer/keeper behavior, governance timelock parameters, or external contract code not present in the repository.
5. Return `confirmed` only with a complete source trace and verified state transition or math proof. Return `needs_validation` with the exact on-chain state or external dependency an owner must verify.

