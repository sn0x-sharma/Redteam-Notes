---
icon: laptop-arrow-down
cover: ../../.gitbook/assets/dp3wjv9belak-vritrasec.png
coverY: 0
coverHeight: 290
---

# Refund Bypass via Desynced Drop State: Chained with L1 Message Processing Stall to Freeze the Bridge

### What was the target?

Morph is an L2 blockchain. Like every L2, it has a **bridge** the thing that lets you move assets between Ethereum (L1) and the L2. You lock ETH or tokens on L1, a message gets queued, the sequencer picks it up, processes it on L2, and you get your funds on the other side.

This bridge has two critical moving parts that we're attacking:

**The Message Queue (`L1CrossDomainMessenger`):** Every cross-chain transfer becomes a "message" with a unique hash. If a message fails to execute on L2, users can call `dropMessage()` to cancel it and get a refund on L1. This is the safety net. Five gateway contracts handle the actual refund logic: ETH, ERC20, ERC721, ERC1155, and a custom gateway.

**The L1 Message Inclusion Pipeline (Miner):** The sequencer has a loop that picks up pending L1 messages from the queue and includes them into L2 blocks in order. L1 messages are special they're _mandatory_. The sequencer _must_ include them in sequence. If one message causes problems, the whole pipeline can stall.

These two bugs individually are bad. Chained together, they're a full bridge grief + potential double-spend.

### The Two Bugs

#### Bug 1 - `dropMessage` Doesn't Track What It Already Dropped

**File:** `L1CrossDomainMessenger.sol`

When a cross-chain message fails and a user wants a refund, they call `dropMessage()`. The contract marks the message hash as dropped:

```solidity
mapping(bytes32 => bool) public __isL1MessageDropped;
```

And checks before dropping:

```solidity
require(!__isL1MessageDropped[_xDomainCalldataHash], "Message already dropped");
```

Looks fine, right? Here's the problem the gateways that _handle_ the drop (`onDropMessage()`) have their own state too. ERC20Gateway, ETH Gateway, ERC721Gateway all five have their own `onDropMessage()` implementations. But the **central messenger** that calls them doesn't properly guard against edge cases where a message can enter the drop flow more than once through different gateway contexts, or where the dropped state isn't propagated atomically across both the messenger and gateway layers.

Real talk: the hash gets marked dropped in the messenger, but the gateway's `onDropMessage()` can still execute if called in the right context specifically through the `onlyInDropContext` modifier which gates on the _call context_, not on whether this exact message was already refunded at the gateway level. Gateway-level state and messenger-level state are out of sync.

**What this means:** A failed bridge message could potentially be dropped _and_ refunded on L1, then if it somehow re-enters the execution queue or the state isn't correctly synchronized be processed again. At minimum, the inconsistency creates a window for griefing. At worst, with the right timing, a double-refund.

**Real-life analogy:** You book a flight, it gets cancelled, you call the airline for a refund. The airline's system marks "refund issued." But the airport desk has a separate system that still shows your ticket as valid. If you go to the airport desk before both systems sync, you can board anyway AND keep the refund money.

#### Bug 2 - One Oversized L1 Message Halts the Entire Queue

**File:** `miner/worker.go` - `commitL1Messages()`

The sequencer has a loop that processes L1 messages in strict order. Every message has a `QueueIndex`, and they must be included sequentially you can't skip index 5 and jump to 6. The loop looks like this:

```go
case errors.Is(err, core.ErrGasLimitReached) && tx.IsL1MessageTx():
    if env.l1TxCount == 0 {
        // logs a warning
    }
    break loop  // ← STOPS THE ENTIRE LOOP
```

If an L1 message's gas requirement exceeds the block's gas limit, the sequencer hits `ErrGasLimitReached` and **breaks the loop entirely**. It doesn't skip the transaction. It doesn't pop it and try the next one. It stops. Full stop.

The comment even says:

> "terminate here and try again in the next block"

But here's the issue  if this message _permanently_ exceeds the gas limit (i.e., it was submitted with an absurdly high gas requirement), it will never fit in any block. The sequencer will try it every block, hit the limit, stop the loop, and move on. The message sits at the front of the queue forever. Nothing behind it can ever be processed.

```go
// This check at line 303 enforces strict ordering
if tx.IsL1MessageTx() && tx.AsL1MessageTx().QueueIndex != env.nextL1MsgIndex {
    // wrong order — skip
}
```

Because ordering is strict, even if there are 1000 valid messages behind the stuck one, they're all blocked. Queue index must be sequential. The bridge is now frozen.

**Real-life analogy:** Imagine a highway toll booth that only processes cars in order. Someone parks a truck too wide to fit through the booth. It gets stuck. Every car behind it hundreds of them  is now blocked. The toll system doesn't have a "skip this one" button. Everyone waits. Forever.

### How did I find them?

**dropMessage:** Grepped for `__isL1MessageDropped` across the contracts repo. Found the mapping in the messenger and the check on line 195. Then traced all five `onDropMessage()` implementations across the gateways noticed they all use `onlyInDropContext` as the gate but none of them cross-reference the messenger's dropped state before executing the refund. The two layers of state management (messenger-level hash tracking vs. gateway-level execution) are independent, which is the bug.

<figure><img src="../../.gitbook/assets/image (681).png" alt=""><figcaption></figcaption></figure>

&#x20;**gas limit :** Searched for how L1 messages are included in blocks. Found `commitL1Messages()` and read through the error switch. Saw the `ErrGasLimitReached && IsL1MessageTx()` case it does `break loop`. Looked for where it pops the tx or skips it on retry. It doesn't. Then confirmed with `nextL1MsgIndex` tracking strict sequential ordering means nothing behind a stuck message can ever move.

<figure><img src="../../.gitbook/assets/image (682).png" alt=""><figcaption></figcaption></figure>

***

### Chained Attack: Freeze the Bridge, Then Drop for Free

Here's where it gets interesting. These two bugs connect.

<figure><img src="../../.gitbook/assets/image (683).png" alt=""><figcaption></figcaption></figure>

The gas griefing bug is the weapon. The drop bug is the escape route. Submit a poison message, freeze the bridge, get your money back, leave.

### Impact

* **Bridge halt** - L1→L2 message queue freezes permanently until manual intervention
* **User funds stuck** - any ETH/tokens deposited after the poison message are in limbo, not on L1 and not usable on L2
* **Near-zero cost attack** - attacker gets their deposit back via `dropMessage()`, making this essentially free
* **No time limit** - the bridge stays frozen until the protocol team manually intervenes and clears or skips the stuck message
* **Trust destruction** - a frozen bridge on a live L2 is a protocol-killing event

### Proof / PoC

**Bug 2 trigger (gas grief):**

```solidity
// Submit a cross-chain message from L1 with gas > block gas limit
// Standard bridge deposit call, just with absurd gas parameter
L1CrossDomainMessenger.sendMessage{value: 1 ether}(
    targetL2Contract,
    1 ether,
    payload,
    30_000_000  // block gas limit is ~15-20M, this never fits
);
```

**Bug 1 trigger (drop after freeze):**

```solidity
// After the message is stuck and bridge is frozen
// Call dropMessage with the original message parameters
L1CrossDomainMessenger.dropMessage(
    from,
    to,
    value,
    messageNonce,
    message
);
// ETH comes back. Bridge stays frozen.
```

**Ordering enforcement (confirms nothing can skip the stuck tx):**

```go
// miner/worker.go line 303
if tx.IsL1MessageTx() && tx.AsL1MessageTx().QueueIndex != env.nextL1MsgIndex {
    // rejected — wrong index
    // messages behind the stuck one can NEVER be included
}
```

***

### Fix

**For Bug 2 (gas grief / queue freeze):**

The sequencer needs a way to handle permanently stuck L1 messages without halting the queue. Two options:

```go
case errors.Is(err, core.ErrGasLimitReached) && tx.IsL1MessageTx():
    if retryCount[tx.Hash()] > MAX_RETRIES {
        // log, mark as skipped, advance nextL1MsgIndex
        env.nextL1MsgIndex++
        txs.Shift()  // move on
    } else {
        retryCount[tx.Hash()]++
        break loop
    }
```

Option B -  Cap the gas a single L1 message can request at submission time on L1, so a message that can never fit in a block is rejected at the source.

**For Bug 1 (dropMessage state sync):**

Each gateway's `onDropMessage()` should cross-check the messenger's `__isL1MessageDropped` mapping before executing any refund:

```solidity
function onDropMessage(bytes calldata _message) external payable virtual onlyInDropContext nonReentrant {
    bytes32 hash = keccak256(_message);
    require(IL1CrossDomainMessenger(messenger).__isL1MessageDropped(hash), "Not marked as dropped");
    // proceed with refund
}
```

The messenger and gateways need to share state, not maintain it independently.
