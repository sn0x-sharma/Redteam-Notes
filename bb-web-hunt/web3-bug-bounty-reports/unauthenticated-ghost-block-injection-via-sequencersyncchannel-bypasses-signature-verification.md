---
icon: vaadin
---

# Unauthenticated Ghost Block Injection via SequencerSyncChannel Bypasses Signature Verification

### What was the target?

This is a custom Tendermint fork used as the consensus engine for a blockchain network. In Tendermint-based chains, nodes talk to each other over a P2P layer they gossip transactions, votes, and most importantly, **blocks**. The `BlockBroadcastReactor` is the component responsible for receiving those blocks from peers and applying them to the node's local chain state. Think of it as the gatekeeper: every new block from the network passes through here before it gets written to the node's ledger. If this component trusts a block it shouldn't, the node's entire view of the chain is compromised wrong balances, wrong state, wrong history. This is as deep in the stack as it gets.

### What was the bug?

Two channels exist for receiving blocks from peers:

* `BlockBroadcastChannel (0x50)` requires signature verification
* `SequencerSyncChannel (0x51)` **no signature verification, by design**

The problem? Both channels ultimately call the same `applyBlock()` function, which applies blocks to node state. The only thing separating "trusted block" from "anyone's block" is a boolean flag called `verifySig`.

Blocks coming in through the sync channel pass `verifySig = false`. The check inside `applyBlock()` is literally:

```go
if verifySig && !r.verifySignature(block) {
    return ErrInvalidSignature
}
```

If `verifySig` is `false`, this entire check is skipped. Any peer on the network can send a forged `BlockResponseV2` over channel `0x51`, and the node will apply it no questions asked.

### How did I find it?

Grepped the codebase for `onBlockV2` calls and tracked every call site. Noticed two paths:

1. Broadcast channel → `onBlockV2(block, src, true)`
2. Sync channel → `onBlockV2(block, src, false)`

That `false` stood out immediately. Followed it into `applyBlock()`, saw the guard condition, and realized the flag short-circuits the entire signature check. Checked the git log traced it back to commit `5a930ecb0` ("feat: pbft to single sequencer & sequencer rotate"). Intentional design for sync performance, unintentional auth bypass.

One grep, one flag, full chain.

### How does the attack work?

<figure><img src="../../.gitbook/assets/image.png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../.gitbook/assets/image (1).png" alt=""><figcaption></figcaption></figure>

Attacker just needs to:

1. Connect to the target node as a peer (normal P2P)
2. Send a `BlockResponseV2` message on channel `0x51`
3. Craft the block with whatever state they want applied
4. Node applies it without any signature check

The only constraint is `ParentHash` has to match the current tip which is public information on any blockchain.

### What could an attacker do?

This is as bad as it gets for a blockchain node:

* **State poisoning** - force any node to accept a forged block as canonical
* **Chain split** - diverge a node's view from the real chain, breaking consensus participation
* **Equivocation setup** - make a validator apply conflicting blocks
* **DoS** - flood with invalid blocks, corrupt state, crash the node
* **Data manipulation** - if the chain tracks anything on-chain (balances, ownership, votes), forge that

Any node reachable over P2P is vulnerable. No authentication bypass needed peer connections are open by design.

### Proof / PoC

Minimal PoC flow (pseudo-Go, actual message crafting depends on protobuf schema):

```go
// 1. Connect to target as a P2P peer
peer := p2p.Dial(targetAddr)

// 2. Craft a forged block at current height+1
forgedBlock := &bcproto.BlockResponseV2{
    Block: &types.BlockV2{
        Number:     currentHeight + 1,
        ParentHash: currentTipHash, // public info
        // ... whatever state you want
        Signature:  []byte{},       // empty — doesn't matter
    },
}

// 3. Send on SequencerSyncChannel (0x51)
peer.Send(SequencerSyncChannel, forgedBlock)

// Result: target node applies your forged block, no error
```

The comment in the source is basically the PoC:

```go
r.onBlockV2(blockV2, src, false) // no signature verification
```
