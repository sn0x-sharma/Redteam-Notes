---
icon: diagram-previous
cover: ../../.gitbook/assets/amw_pc (45).jpg
coverY: 269.0184921763869
coverHeight: 255
---

# Rogue Sequencer: How a Stale Auth Check Let a Dethroned Node Keep Producing Blocks

<figure><img src="../../.gitbook/assets/image (680).png" alt=""><figcaption></figcaption></figure>

### What was the target?

This is a Morph blockchain node specifically the **sequencer**, which is the single most privileged component in the entire chain. In Morph's architecture (like most L2s), the sequencer is the entity that decides transaction ordering and produces new blocks. There's only one **active** sequencer at a time, and which node gets that role is controlled by an **L1 smart contract**. The chain is basically trusting whatever the L1 says about who the current sequencer is.

The component in question is `StateV2` the core state machine of the sequencer node. It owns block production. It manages the ticker that fires every N seconds to produce a new block, sign it, and broadcast it to the network. If `StateV2` is running `produceBlockRoutine()`, that node is actively producing blocks regardless of what anyone else thinks.

### What was the bug?

The node checks whether it's the active sequencer **exactly once** at startup, inside `OnStart()`. That result gets stored in a local boolean `isActiveSequencer`, and if it's `true`, a goroutine gets launched to produce blocks forever.

The problem: **that check never runs again**.

If the sequencer role gets rotated on L1 meaning the smart contract now says a _different_ node is the sequencer the old node has no idea. Its goroutine is still running. It's still producing and broadcasting blocks on the network. It was dethroned on L1, but nobody told the process.

```go
// OnStart — runs ONCE at startup
isActiveSequencer, err = s.signer.IsActiveSequencer(context.Background())

// If true at startup, this goroutine runs FOREVER
if s.sequencerMode && isActiveSequencer {
    go s.produceBlockRoutine()  // no re-check inside
}
```

Inside `produceBlockRoutine()`, there's a ticker loop that calls `produceBlock()` on every tick. There's a `IsActiveSequencer` call inside `produceBlock()` too (line 95 of `state_v2.go`) but that's only used for logging/metrics, not to gate block production. The goroutine itself never exits based on a re-check of sequencer status.

One startup check. Infinite block production. No rotation awareness.

### How did I find it?

Grepped the codebase for `IsActiveSequencer` across all files:

```
sequencer/interfaces.go        — interface definition
sequencer/state_v2.go:95      — called inside produceBlock()
morph/node/l1sequencer/signer.go — actual L1 contract call implementation
```

Saw the interface, saw it get called in `state_v2.go`, went looking for where the result is used to actually _gate_ block production. Found that the only place it gates anything is in `OnStart()` — a function that runs once and never again. The call inside `produceBlock()` on line 95 reads the result but doesn't stop the routine if it comes back `false`.

Then looked at `produceBlockRoutine()` a simple ticker loop with no exit condition other than `quitCh`. No periodic re-check of L1 status. No signal from outside to stop it when rotation happens. Once that goroutine is spawned, it runs until the process dies.

That's the whole bug. Auth check at boot, trust it forever.

### How does the attack work?

This isn't a "send a packet" exploit. It's a **logic flaw that triggers automatically** when the network does something it's supposed to do rotate the sequencer.

<figure><img src="../../.gitbook/assets/image (679).png" alt=""><figcaption></figcaption></figure>

Steps:

1. Node A is the active sequencer `OnStart()` checks L1, gets `true`, spawns goroutine
2. L1 contract rotates the role to Node B
3. Node B starts producing blocks (correct behavior)
4. Node A's goroutine is **still running** it was never told to stop
5. Both nodes are now producing and broadcasting blocks
6. Network has to reconcile two competing block producers

The old node isn't even doing anything "malicious" it's just following the code it was given. The code just never told it to stop.

### What could an attacker do?

This is a liveness and consensus integrity issue. Practically:

* **Competing block production** two sequencers broadcasting blocks causes the network to see conflicting chain heads
* **Chain stall** nodes downstream can't agree on which block to apply, halting finalization
* **Forced re-org** if the old sequencer's blocks get accepted by some peers before the new sequencer's, it causes a re-org when the network corrects itself that means rolled-back transactions
* **Griefing via key compromise**  if an attacker gains the old sequencer's key, they can keep producing blocks even after rotation removes them from L1 authority
* **L2 → L1 fraud window** during the conflict window, state submitted to L1 from two sources could be inconsistent

The impact scales with how long the rotation gap lasts before someone manually kills the old node's process.

### Proof / PoC

No exploit code needed the vulnerable code path is self-evident:

```go
// state_v2.go — OnStart()
// This check runs ONCE
isActiveSequencer, err = s.signer.IsActiveSequencer(context.Background())
if err != nil {
    isActiveSequencer = false  // fail-safe on error, but only at startup
}

// Goroutine spawned — never receives a stop signal on L1 rotation
if s.sequencerMode && isActiveSequencer {
    go s.produceBlockRoutine()
}
```

```go
// produceBlockRoutine — the loop that never re-checks
func (s *StateV2) produceBlockRoutine() {
    s.blockTicker = time.NewTicker(s.blockInterval)
    for {
        select {
        case <-s.quitCh:   // only exits if process stops
            return
        case <-s.blockTicker.C:
            s.produceBlock()  // produces unconditionally
        }
    }
}
```

To reproduce: run a node as sequencer, trigger a sequencer rotation on L1, observe the old node continues producing and broadcasting blocks.

### Fix

Two things need to happen:

**1. Periodic re-check inside `produceBlockRoutine()`**

```go
func (s *StateV2) produceBlockRoutine() {
    s.blockTicker = time.NewTicker(s.blockInterval)
    checkTicker := time.NewTicker(30 * time.Second) // poll L1 every 30s
    defer s.blockTicker.Stop()
    defer checkTicker.Stop()

    for {
        select {
        case <-s.quitCh:
            return
        case <-checkTicker.C:
            active, err := s.signer.IsActiveSequencer(context.Background())
            if err == nil && !active {
                s.logger.Info("No longer active sequencer, stopping block production")
                return  // exit the goroutine cleanly
            }
        case <-s.blockTicker.C:
            s.produceBlock()
        }
    }
}
```

**2. Re-check inside `produceBlock()` itself as a gate**

```go
func (s *StateV2) produceBlock() {
    active, err := s.signer.IsActiveSequencer(context.Background())
    if err != nil || !active {
        s.logger.Warn("Not active sequencer, skipping block production")
        return
    }
    // ... rest of block production
}
```

The design intent was fine checking L1 on startup makes sense. But sequencer rotation is a live event, not a boot event. The check needs to be continuous, not one-shot.
