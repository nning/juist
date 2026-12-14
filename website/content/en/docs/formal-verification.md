---
title: Formal verification
linkTitle: Formal verification
description: Which of juist's protocols and rules are checked by machine against an attacker, what holds, what the models find, and where they stop.
lead: juist's own protocols and the rules of its membership log are written as formal models and checked by machine, with ProVerif and TLA+. The models check the design, for small networks; they do not prove the code correct.
---

## Why model at all

juist builds on established cryptography: WireGuard, X25519, ML-KEM,
FrodoKEM, ML-DSA, SPAKE2. How it combines them is its own: joining a network, the
keys each pair of devices shares, how devices choose between changes made at
the same time. A flaw there is a flaw in the design, and a test of the code
finds it only if someone thought of the case.

A model states the design and the attacker precisely, and a tool then tries
everything the attacker can do, or every order in which messages can arrive.
The models have found flaws in the design this way. Those that are fixed have
a test each that fails without the fix; those that are not are
[listed below](#what-the-models-find).

## The tools

- **[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/)** 2.05, for
  the protocols. The attacker controls the network: it reads, drops, replays
  and sends messages built from everything it knows, across any number of
  sessions. The cryptography is taken as perfect. ProVerif proves secrecy,
  that a side accepts only what the other side really sent, that a code
  resists offline guessing, and that an attacker cannot tell two situations
  apart.
- **[TLA+](https://lamport.azurewebsites.net/tla/tla.html)**, checked by
  TLC 1.8.0, for the rules that decide state. TLC visits every state the
  model can reach within its bounds: every order of delivery, every message
  lost or repeated.

## What is modelled

| Model | Code | Attacker | What holds |
|---|---|---|---|
| Joining (`enroll*.pv`) | `trust/enroll` | the network, active throughout; later, a quantum computer | An invite code cannot be guessed offline, and online costs the invite its one guess. What the new device receives stays secret while either SPAKE2 or ML-KEM-1024 holds. Both sides agree on what was said, and only the keys whose words the admin compared are admitted. |
| Pair keys (`pairkey*.pv`) | `internal/pairkey` | the network, and a third member holding the group secret; later, a thief of both devices; an attacker who breaks ML-KEM or FrodoKEM | No one but the two devices learns their key, and both agree on key and epoch before either uses it. Devices stolen later give away no key they no longer hold. The key stays secret from an attacker who breaks ML-KEM, and from one who breaks FrodoKEM. |
| Pair key exchange (`PairKey.tla`) | `internal/pairkey` | the network, dropping, repeating and reordering every message; epoch changes, resets of a device's store, restarts | The key the follower uses is one the leader tries; two sides on one generation derived the same key; an old message moves no key back; no generation is used twice; the key drawn for an exchange is gone once the exchange is answered. |
| Catching up on missed keys (`catchup.pv`) | `gossip` | the network, and a removed device holding every key it ever had | Keys go only to a listed member that proved itself for this request; the removed device gets nothing. |
| Changes waiting for votes (`waiting.pv`) | `internal/waiting` | the network and every daemon, admin devices' included | A waiting change opens only for the admin keys it is sealed to, and only as its signer proposed it. A daemon that carries it cannot tell which change it is by trying each candidate, even one that holds no new group secret, such as removing an admin key. |
| Meeting an inviting device (`relay.pv`) | `relay/forward`, `internal/rendezvous` | the network, a relay of the attacker's, the DHT's nodes | The link's secret stays with the two devices; a relay takes a registration only from the member that made it; the new device dials only the addresses the inviting device published, which stay sealed. |
| Replacing an outdated log (`rebase.pv`) | `internal/guest`, `trust/log` | the inviting daemon, the network, a removed admin the device still trusts, and one whose removal it holds, with a link of its own | A device replaces its log only by a chain that the admin named in the link checked and admitted it to. A device that holds an admin key's removal replaces it only by a chain the admins it still trusts signed from its first change on, whoever the link names. |
| The membership log (`Log.tla`) | `trust/log` | the network, delivering any change in any order or not at all; a compromised admin below the quorum; a removed admin | Every change on a chain has its quorum; no device trusts a state below the epoch floor; a removed key undoes no removal and settles none by removing the key that removed it, also for people holding several keys and for copies of one change, and admins a raised quorum left short cannot undo the raise. A change lost and redone stays settled. Devices that hear the same changes hold the same head, or all alarm, also where some compacted, unless a change released late below two checkpoints takes away authority that the changes after it relied on. |
| Freshness (`Freshness.tla`) | `trust/log` | the network, keeping a removal from a member; up to M − 1 lying vouchers; clocks that differ | A member cut off from a removal refuses the removed device at the latest once its lease has run out and twice the clock difference has passed. |

Each model file names its attacker and its simplifications in its first
lines, in [`models/`](https://github.com/nning/juist/tree/main/models).

## What the models find

ProVerif and TLC also find attacks. These are known limits of juist as it is,
recorded as expected outcomes, so that the run fails if one disappears
unnoticed or a new one appears:

- **No forward secrecy with an older release.** While one of two devices
  runs a release from before schema 26, they keep the older exchange of pair
  keys: whoever records their traffic and later steals both devices learns
  their pair key. With a quantum computer, which breaks WireGuard's own
  handshake, that opens the recorded traffic.
- **Breaking both KEMs gives the pair key away.** An attacker who breaks
  ML-KEM and FrodoKEM alike, and holds the group secret as a member does,
  learns the pair key from what it recorded. The model of it shows the
  others prove something.
- **A restored pairs file can cut a tunnel.** A device whose pairs file is
  restored from an older copy can hold a key its peer has moved past, until
  the file is removed.
- **Compaction can split devices.** A change released late below two
  checkpoints, which removes an admin key or raises the quorum that the
  changes after it relied on, is refused by devices that compacted and taken
  by those that did not. The two then hold different members, and neither
  alarms. Any other change released so late loses on every device and is
  shown as one to redo.

The [threat model](https://github.com/nning/juist/blob/main/docs/02-threat-model.md)
lists all of them among its residual weaknesses, with what limits them.

## How the models stay tied to the code

A model checks what it states, not what the code does. Three things connect
the two, and `make check` runs them on every push:

- Each protocol model names the labels and fields the code uses, in order.
  A test fails where the code's differ from the model's.
- TLC writes traces of the log and the pair key exchange: what each device
  should hold after each step. Tests replay them against `trust/log` and
  `internal/pairkey`, and fail where the code holds something else.
- Each protocol has a model of an honest run, which ProVerif must find, so
  that a proof does not hold only because nothing ever happens.

## Where they stop

- The cryptography is taken as perfect, but for the pair key's models that
  break one KEM. The models do not show that SPAKE2, ML-KEM or FrodoKEM are
  strong enough, or that their combination is, and they do not see timing.
- Signatures and encryption are simplified: Ed25519 and ML-DSA count as one
  signature, X25519 or P-384 and ML-KEM as one encryption. A flaw that needs one
  half broken is not seen.
- TLC checks small networks: two devices, three admin keys, at most three
  changes, and for the pair key three generations across two epochs. Each
  configuration takes the kinds of change its property needs, not all at
  once. That every alarm can be cleared is argued, not checked, and some
  cannot be: see the threat model's residual weaknesses 20 and 21.
- WireGuard is not modelled; it has published proofs of its own. Nor are
  juist's encryption helpers, standard constructions read in review.
- The models are run by hand, not on CI: all of them take about 16 hours
  on four cores. The last run, its revision and its tool versions are in
  [12-validating.md](https://github.com/nning/juist/blob/main/docs/12-validating.md).

A proof about a model is evidence about the design, not about every line of
the code, and it does not replace a security audit. See
[Quality assurance]({{< relref "docs/quality-assurance" >}}).

## Running them yourself

With ProVerif 2.05, a JDK and TLC's `tla2tools.jar` 1.8.0:

```sh
make models TLA2TOOLS=/path/to/tla2tools.jar
```

It runs every model and fails where an outcome is not the one
`models/expected` holds. `make model-traces` writes the traces the tests
replay anew.
