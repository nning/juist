# 08 — Trust layer notes

The rules the membership log enforces, why, and what a later change has to
keep. Companion to [07-embedding-notes.md](07-embedding-notes.md), which does
the same for the connectivity layer; freshness leases are in
[11-enrollment-and-freshness-notes.md](11-enrollment-and-freshness-notes.md).

Packages: `types` (record schema, canonical encoding, addressing), `trust/log`
(chain, quorum, fork choice, alarms), `trust/secrets` (epoch group secret),
`trust/store` (on-disk log). CLI: `cmd/juist`.

## Decision: the log is ours; `tka` is the design, not the dependency

[03-control-plane-options.md](03-control-plane-options.md) chose `tailscale.com/tka`
as the model; importing or forking it buys little:

- **Its records are about the wrong thing.** tka is a *key* authority
  (`AddKey`/`RemoveKey`/`UpdateKey`/`Checkpoint`/`NoOp`) and authorizes nodes
  out of band; our log holds the members themselves.
- **Its authorization rule is weaker.** `aumVerify` requires trusted signers,
  not a quorum; weight only resolves forks. We need k-of-n on every change.
- **The parts worth keeping are the parts that must change.** tka gets
  ordering and distribution from the coordination server; supplying those is
  the new security-critical code.
- **The coupling is real.** It threads `tailscale.com/types/{key,tkatype}`
  through its API, which would put the connectivity stack in the trust layer's
  audit scope.

**Adopted from tka by name:** the hash-chained record in canonical CBOR (CTAP2
mode, reasoning quoted in `types/cbor.go`); schema evolution by never reusing
CBOR key numbers, optional absent-by-default fields and no floats; vote weights
checked at verification rather than threshold crypto; checkpoints as
quorum-signed compactions; pre-committed break-glass preimages; signatures at
CBOR key 23.

`TestTCBHasNoTailscaleDependency` enforces the layering: nothing in `types` or
`trust/*` may reach `tailscale.com`, so an engine upgrade can never change who
is a member.

## Signatures

Every signature that changes or carries state is ML-DSA-87 past the
cut-over (schema 28) and ML-DSA-44 below it, so a quantum computer forges no
change to the network; what it still forges is weakness 13 in
[02-threat-model.md](02-threat-model.md).

- **ML-DSA from `crypto/mldsa`,** pure, never HashML-DSA, signing
  deterministically what Ed25519 signs; keys kept as 32-byte seeds, derived
  by HKDF from the Ed25519 seed under a label of each parameter set, so
  `node.keys`, admin key files and M12's backups cover both. No composite
  with Ed25519.
- **The cut-over.** Schema 27 is a plain upgrade, at which members announce
  their ML-DSA-87 and MLKEM1024-P384 keys, endorsed by their ML-DSA-44 key.
  Schema 28 is reached by one record alone, `KindCutOver`, which carries
  every member's new keys and endorsements, is signed by every admin key by
  its new key, carrying that key's own, and bumps the epoch under the new
  suite. A branch that holds it beats every branch that does not, before
  every other rule of fork choice. `MaxNodes` is 256 from schema 27.
- **One key, one identity.** No ML-DSA key is named by two identities, so a
  signature by one key never counts as another's. `types.Identity`, the
  Ed25519 public key, still names a member, derives its IPv6 address and keys
  every map; no record is verified against it.
- **Where a key enters.** An admin key enters as `juist admins new` prints
  it, identity, signing key and endorsement in one token; a member brings its
  key in its join request, which proves it holds it; an identity rotation
  names the new identity's key in what the quorum, the old key and the new
  one sign.
- **Messages carry both.** Announcements, address keys, leases, waiting
  changes, pair-key and catch-up messages and admissions carry an Ed25519 and
  an ML-DSA signature, and the ML-DSA one is required. From schema 27 a
  lease, a catch-up, a pair-key message and a waiting change carry ML-DSA-87
  beside ML-DSA-44, for devices on either side of the cut-over; an
  announcement and an address key carry the one their author's log names. Discovery (the DHT, a
  relay's rendezvous, mDNS) carries announcements without it, sealed under
  the epoch's key, as hints that say where to dial and nothing else.
- **Enrollment** adds an ML-KEM-1024 exchange inside the SPAKE2 channel,
  which the session's binding covers (protocol version 4, no fallback).
- **TLS 1.3 with X25519MLKEM768 alone** between juist's own ends: the relay,
  the HTTPS-only client and `relay/forward`. ACME's challenge, the terminator
  and the TLS to an HTTPS proxy keep 1.2.
- **Sizes.** `MaxRecordSize` (4 MiB) and `MaxFrameSize` (8 MiB); a records
  frame keeps 2 MiB beside its records, its announcements filling a budget
  of bytes and the rest following in the next round; a lease takes up to
  8 KiB, a catch-up message 12 KiB. A member's public names and published labels take at most
  2048 bytes between them, so a checkpoint at `MaxNodes` fits. Before it is
  decoded, an input may hold one array element per 16 bytes of its limit and
  one null element per 1024, so that one-byte elements cannot each decode
  into a 32-byte key; a checkpoint at the caps uses about a quarter of that.
- **Still classical, on purpose:** the DHT's BEP 44 item key (it guards
  liveness alone), WireGuard's static keys (a pair's preshared key holds),
  the relay's certificate and a host's forward proof (a relay is trusted for
  liveness alone), the CLI's rotation proof on the local socket, and the APK
  signature, which Android keeps to RSA and EC.

## Encoding: one record, one byte string

A record's identity is the hash of its serialization, and a signature covers
the hash of its serialization minus the signatures. Two valid encodings would
give two hashes, and one quorum could authorize two chain entries. So:

> Decode is injective: for every byte string `Decode` accepts,
> `Encode(Decode(b)) == b`.

Strict decoder options rule out the known ambiguities; the re-encode
comparison in `decodeCanonical` proves the rest, so nothing depends on which
lenient behaviours the CBOR library has. Every set-valued field (admin keys,
nodes, signatures, wraps, roles, routes) must be sorted and duplicate-free for
the same reason. `FuzzDecodeAUM` asserts the property.

**Closed sets, not forward compatibility.** Unknown record kinds and role names
are rejected. Every node must reach the same verdict from the bytes alone, and
a node that ignores a record its peers act on holds a different view of who is
a member. Adding a kind or a role is a schema change (below).

**SHA-256, not BLAKE2s:** standard library, hardware-accelerated, and already
the address-derivation hash. Every digest and derived key is computed over a
NUL-terminated domain-separation label, so no digest can be reinterpreted as
another kind.

## Validation rules

Each rejects a record that is well formed and signed.

**Every membership or key change bumps the epoch**, not only `RemoveNode`, so
the current epoch's wraps always cover exactly the current members.

**The wrap set matches the member set exactly**, one wrap per member and none
for a non-member. Otherwise a bump could quietly cut a member off discovery or
hand the group secret to a non-member.

**Epochs are strictly sequential (`+1`)**, so a node's epoch floor is exact.

**The epoch record commits to its secret** (`EpochRecord.Commit`), and each
recipient checks what it decrypts against it; otherwise a quorum could seal a
different secret to each member and partition discovery invisibly.

**Small-order identity keys are rejected** (`Identity.Validate`). Anyone can
compute an Ed25519 signature by one, and identities still sign their ML-DSA
key's endorsement and their leases with Ed25519; quorum cannot notice a key
with no owner. This and SPAKE2 are why `filippo.io/edwards25519` is a
dependency.

**Members may not share WireGuard, X25519 or ML-KEM keys.** One WireGuard key
on two members would let one displace the other in the data plane; duplicate
encryption keys are the stolen-device case of
[02-threat-model.md](02-threat-model.md).

**A checkpoint must equal the state its ancestry produces**, byte for byte,
wherever the parent state is known, so a quorum cannot rewrite membership by
asserting a state.

**Removing an admin key that strands the quorum is rejected**: nobody could
ever change the network again.

**Route grants may not cover loopback, link-local or multicast space**, nor the
overlay. The exact default route is the one exemption, legal only with the
`exit` role; see "Default routes" below.

**What a record may hold is not tightened without a schema.** A log takes
every record an earlier build at its schema wrote, or a store holding one
stops opening and devices on mixed builds stop following each other. Stricter
rules apply where a record is written: `Builder.Writes` refuses a name ipc's
`printable` would change (Unicode Cc, Cf, Zl, Zp, surrounding Unicode space),
an encryption key nothing can be sealed to, and a policy test of a member or
an address by an exit node, unless the state holds it already, in whatever
place; `juist approve` signs no record that fails it, and on a machine without
the network none that fails it with nothing held. Logs hold such names from
builds before M34, so the CLI prints every name from a record through
`printable`. Look-alike letters still pass.

**A record's time decides nothing.** `Written`, which a record may carry from
schema 28, is its author's word and in its SigHash like any content; no rule
that applies a record, chooses a fork, compacts or alarms reads it, nor the
time a device took a record in, which is its store file's.

## Fork choice, and what it refuses to decide

Of two siblings, `(1)` a revocation beats a non-revocation, `(2)` otherwise the
lower hash wins — without tka's signature-weight rule, which would let one
quorum outbid another by collecting signatures and invites grinding. Two
rules come before them, below: no authority undoes its own withdrawal, and
checkpoints past the fork outrank what devices that compacted cannot see.

A revocation is any record that withdraws authority (`State.Revokes`):
removing a device or an admin key, taking a device's admin role away, raising
the quorum or the vouching threshold, and asking more keys of a holder or giving
it fewer votes without granting it any. Otherwise a concurrent change with a
lower hash could orphan the withdrawal.

**Votes belong to people.** An admin key can name its holder; a holder's keys
are one voter and cast its votes once, when at least `Needed` of them signed
(`types.CountVotes`, `KindSetHolder`). What the network can still cast is
counted per holder (`types.AchievableVotes`), and a change leaving the quorum
out of reach is refused.

**No authority undoes its own withdrawal.** A sibling is verified against its
parent's state, where the withdrawn authority still counts, so before the
rules above, and against every sibling before they rank the rest: a branch
loses to a sibling whose branch withdraws the authority a record on it stands
by: an admin key that signed it removed, or, without the keys removed, its
votes short of a quorum raised or of a holder's votes lowered. Otherwise the
keys a raise stripped could sign a removal beside it and draw its epoch
secret until it sorts lower. Two keys removing each other at once alarm,
and so do siblings that each lose so: the rules below name a head, which
nothing trusts. What such a branch withdraws is settled only by the chain
taken without its records that stand only by that authority (`clean` in
`resolve`): a key the lost branch removes clears nothing by removing its
remover and then itself, nor does a key it adds or a quorum it lowers. A
key neither branch removes redoes the lost removal; where none is left,
as with two admin keys, the alarm stays for good
([02-threat-model.md](02-threat-model.md), residual weakness 21).
A record on a branch that loses to one sibling so, standing only by what
the winner withdraws, is lost: a revocation is not named to be redone, and
a change the chain cannot take raises no alarm. This weighing is not tied
to a schema: builds from before M32 weigh it against the best branch so far
alone, builds from before M33 by removed keys alone, and builds from before
M34 settle such a fork by any state of the chain, so until every device
runs a later one they can follow or trust another head here.

**A log resolves 64 branches off its chain** and 4096 records on them
(`maxOrphanBranches`, `maxOrphanRecords`), counted from its anchor; a batch
that would pass either is refused whole. A branch takes a quorum at its
parent to sign, so only keys that were one can fill the bound: residual
weakness 21.

**Checkpoints past the fork outrank what lies below them.** Among the branches
the rule above leaves, one holding a checkpoint with another after it beats
one that does not: devices may have compacted to the first, and refuse what
hangs below it, a change released late after gathering votes among them. A
revocation that loses so is named to be redone as any other. Checkpoints
minted by keys that lost their quorum do not count, since that branch is out
first, on a device that holds their removal; one that does not can compact
onto them and then refuses the removal (residual weakness 21). What remains is [02-threat-model.md](02-threat-model.md), residual
weakness 14: a change released below two checkpoints that withdraws
authority the chain past it stood on wins where devices did not compact.

**Copies of one record are that record.** Siblings with one `SigHash` and other
signature sets are copies, not a fork, and fork choice must not depend on which
copies a node holds. It reads what they say and the union of their
signatures: copies tie on the lower `SigHash`, and the rule above asks
whether a record keeps the signatures it requires and its quorum without the
keys the other branch removes, taken together, so that a signature added to
what others authorized does not make the record its signer's. The lowest hash stands for the copies, and what
hangs from any of them hangs from it. A store keeps a copy while it is one of
the two lowest, carries a signature no other does, or something hangs from it;
of a checkpoint it keeps up to eight, so a peer anchored at any is served. The
CLI pins a head with its `SigHash`, so a copy continues it.

The losing branch is kept but not applied; its author reissues it. A record
on it whose change the chain held in effect at some point past the fork is
settled for good: redone, or made at once by both sides, and what the chain
does later reopens nothing. Two cases raise a persistent alarm instead:

- **An orphaned revocation that cannot be reissued.** The revocation bias only
  compares immediate siblings, so a deeper removal on a losing branch would
  vanish. One the chosen chain's head could take is shown as not in effect, on
  every device's status and in `juist log`, for an admin to run again; one
  already in effect is nothing; one the head cannot take alarms.
- **An orphan that cannot be reissued.** A change that withdraws nothing is
  replayed against the chain as it stood after the record it lost to, with
  position-dependent rules relaxed (epoch sequencing, wrap coverage, an
  admission's or renumbering's IPv4 address). If its substance does not apply
  there, two changes made at once disagree about something concrete; what
  the chain does later, as removing its device, decides nothing about it.
  Addresses are relaxed because two concurrent admissions both take the
  lowest free one; the CLI counts orphaned admissions' addresses as taken so
  a reissue does not collide again. A checkpoint has no substance and never
  conflicts.

While an alarm is raised, `Authority.TrustedState` refuses membership — the
same trade as the freshness TTL — and `Authority.State` still shows what the
fork did. Nothing stops a colluding quorum from forking
([02-threat-model.md](02-threat-model.md), residual weakness 3).

## The two ratchets, and what they cost

Both are node-local: nodes that saw different histories refuse different
things, and a fork alarm surfaces that rather than averaging it away.

**The anchor** is the genesis, or the checkpoint this node's log starts from.
Resolution never walks past it, so a branch forking below it is not considered
at all. juistd compacts to the checkpoint before the newest on its chain, once
every other live member has been heard with a head on or past the newest, or
once a member heard has compacted to that checkpoint or past it; so what hangs
past the anchor is decided as on a device that never compacted. The chain from
the previous anchor up to the new one is kept for a device behind to catch up
along. No device compacts while an alarm is raised or a revocation that lost
fork choice waits to be redone. A hello's head is unsigned, so a lying member
can make devices compact early; a device further behind than the kept chain is
invited again by a link naming its admin, which moves its log to the invite's
chain (`Authority.Rebase`) only where that chain's anchor carries a quorum of
the admins the log trusts, is itself at a later epoch than any the log has
held, and gives admin keys no vote the log's own state does not: every key
it names is an admin key there, of the same person, with no more votes and
needing no fewer of the person's keys, and its quorum is no lower. Under a
fork or rollback alarm no log rebases, since the state it would judge the
anchor by may be a removed key's branch. The log does not remember the keys it removed, and removing one moves
no epoch, so a key the anchor adds could be one removed beside it; with the
rule, the first record past the anchor needs a quorum of the log's own
admins. A device that missed no change of the group secret below that
anchor, or missed an admin key added, votes raised or the quorum lowered,
starts over with `juist reset`. A typed code never replaces a log, since the
device answering it could hand over a chain of its own.

**The epoch floor** is the highest epoch adopted, never lowered. A chain that
resolves below it is stored but held under a *rollback alarm*, derived from what
is stored so a restart keeps it, until the chain is back at the floor. A quorum
rewriting history and a concurrent branch at a lower epoch winning fork choice
look the same from here, so both fail closed. Refusing the records instead would
leave the node serving the losing branch and, since sync sends a branch parents
first in one batch, refusing later batches, removals included, with no alarm.
The alarm clears with the record that lifts the chain to the floor: a lost
change redone, or `juist rotate group-secret`. An admin's CLI resolves without
a floor, so it signs on the winning head even from a stuck device.

The cost: two nodes offered one fork in different orders can end in different
states, one following the winner, one alarmed. Both fail closed — the CAP-style
limit [02-threat-model.md](02-threat-model.md) accepts.

## Group secret: hybrid HPKE, and its size

HPKE (RFC 9180) base mode, HKDF-SHA256, ChaCha20-Poly1305: the
harvest-now-decrypt-later hedge. Past the cut-over the KEM is
`MLKEM1024-P384`, sealing to a node record's `Hybrid` key
(`SuiteHybridP384MLKEM1024`); below it `DHKEM(X25519)+ML-KEM-768`.
`TestCiphersuiteIsTheIntendedOne` pins both.

Cost: **1713 bytes per member per epoch** past the cut-over (1168 below), so
an epoch bump or checkpoint on a 100-member network is ~170 KB. It is why
`MaxNodes` is 256 from schema 27; see "The freeze" below.

A node's recipient key is **two fields** (`X25519`, `MLKEM`), each validated as
the key it is where a record is written (`RecipientKey.Sealable`); the log
takes a member's pair where neither half is zero, as builds before M34 wrote,
and checks an admin's ML-KEM half too. The ML-KEM half also feeds the
per-pair preshared key. Each
epoch's secret is **fresh randomness**, not derived from the last, so an admin
can rekey holding only a signing key, which keeps group secrets off admin
devices.

The HPKE `info` binds each wrap to one epoch and one recipient. It does not bind
the network, which would be circular for the genesis; the signatures do that.

`juist rotate` rotates **all** of a device's rotatable keys at once and
generates them locally: a record naming a key whose private half the device
lacks would apply fine and leave the device unable to handshake or read the
group secret. All of a device's secrets live in **one file**, so promotion is a
single rename, and promotion follows **what the adopted state names**, not
which records were in the batch, since an authorized rotation can still lose
fork choice.

**Known limitation.** Nothing in the log proves a wrap was sealed to the right
key. A member that cannot open its wrap reports it; the commitment makes that
report unambiguous.

**A keystore refuses at the point of choice, not of use.** Replacement keys are
staged only once their record exists, and a name is checked against
`types.ValidateName` where it is chosen; `create` validates every name before
writing any file a ceremony cannot be re-run over.

**The genesis ceremony is completable by the tool that starts it.** Where the
local keys do not reach k, `create` writes the record to `genesis-NETWORK.rec`
and stops; the other admins `juist approve` it on keystores with no network
(`log.GenesisStatus` reports it against the policy it declares), and `juist
apply` creates the network.

**`sign` refuses to guess.** A record whose parent is not the head is judged
against the state at that parent, where the admin set may differ, so `sign`
warns and withholds the verdict.

**Absent is not unloadable.** A missing key file is an ordinary state; one that
is present but cannot be loaded is a fault (`errors.Is(err, fs.ErrNotExist)`
alone means absence).

## The schema is versioned, so the freeze is a price rather than a wall

The state every genesis and checkpoint states carries a `Schema` version, and
`KindSchemaUpgrade` raises it under the usual quorum. A build implements
`types.CurrentSchema` (28) and reads from `types.MinSchema` (25) up; raising
`MinSchema` drops the rules below it, so a network below has to move up with an
older build first. Schema numbers are unrelated to release versions.

**A build too old for the network stops, and says so.** The chain resolves up
to the upgrade record and no further; `Authority.SchemaAlarm` reports it and
`juist status` prints it. It neither ignores the record (a split view) nor
treats it as invalid.

- **The upgrade record is stored and relayed; nothing after it is.** A stopped
  node must not drop the record that explains why its peers went quiet, and
  must not store records it cannot verify. `Inform` drops them from the batch
  and gossip applies a frame's readable prefix.
- **A schema alarm does not withdraw membership**, unlike a fork alarm, so a
  planned upgrade is not an outage on every device not yet updated. A stopped
  node will not apply later revocations; the freshness TTL bounds that.
- **Fork choice is not taught to prefer the upgrade.** A persisted schema floor
  beside the epoch floor refuses lower-version branches; a bias in fork choice
  could let an upgrade orphan a revocation.

Compaction is refused while the schema alarm is up: it would delete what a
newer build resumes from. A checkpoint can never change the version, since it
must equal the state its ancestry produces.

There is **no extension bucket and no ignorable-unknown-field path**: either
would let two builds act on different subsets of one record. A schema bump does
not rescue the shape changes declined below.

**A stopped build must still read the upgrade.** Gossip frames decode strictly,
so a field a schema adds to the wire goes only to a peer whose announced schema
reads it. Every member announces the newest schema its build implements, and
`juist devices` shows a live member announcing an older one.

Open, for M40: nothing says before an upgrade which members it would strand,
or stops an admin authoring one too early.

## The freeze: what the fan-out measurement decided

The wrap set is inline in every epoch record and checkpoint.
`TestRecordSizeAtMaxNodes` and `TestRecordsBatchIsBoundedByBytes` measure it at
`MaxNodes` = 256, at schema 28:

| | bytes | per member per change | network-wide per change |
|---|---|---|---|
| epoch bump | 453 520 | 443 KiB | 110 MiB |
| checkpoint | 1 880 919 | 1837 KiB | — |

Processing either costs milliseconds, so **the fan-out costs bandwidth, not
CPU, and only above the target scale** (about 170 KB per member at 100 devices).
What each decision binds:

- **A Merkle root over the wrap set: declined.** It would need a second
  transport for the one record a member cannot do without. It becomes necessary
  around 2000 members (a megabyte per member per change), which is why
  `MaxNodes` stays at 256 from schema 27 (512 below it): at 512, a
  checkpoint past the cut-over would outgrow `MaxRecordSize`.
- **Batched membership changes: declined.** Overlapping batches multiply fork
  choice's cases. One device per `KindAddNode` / `KindRemoveNode`.
- **An addition that does not bump the epoch: impossible.** Its author would
  need the current group secret, which admin devices do not hold; only a member
  could write it, without quorum.
- **Reserved space for logarithmic rekey: declined.** TreeKEM costs the
  auditable one-wrap-one-recipient property; it is a v2 design.
- **A ciphersuite identifier: taken.** `EpochRecord.Suite` /
  `Snapshot.EpochSuite`: zero (`SuiteHybridX25519MLKEM768`, omitted) below the
  cut-over, one (`SuiteHybridP384MLKEM1024`) past it, each schema taking its
  one. An unknown suite is rejected, since the sealed size is per suite;
  dropping the hybrid is not on the table.

**The size constraint that outlives the freeze.** A records frame is bounded by
bytes, not only by count: `MaxRecordsPerFrame` epoch records exceed
`MaxFrameSize`, and a batch that cannot be encoded, rebuilt identically every
round, wedges the pair. A batch is a parents-first prefix, so truncating it
stays applicable. `MaxHashesPerFrame` binds the same way, so a hello lists only
what the sender resolves from its anchor, those nothing hangs from first, and
from a list so cut short a peer is taken to hold the ancestors of what it lists:
two nodes converge however
long the log is. Checkpoints keep it short: the admin's CLI that applies a
change drafts one every 256 records or 32 MiB, which needs the quorum like any
change.

## Storage

Records are content-addressed and every read checks the bytes still hash to the
name, catching bit rot and editing alike.

The anchor and floors are fsynced before anything acts on them. Records are
staged and fsynced before any is renamed into place, and the batch is
journaled before the first rename; a batch cut short by a crash or an error is
finished by the next open or write, since part of one can resolve below the
floor the whole clears. The journal relies on the filesystem making a new
file's name durable with its fsync, as ext4, XFS, btrfs, ZFS, f2fs and APFS do;
on one that does not, a power cut can leave a store that refuses to open until
`batch` is removed. `Inform` re-resolves from storage after writing, so the
floor is never raised above what storage can reproduce.

Corruption makes the store refuse to open, naming the file; it never repairs
itself or re-genesises, which would turn a disk fault into two histories. A
store directory or records directory writable by group or other is refused,
since it would let anyone lower the ratchets or delete records.

Every temporary-file prefix a crash can leave in the records directory is
skipped on open and swept by the next write, and a test
covers every prefix the package can produce: an unrecognized leftover would
otherwise read as corruption after an ordinary power loss.

## Kinds with a rule of their own

- **`SetQuorum`**, so a network can change *k* as it grows.
- **`EpochBump`**, rotating the group secret without a membership change: the
  answer to a suspected group-secret leak.
- **`RotateIdentity`** requires quorum plus signatures by the old identity and
  the new, and names the new signing key in what is signed. It keeps a member's roles, routes, v4
  address and name.

## Renumbering

v4 addresses move after admission. The rules a later change has to keep:

- **The log stays time-free.** A renumbering's deadline is data, applied by
  whoever renders addresses (`State.Addrs(id, now)`), never by `apply`. A
  skewed clock only keeps an old address live longer, which is safe because it
  stays bound to its member's key until a record takes it.
- **A retiring address is held until a record takes it.** No admission gets
  it, and a range a network renumbering leaves with such addresses rejects
  admissions. A move may take another member's retiring address, and a
  subnet route a retiring range, ending the retirement of what it takes in
  the same record. A route over part of a
  retiring range takes all of it, and every old address in it: only a
  retiring address may lie in a retiring range. Whether the deadline has
  passed is the CLI's to judge, which refuses before it, and an approval
  says what a record takes. Only a retiring address may lie in such a range,
  and a genesis retires nothing, so every state validates once the range is
  gone. The CLI's allocator still skips every address the history gave out.
- **A member keeps one old address.** A second renumbering replaces the first
  one's; the CLI asks first.
- **A network renumbering covers the member set exactly.** The addresses a
  renumbering or admission gives are where it sits: replayed against another
  chain it is a change to start again, never a conflict. An admission's address
  is reallocated then; a single member's move has an operator choose again.
- **IPv6 does not move.** It follows from the identity key; only
  `RotateIdentity` changes it.
- **A deadline of `RetireAtOnce` is a move at once**, treated as any past
  deadline; what an admin is shown must say which it is.

## Renaming

**Nothing identifies a network by its name.** Records, pins, invites and
admissions use the genesis hash, and so must anything added. A name keyed on
locally, as the keystore's admin key and genesis files are, keeps the name it
had when written.

## Admin encryption keys

Admin keys carry an encryption key, to which changes waiting for votes are
sealed (M5b):

- **Only the key sets its own.** `SetAdminRecipient`, and a genesis naming one,
  need the subject key's signature; `AddAdminKey` carries none. A checkpoint a
  device bootstraps from is taken on its signers' word.
- **It is derived from the admin key's seed** under its own label.
- **Nothing in the log is sealed to it.** It decides who can read a change
  before it counts, never whether it counts.

## Names

A node record's `Names` (set by `SetNodeNames`) are public DNS names for it
(M8):

- **A name points at a member, never at an address**, so it follows
  renumbering and rotation and goes with the member.
- **One form of a name:** lowercase ASCII, Unicode as xn--, checked in the TCB
  without IDNA tables, which the CLI applies before.
- **One member per name**, and none under `.juist`, a host-reserved domain
  (`local`, `localhost`, `arpa`, `onion`, `invalid`), or that is an address.
- **The log only says what may be answered.** A device decides whether it
  answers, and stops while stale or the member is out of reach.

## Published names

Roles `ingress`, `service` and `publish`, the network's `Domain`
(`SetDomain`) and a node's `Published` (`SetPublished`) publish members'
services through an ingress (M9):

- **An ingress holds nothing else:** never beside `admin` or `exit`, routing no
  subnet, so a compromised one vouches for nothing and carries only spliced
  connections from its overlay addresses.
- **A service member holds no other role and routes nothing**, and a holder of
  `publish` does not hold `ingress`, whose port 443 it would share.
- **A published name is one label under the domain, on one member**, or the
  domain itself, never also a name pointed at a member, rechecked whenever the
  domain moves. The domain is withdrawn only once nothing is published under
  it.
- **A holder of `publish` holds the label its name gives** as a published
  label; a name that gives none is refused the role, and anything changing a
  member's name checks it again (`checkNodeAdmissible`).
- **Withdrawing is no revocation**: it converges at gossip speed, and a
  partitioned ingress stops at the freshness TTL.
- **The log only says what may be published**; the operator decides what a
  device serves.

## Renamed members

`RenameNode` replaces a member's name alone:

- **No two members' names fold alike.** Admissions are numbered apart by the
  CLI alone, so a state may hold two such names, and neither is renamed to the
  other.
- **A rename is checked as an admission is** (`checkNodeAdmissible`).

## Disable records

A `Disable` record reveals a break-glass secret and ends the network (M12):

- **Its secret is its whole authority.** It carries no signature, which could
  only give it a second encoding, and is checked against the genesis
  commitments every checkpoint restates.
- **It counts wherever it hangs**: below the anchor, past the orphan budget or
  past a schema this build stops at. Gossip hands it to every peer lacking it,
  and a device hands it to every member before dropping the tunnels log sync
  runs through. Nothing follows it.
- **It is valid under every schema**, since a network that lost its admins
  cannot upgrade first.
- **It disables, it never recovers.** Every relaying member reads the secret,
  so a record granting authority could be reissued by any of them.
- **Nothing bounds how many are stored.** Once the secret is out, any holder
  of the group secret can have every device that still syncs store disable
  records hanging from any hash, and none is compacted away; the network has
  ended, so this costs disk and each resolution's time alone.

## Default routes

The default route is exempt from the overlay-overlap rule, so whoever consumes
route grants **must subtract the overlay space** (the ULA /48 and the overlay v4
ranges) from `AllowedIPs` and filter destinations, or an exit grant reopens
member-to-member interception. `types.ValidateRoute` states it; exit nodes
subtract in `conn.Internet`, and subnet routes carry no default route.

## Verification

- `trust/log/adversarial_test.go`: one test per attack, in an attacker's terms.
- `TestResolutionIsOrderIndependent`, `TestIncrementalDeliveryNeverRegresses`:
  the property tests of [06-verification.md](06-verification.md) §1, seeded so
  a failure replays.
- `models/log/Log.tla`, checked by TLC (`make models`): fork choice,
  orphans, the epoch floor and compaction in every order of delivery;
  `TestTheCodeFollowsTheModelsTraces` replays its traces against this
  package.
- Fuzz targets `FuzzDecodeAUM` (injectivity), `FuzzValidateAUM`,
  `FuzzChainValidate` (signs what it mutates; a rejected record changes nothing
  and no state it trusts falls below the epoch floor), `FuzzAdmissibleAlike`
  (a member set is admitted by records exactly where a whole state is).
  `make fuzz` is the smoke run, `make fuzz-long` the gate; neither runs on CI
  ([06-verification.md](06-verification.md) §2).
- `TestTCBDependencies` keeps the audit scope to the standard library plus two
  small modules, and the clock and filesystem out of the packages that decide
  validity.
- `make tcb` holds the core to its budget of 8 500 lines of code
  ([06-verification.md](06-verification.md) §6).
- A fork-choice test that needs one record to beat another on the hash
  redraws *both* sides each attempt; redrawing against a fixed target can fail
  far more often than the budget suggests.
