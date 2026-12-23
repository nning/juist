# 02 — Threat model

## Assets

1. **Membership truth** — who is in the network, with which keys and addresses.
2. **Admin authority** — the ability to add/remove members and change policy.
3. **Data-plane confidentiality/integrity** — traffic between members.
4. **Network metadata** — existence of the network, member IPs, traffic patterns.
5. **Availability** — members can reach each other; admins can manage.

## Adversaries in scope

| Adversary | Capability assumed | Primary defense |
|---|---|---|
| Network observer (on-path) | Read/inject/drop packets anywhere between members, break RSA and elliptic curves classically, or record packets for a quantum computer | WireGuard (Noise IKpsk2) carrying user traffic only under a confirmed pair key from ML-KEM-1024 and FrodoKEM-976 (M15, M35, M37); control traffic signed by ML-DSA-87, inside tunnels, or sealed under the epoch's key, which keeps outsiders out and no member (a hello's head and anchor are unsigned, residual weakness 14); enrollment SPAKE2 with ML-KEM-1024 (residual weaknesses 12, 13) |
| Malicious rendezvous infra | Controls public DHT nodes / STUN servers we query | Trust-free construction: DHT/STUN can delay discovery (DoS), never alter membership; announcements AEAD-encrypted, topics blinded |
| Evicted member | Was a member; retains all old keys and state | Signed revocation records + epoch bump (loses group secret → loses discovery) + WG peer removal + fail-closed freshness TTL |
| Stolen/lost device | Full key material of one member | Same as evicted member, after detection; per-device keys mean no shared secrets to rotate |
| Compromised admin, below quorum | One admin key (or few, < k) | k-of-n quorum for membership changes; attributable multi-signatures make the malicious signer identifiable in the log |
| Removed admin key that was a quorum | Admin keys that reached the quorum at some record, alone at quorum 1, and were removed since; they sign on any record they were admins at | A branch standing by keys a sibling's removes loses to it; where each removes keys the other stands by, a fork alarm that only keys neither removed clear (M34). On a device that holds the removal, no membership or authority is gained unless an admin redoes a lost removal on the removed key's branch; a device behind the removal can be captured for good, and availability is not defended (residual weakness 21) |
| Member holding an exit / route grant (M6) | Full plaintext view of everything routed through it, plus drop/redirect | Grant is a quorum-signed log record separate from membership and separately revocable; routes may never overlap this network's overlay space (another network's on the router's host: residual weakness 22); route state read only from the log, never from peer advertisements, which can only withhold a grant (an operator's consent); a subnet reaches clients without asking them, but never over what a client reaches by routes of its own inside it (which a hostile LAN can claim by numbering itself so, or by DHCP routes a client does not mark as pushed), and a grant of public space says so; once the network has an access policy (M14), only members it passes use one, enforced at the exit node or router |
| Log-transport attacker | Controls how AUMs reach some nodes | Hash chain prevents forgery/reorder; monotonic epochs prevent rollback; where records of both branches meet, a split view raises the fork alarm if they conflict or a revocation lost, and else names the loser; which branch a device behind a removal compacts onto is the transport's to decide (residual weakness 21) |
| Supply chain (our updates) | Compromise of release pipeline | Reproducible builds (M7; the app's APK in M40, after v1.0): a release CI built is signed once its packages equal a build of the release box's own, but CI's RPM is signed uncompared where that box has no rpmbuild, and CI's APKs always, on the provenance GitHub attests alone; CI's actions are pinned by tag, not by hash; each release's SHA256SUMS signed by the keys `packaging/release-signers` and `packaging/release-slhdsa.pem` name, and its APKs by the certificate `packaging/android-release.sha256` names; distro repositories (M40, after v1.0), juist's own meanwhile (residual weakness 25); update transparency (roadmap item, not v1) |

## Out of scope / consciously accepted

- **Full admin quorum compromised** — game over in any design; mitigated only by key
  custody practices (hardware-backed keys, geographic separation of admins).
- **Endpoint compromise of a valid member** — the VPN admits the device; host security
  is not our layer. Post-compromise security exists only *after* detection + revocation.
- **Global passive adversary / traffic analysis** — relays and DHT interactions leak
  timing, volume, and IP metadata. Full unobservability is a non-goal (see residual
  weaknesses).

## Residual weaknesses — fundamental, tunable, not removable

Bounded, not removable: anyone adopting juist accepts them. Other documents cite
them by number.

1. **Revocation is eventually-consistent.** A revoked device keeps access to any peer
   it can still reach until that peer learns of the revocation. Mitigation stack:
   monotonic epochs (no rollback), gossip anti-entropy with the log head on
   every gossip frame (convergence in O(log n) rounds), rekey-on-revoke (revoked node
   loses the discovery layer), and **fail-closed freshness leases**: admin devices —
   members the quorum grants the `admin` role — sign "my head was H at T" every hour;
   a node whose newest lease naming its own chain is older than the TTL (48 h default)
   keeps tunnels only to admin devices; a phone asleep across the TTL, saving
   power, keeps its peer set for up to ten minutes of awake time past it,
   since its timers stop in suspend. The TTL and the vouching threshold M
   (`juist admins vouchers`, one by default; a new network has no admin device, so
   freshness is unchecked until one is granted) are the knobs: max revocation latency =
   max survivable partition *without M admin devices in it*. A signer inside the
   partition vouches for what it holds, and a lying or revoked admin device can vouch
   for a head from before every removal, so with M = 1 freshness assumes every admin
   device is honest, and with M it takes M dishonest ones to defeat it
   ([11-enrollment-and-freshness-notes.md](11-enrollment-and-freshness-notes.md)).
   Freshness and a membership's expiry go by the device's own clock: one set
   back, as by whoever answers its unauthenticated time source, stays fresh
   on an old lease. Instantaneous global revocation in a partitioned P2P system is a
   CAP-style impossibility. (Same principle as Rivest 1998 and the Web PKI's move to
   ever-shorter cert lifetimes.)
2. **Admin-quorum custody is the crown jewel.** Lose k-of-n admin keys → the network
   can never be changed again **by design**; that is the security property (Tailscale
   documents the same for tailnet lock). A pre-committed break-glass secret then only
   ends it for good (M12): it disables, it never recovers, so a stolen secret costs
   availability and never custody. Compromise of a full quorum is game over — true of
   every design, centralized or not.
3. **Split-view window under a malicious quorum.** A colluding quorum can briefly show
   divergent logs to disjoint node sets. Fork detection exposes this after the
   fact, once one device holds records of both branches (the fork alarm); the
   heads named in hellos and leases are compared nowhere, so sets of devices
   that never exchange records, as a policy may keep them, do not learn it.
   Nothing prevents it in real time short of global consensus. Against sub-quorum attackers the hash chain prevents split views,
   except the one compaction leaves (weakness 14) and a removed quorum
   key's (weakness 21).
4. **Cold-start availability.** First contact requires the public DHT or one reachable
   member. A network that is 100 % hard-NAT with zero relay-capable members cannot
   form, unless it chooses Tailscale's public DERP servers (`juist network
   derp`). DHT eclipse/Sybil
   attacks can *delay* cold start; they can never corrupt membership. On a LAN a
   device removed within the keyring's window can slow discovery with fresh
   beacon answers, each costing an open and a signature check; replays are
   dropped. Mitigation:
   cache last-known endpoints, advertise "relay-capable" as a first-class role, warn
   when none exists.
5. **Metadata leakage.** Public DHT storage nodes observe that some IP stored an opaque
   record; member relays observe timing/volume between member IPs; LAN observers see
   blinded-but-present mDNS announcements. A beacon's label is one per
   network for a whole epoch, so observers on several LANs recognise the
   network, and a device by its keyring's set of labels, wherever they see
   it again, until the next membership or key change. Full unobservability requires Tor-class
   machinery — out of scope. Two consequences of the rendezvous design are worth
   naming, since neither is removable at this layer. Running the DHT at all tells a
   passive observer that this host speaks the BitTorrent DHT, which is the
   internet-scale twin of the mDNS leak above — `juistd --no-dht` is the answer for a
   deployment that would rather not, at the cost of off-LAN cold start. And the
   DHT **links members' addresses**: an item's address is one member's for an
   hour, and the storage nodes closest to it, among which anyone can place
   nodes of their own, see the address that puts it and every address that
   asks for it, and so learn that these are in one network, though not which
   network or who. A member is asked after while it is unheard, while its
   tunnel does not answer (every 30 s at first, backing off to an hour), and
   by a stale node, so what a storage node gathers is cold starts, moves and
   broken paths, never a mesh that works. The member relays are asked first,
   as members they learn nothing new from it, and the DHT only by a device
   that reaches no member, is stale, or holds the lowest identity among
   those it reaches: what it finds, gossip hands the others, so a storage
   node links the members sought to one address of a group, not to each.
   Asking after every missing peer at
   once would add a count, so a round looks for four members at most,
   shuffled, each under up to four epochs and two hours, and one brought
   forward follows 15 s after the last. Whoever sees a query on its way can fetch the item for the rest
   of the hour, and learns from it what a storage node does, less the
   address that put it. Without an item's address the DHT tells a stranger
   nothing: it keeps no index to ask. An item shows neither the epoch it is
   sealed under nor its author's length
   ([10-connectivity-notes.md](10-connectivity-notes.md)). Public STUN servers (Google's and
   Cloudflare's by default, `juistd --stun`/`--no-stun`) see every node's public
   address and how often it asks, which is what lets two nodes behind NAT find a
   direct path without a relay member. An invite whose link does not reach
   meets the same way: both ends leave a sealed item at a key derived from the
   link's secret, so a storage node learns that two addresses met through one
   opaque key within minutes of each other — who invited whom, to what, stays
   inside the seal. `juist invite --no-dht` and `juistd --no-dht` keep invites off
   the DHT; without a juistd, `juist join` always asks the public DHT and the
   default STUN servers, and `juist invite` asks those servers unless given
   `--no-dht`. Tailscale's public DERP servers, where a network chooses them,
   see more than either: every device's public address, since each measures
   their regions by STUN; the node key of every device homed there, as all
   are in a network without a member relay, and of every one that meets a
   peer there; which keys talk to which, since pairs that go direct still
   meet at a home there to find and recheck their path; and how much they
   exchange, for as long as a pair has no other path. They admit anyone, not the log's members alone: whoever knows a
   member's key and home, a removed device among them, can send it frames
   there, which the member drops unread, as from any unknown key. A relay on
   443 is verified by WebPKI, not by the hash its
   announcement pins: a certificate any CA the device trusts issued for the
   name, forged or a company's that intercepts TLS, puts its holder in the
   relay's position, which is the one above, though a member cannot take
   another relay's name: members ask the server at the name whose it is. A
   device on HTTPS alone asks the relays for the announcements it lacks, so
   they learn which members it looks for, and it puts every packet through
   them. A walled device, one that reaches some relays by TCP alone (M22),
   does so without `--https-only` too, and meets at its own home every
   member homed at a relay it does not reach: that one relay sees the timing
   and volume of those pairs and can stop all of them, where they were spread over the peers' homes, and as
   every member homed at a relay without a name keeps a connection to it
   while the device is walled, it sees which of those run then. A relay is given no right over another, and sees
   node keys and WireGuard ciphertext alone, as before.
6. **Enrollment bottoms out at admin-device security.** One-guess PAKE invites and
   full-entropy QR tokens shrink but cannot eliminate the window in which a mis-issued
   invite or a compromised admin device admits an attacker. With `juist invite
   --yes` the inviting device's juistd, not the admin comparing words, chooses
   which device is admitted. An attacker can spend an invite it cannot use:
   a connection cut after the guest's confirmation closes the invite, and a
   host on either end's LAN can take the meeting at a private address the
   other end offers. Each costs one invite or meeting and admits nothing.
7. **Exit nodes concentrate trust in one member (M6).** Traffic leaving the
   overlay through an exit node is plaintext on that member's host — a deliberate MITM
   position for everything routed through it, exactly as with Tailscale or any
   commercial VPN. Two P2P-specific sharpenings: *withdrawing* the grant is
   eventually-consistent (weakness 1 applies to the role itself, bounded by the
   freshness TTL), and no single admin can revoke it unilaterally — it takes a quorum,
   so "turn that exit node off right now" is not an available operation. Bounded by:
   the role is separate from membership and separately revocable; advertised routes may
   never overlap the overlay space, so an exit node cannot intercept member-to-member
   traffic; an exit node carries public addresses alone, so it reaches neither its
   own LAN nor a client's; and a client uses one only when its owner chooses it
   and its operator agreed to serve. Without an access policy (M14) the grant is
   network-wide: every member may use every exit node, so the quorum that grants
   the role decides for all members at once; a policy scopes it, enforced by the
   exit node itself, which takes a flow to the host's own addresses as one to
   the node, not to the internet. An address the host holds on a loopback
   device, as an anycast or failover address, is not among those: the node
   judges it as the internet, so a member the policy passes the internet
   through the node can open the host's services there, on the grant's
   ports (the kernel's delivery read, not run). The exit node answers its
   clients' DNS too, and so sees their lookups as it sees their traffic; it
   answers as its host resolves, names of its own LAN and its split-DNS
   zones included, which its clients so learn though no packet of theirs
   reaches that LAN, and without a policy any member may ask it; where
   systemd-resolved runs, names in the LAN's own domain are still asked of the
   LAN, and a hostile DHCP server can claim a wide one, `com` say, as its own domain. While no
   mesh runs, as on a device the network removed, the host's own resolvers answer,
   though its traffic stays refused. A clean stop of the client's juistd lets
   its traffic out directly until it runs again, and nothing holds it before
   juistd first starts at boot. Answers to connections
   that came in from the internet leave directly, from the address they were
   sent to, which the one who connected knows already. So a program on the
   host can talk around the exit node with a party it tells its address, where
   the host's firewall lets that party's packets in first, and so can a socket
   bound to the host's own address with a sender who forges the first packet
   from where it will send; a client that must
   send nothing outside the tunnel, not even answers, chooses the exit node
   with `--isolate`.
8. **A real device puts the overlay addresses on the host, where the LAN could
   reach them.** Linux and FreeBSD deliver to an address on `juist0` by *any*
   interface (the weak host model), and both default-deny gates sit downstream
   of WireGuard decryption. juistd therefore drops what comes for this node's
   overlay addresses by another device than its tunnel or loopback, and what
   comes from a peer's overlay address by a device that is no juist device:
   on Linux in an nftables table of its own (`juistNin`, prerouting at raw
   priority), on FreeBSD in a pf anchor of its own (`juist/juistN_in`), pf run
   for it where it was off (M24), and on macOS in a pf anchor as well (M29). Tailscale drops only the second. What this
   costs: a container or VM on a bridge of the host no longer reaches the
   host's own overlay address, and a LAN host no longer reaches a subnet
   router's. What remains: on FreeBSD, where the host loads pf rules of its
   own that do not call juist's anchors first, or on macOS rules that leave
   out Apple's anchors, the guard cannot load; the
   device runs without it, as refusing would cost every member's tunnel, and
   `juist health` says so. On Linux, where nftables refuses a change to
   the guard, the peers are installed all the same, a new one's address not
   yet in it, and `juist health` names a data-plane error, not the guard.
   The package's installer, not the
   daemon, does touch the host firewall once, in the other direction: where
   firewalld or ufw runs it lets everything in on `juist0`, as Tailscale's own
   rules do for `tailscale0`, because a host firewall that drops the overlay
   silently breaks gossip — and with it removals. So without an access policy
   (M14) **every member can reach every port the host listens on through the
   tunnel**; with one, what it passes; the host firewall still guards every
   other interface, and
   `/usr/lib/juist/firewall.sh revoke` takes the rule back.
9. **A host's networks share the host (M5, M24).** A host in several networks
   runs one juistd per network, each as a user of its own (`juist`, then
   `juist1` to `juist9`), in a home only that user reads. An attacker who
   takes over one of them, through a parser bug a member of that network
   reaches, reads no other instance's device keys and may only read the
   others' status, as any local user may: no member's name or identity.
   What remains is what the network capability gives every instance: it can
   route what the host sends to another network's overlay addresses into its
   own device, as overlay space may overlap, and read what the host sends
   there; not what members send each other, and no key. On Linux the
   capability reaches the other instances' devices and tables too: it can
   mirror a device with `tc` and delete a guard, and so read what that
   network's members and this host exchange. Its answer to the
   others' reads of its status, up to 256 MiB, costs each reader (every
   higher instance's juistd every 5 s, the tray, `juist status`) some 20
   times that in memory, so it can have the OOM killer end them. On
   FreeBSD the daemon has no such capability, but its helper routes into
   its device, and gives it as addresses, what the daemon asks, the host's
   own addresses and gateways excepted, so the same holds. Bounded by: the
   attacker is still this device in its own network alone, which that
   network's quorum removes it from. Without
   taking anything over, a lower instance's network takes two things from a
   higher one by number alone: a subnet it grants over the higher's IPv4
   leaves that network IPv6 alone on the host, as overlapping ranges do (no
   subnet takes another instance's ULA, but on macOS one inside it takes
   what the longest prefix gives it: the other network's addresses not yet
   routed as /128, or one member's /128 added first, either way round; pf's
   guard drops the replies, 13-multi-network-notes.md); and taking the
   higher's name, it takes its names domain there and answers the host's
   lookups under it.
   Bounded by: the higher instance resolves none of its names then, and
   says why in `juist health`. On Linux, where two of the host's networks
   each chose an exit node, the lower instance's carries the host's internet
   traffic and the higher's none, which its status says. Once, on the upgrade to M24, root moves each instance's home out of the default's, a
   directory the `juist` user held, and gives on only what was that user's;
   a taken-over default daemon holding a directory of it open could still
   swap a name for a hard link to another's file while that runs, on
   FreeBSD, where any user may make one (Linux's `fs.protected_hardlinks`
   forbids it).
10. **Admin devices see what waits for the admins (M5b).** A change waiting
   for votes is sealed to the admin keys, but the juistd of every admin device
   that carries it sees its outside: which admin key handed it on and which
   proposed it, the record it builds on, when it was handed on and when it
   expires, how large it is, and which devices it is about; size and devices
   narrow which kind of change it is. Its ID hashes the record with a salt
   sealed beside it, which the key handing it on derives from its seed, so
   trying a candidate record against the ID tells nothing
   (`models/waiting.pv`'s weak secret), and a key's copies of one change
   share their ID, showing they are one. A copy a build before M33 sealed
   names its record by its hash alone: one whose record carries no epoch
   record, as removing an admin key or setting the quorum, the vouchers or a
   holder's votes, can be told by trying each candidate, and an admin key on
   such a build lists no change a newer one sealed. A compromised
   admin device can tell a device that its removal waits. A compromised admin
   key can put changes in front of the other admins, within the bounds of 16
   changes and 8 MiB per signing key; a device holds 64 changes and 32 MiB
   in all and refuses what comes past them, so four such keys fill the room
   for every admin. Whoever holds an epoch key and hands an admin device's
   announcement on as its own learns from the size of the sealed answer
   that changes wait there. None of these makes a change
   count: that still takes the quorum's signatures, each given where its
   admin was shown the change from their own log.
11. **An access policy scopes traffic, not what members know (M14).** Every
   member keeps the whole log, the policy in it: which members exist, their
   names, keys, overlay addresses and roles, and who may open what on whom.
   A member with a tunnel to another learns, by asking, the version and
   platform of the juist it runs (M38): an attacker inside learns which
   members run an older build. A member may name any for itself, and
   nothing acts on what one says.
   What a member does not learn of one the policy keeps apart from it is its
   underlay addresses, sealed for its peers under a pair key that mixes in
   the pair's preshared key once it has one (M15); mDNS still shows the LAN a
   beacon's source address. The address key under the wraps stays the same
   for an epoch and peer set, so a member, or a device removed within the
   seeds kept, that breaks X25519 (classically or with a quantum computer)
   and recorded a wrap from before a peer's pair key, or one for a peer that
   never gets one, opens what is sealed under it later too.
   Relays and vouchers peer every member, so each learns every member's
   addresses, as a relay already sees its clients' from DERP; in a network
   with neither, every two members keep a tunnel for log sync, and so learn
   each other's addresses. A policy change is eventually consistent as a
   role is (weakness 1): a member that has not heard of a narrowing still
   passes what it passed, until its view is stale past the TTL, when it
   keeps its vouchers for juist's own traffic alone. A narrowing stops what
   may be opened next at once; a connection the receiving member itself
   opened before goes on until it ends, and a peer set the data plane
   refuses leaves the one before it in place, as with a removal. Each member
   enforces what it receives: a member that ignores its own policy reaches
   nothing the receiver does not pass, and a member that ignores the
   receiving side lets in what it chooses, its own risk. Past the target
   scale, address keys beyond a frame's 2 MiB travel from their owners
   alone.
12. **A tunnel carries user traffic only once its pair has a key (M15, M35).**
   Where X25519 is broken — classically by spending enough on a key, or with
   a quantum computer — WireGuard's static handshake authenticates and hides
   nothing on its own, and a tunnel is only as strong as its preshared key.
   A pair's first preshared key comes from the group secret, which every
   member of that epoch and any device removed within the last 64 epochs
   (`pairkey.SeedDepth`) holds: on the group key a tunnel carries juist's own
   traffic alone, which signs and seals itself, and no user traffic, exit
   route, subnet route or public name override, enforced by each end in both
   directions. Moving onto a confirmed pair key resets the WireGuard peer so
   no session made on the group key carries user traffic, and falling back
   off a pair key resets the peer as well, dropping any staged user packets.
   A later fragment carries no port to judge it by and leaves towards any
   peer, so the rest of a datagram above the path's MTU sent towards a peer
   on the group key leaves on it though its first fragment does not.
   A pair's own key is held by the two alone. In a network past the
   cut-over (schema 28) the leader seals to the follower's recipient key
   (MLKEM1024-P384) and draws for the generation an ML-KEM-1024 and a
   FrodoKEM-976-SHAKE key, which the follower encapsulates to and the leader
   forgets once it has the answer; the preshared key takes all three
   secrets, so it holds while either KEM does, against an attacker who
   records, or who breaks one KEM but forges no signature during the
   exchange (`models/pairkey-kems-mlkem.pv`,
   `models/pairkey-kems-frodo.pv`), and a device stolen later opens no
   generation it no longer holds (`models/pairkey-kems-fs.pv`). FrodoKEM is
   juist's own implementation, checked against the reference's known
   answers. An offer takes about
   26 KiB and an answer 24 KiB, sent while a generation is pending. Below
   the cut-over the follower encapsulates to an ML-KEM-768 key the leader
   draws, with the same forward secrecy (`models/pairkey-fs.pv`) and no
   second KEM. What
   it no longer holds is deleted, not wiped: memory is left to the garbage
   collector, and an older `pairs.secret` or `epochs.secret` is unlinked
   by the rename that replaces it, so a thief who reads freed blocks, a
   snapshot, a backup or swap may find a generation or epoch secret since
   dropped. A device stolen later also opens every epoch secret sealed to
   the keys it still holds, in its log or recorded off the wire, until
   `juist rotate` replaces them, and the seeds of the last 64 epochs' group
   keys stay in `pairs.secret`, which no rotation clears. A store holds the
   pair key in use and the one before, and while a generation is being
   agreed that one besides, and a generation starts when the pair's epoch
   rises, or when the follower says it holds none, which a member replaying
   the follower's message from before the first key makes the leader do once
   a pace; so a thief who also breaks X25519 reads what the pair sent since
   the change to the members before last.
   A pair one of whose builds is older than schema 26 keeps the older
   exchange, in which the follower encapsulates to the leader's own key and
   a device stolen later opens every generation recorded
   (`models/pairkey-fs-older.pv`); once both announce schema 26 the leader
   starts a generation anew. A member in the path of the pair's log sync
   that withholds each one's newer announcement from the other keeps them
   on the older exchange as long; a network raised to schema 26 makes no
   generation without the drawn key, and one past the cut-over none without
   FrodoKEM: its leaders start a generation anew, and a follower refuses an
   offer of an exchange below it. A leader restarted between its offer
   and the answer has lost the drawn key, never kept, and starts the
   generation again, the pair staying on the key it had. A pair moving from
   one confirmed pair key to another keeps its running WireGuard session
   until the next handshake: two minutes where it sends, three at most where
   it only receives. A member whose announcement says it sets no preshared
   keys, an older build or one behind the upgrade, is kept to juist's own
   traffic as well. A pairs file restored from an older copy can
   leave its device on a key its peer has moved past, cutting that tunnel
   until the file is removed and the device starts a store of its own; so
   can a member handing a device that holds no newer announcement of the
   peer an older one, naming a store the peer has since replaced.

13. **What still rests on RSA or elliptic curves, or on lattices alone.**
   Every record, announcement, address key, lease, waiting change, pair-key
   and catch-up message and admission is signed by ML-DSA-87 in a network
   past the cut-over (schema 28) and by ML-DSA-44 below it, and verified by
   the key its log names; past the cut-over an ML-DSA-44 signature is
   refused, and from schema 27 a lease, a catch-up, a pair-key message and a
   waiting change carry both, so that a device on either side checks its
   own. A log, genesis or checkpoint below schema 25 is not read. ML-DSA
   signs a labelled SHA-256 digest of the canonical encoding,
   deterministically, so that one key signing one record twice makes one
   record. ML-DSA and ML-KEM rest on module lattices: no second signature
   scheme stands beside ML-DSA-87, so whoever breaks it forges records; the
   group secret and what is sealed to a recipient key take ML-KEM-1024 with
   P-384, which a quantum computer breaks, and the pair key alone takes a
   KEM of another foundation (weakness 12). Whoever breaks RSA or elliptic
   curves classically, or with a quantum computer, still reaches what rests
   on them:
   - **Release, package and app signing.** A release's `SHA256SUMS` is signed
     by `ssh-ed25519` and by SLH-DSA-SHA2-256s (`SHA256SUMS.slhdsa`), which
     rests on SHA-2 alone; `install.sh` on a Mac and the package host's import
     into its stable repository refuse a release whose SLH-DSA signature is
     missing or fails, and the import one with a file `SHA256SUMS` does not
     list. `install.sh` is a file of the release, which `SHA256SUMS` lists;
     the import serves that one, and a release without it leaves the one
     before. A genuine older release replayed under a newer tag is taken:
     its packages keep their versions, which clients do not downgrade, and
     it may bring back its older `install.sh`. What `release-ci` signs
     uncompared, the APKs and the RPM where the release box has no
     rpmbuild, rests on GitHub's provenance, signed with ECDSA. Not covered:
     `https://juist.nning.io/install`, the address the handbook gives,
     redirects to the host from a server the website builds from the public
     repository's `main` unchecked, so that whoever controls that repository
     sends `curl | sh` elsewhere; and the HTTPS the host serves `install.sh`
     over, so that whoever forges a WebPKI certificate for it serves a
     script that checks nothing; the apt, dnf and pkg repositories' index signatures
     (weakness 25), which every Linux and FreeBSD install and update trusts; and the Android APK's RSA/ECDSA certificate
     (`packaging/android-release.sha256`). Breaking any of those forges an
     update on that channel.
   - **Enrollment's SPAKE2 over edwards25519.** Enrollment runs ML-KEM-1024
     inside SPAKE2 (protocol version 4), with no second KEM, so a passive
     recording of a join opens to nobody who does not break ML-KEM-1024, and
     its four confirmation words cover every key of the new device, both
     ML-DSA keys and its recipient key included. An active attacker who breaks SPAKE2's ephemeral
     edwards25519 key during an invite opens the exchange in flight and
     substitutes its own ML-KEM key; only comparing the four words out of
     band catches it, and `juist invite --yes` compares none (weakness 6).
   - **Relays, ACME and public WebPKI.** A relay's TLS certificate, a host's
     proof to its relay, and the ACME account keys of a named relay or a
     terminator use ECDSA, and WebPKI CAs sign with RSA or ECDSA. A relay is
     trusted for liveness and metadata alone: juist's own TLS ends require
     TLS 1.3 with X25519MLKEM768 (the embedded Tailscale DERP client takes
     what a relay offers, and an honest relay offers X25519MLKEM768 alone),
     and whoever ends TLS as a relay sees only WireGuard ciphertext under
     pair keys or self-sealed control traffic. Breaking a terminator's ACME
     account key or WebPKI for a published name intercepts outside clients'
     HTTPS to that name, as any rogue CA does.
   - **Hints, disco and the DHT's records.** Hints — copies of announcements
     in the DHT, a relay's rendezvous and LAN multicast, sealed under the
     epoch's key — are signed by Ed25519 alone: a member, or a device removed
     within the last four epochs, that breaks a member's Ed25519 key points
     dials to that member elsewhere (its addresses, gossip port and home
     relay) and, where no announcement of that member is held or no tunnel
     answers, names its disco key too, since a restarted member's new disco
     key arrives by hints until its tunnel comes up. The gossip port a hint
     names is the port this device may open to that member under a restricted
     access policy, while stale, or while unpaired. A hint naming another
     disco key has its member probed at once, two missed probes in a row
     finding it down; it changes no answering tunnel's disco key, nor an
     announcement's relay, epoch or pair store, makes no member rest, adds no
     relay, relay name, route or consent, and yields any shared disco key to
     an announcement. At the cut-over a member keeps the relay its last
     announcement verified by ML-DSA-44 named, until its next one or until
     this device's juistd or its mesh restarts. A device known by a hint alone exchanges
     no pair key and routes nothing: without a held pair key it carries juist's own
     traffic alone on this device's newest group key, and with a confirmed
     pair key already held for the member's store it carries direct overlay
     traffic under that pair key. Disco encrypts and authenticates path
     probes with X25519 (`DiscoKey`), so breaking a disco key lets an
     on-path or LAN/relay attacker spoof or read path probes and steer path
     selection, never decrypt or inject WireGuard packets. Mutable DHT
     records (BEP 44) are signed with Ed25519 derived from the epoch or
     invite secret, so breaking that key lets an attacker overwrite a DHT
     slot and delay discovery, while the sealed payload inside is still
     checked after retrieval. A catch-up answer from a device the asker's
     log does not name yet hands over only records the asker verifies by
     ML-DSA.
14. **A member can have devices compact early (M19).** juistd compacts its log
   to the checkpoint before the newest once every live member has been heard
   with a head past the newest, or one has compacted that far, and a hello's
   head and anchor are not signed: a member, or a device removed within the
   keyring's window, that lies about the others makes devices drop what lies
   below that checkpoint before a member behind has it. That member catches
   up from the chain each compaction keeps, and one further behind is invited
   again, or, where the part dropped moved no group secret, added or
   strengthened an admin key or lowered the quorum, runs `juist reset` and
   joins as a new device. A change made below two checkpoints in a row, as a removal of the
   liar from an admin device that slept through them, is refused where
   devices compacted, and where they did not it loses to the checkpoints and
   is named to be redone. One that withdraws authority the chain past it
   stood on, removing an admin key that signed there or raising the quorum
   past those records' votes, still wins where devices did not compact: the
   two sides hold different members, and neither alarms. A lying member that has devices on
   both sides of a long partition compact on their own side splits them for
   good, each refusing the other's records. A removed admin key that was a
   quorum needs no partition for it: it signs both checkpoints itself and
   governs the side it splits off (weakness 21). No record is ever accepted
   on that word.

15. **Strangers can still crowd a member out of a relay (audit 2026-10-19).**
   A relay holds the connections nothing admitted yet by site (an IPv4 /24,
   an IPv6 /48), group (an IPv4 address, an IPv6 /56) and host, and a
   newcomer past a bound closes the oldest of the largest. Who churns
   connections faster than a member's TLS and DERP handshake completes still
   pushes the member out where it shares the member's group, holds about
   256/m groups of the member's site while the member's group holds m, or
   holds as many sites as the 1024 in all (for IPv6 one /38). Behind NAT64
   every IPv4 client is one host. A rendezvous stream whose peer's address
   has been quiet for three keepalives, at any time in the session, follows
   the first other source, a stranger's on the path among them. A walled
   device's pairs with members homed where it does not reach run through
   its home, so such a member crowded out there is cut off from it, though
   it reaches the member's own home. An invite's guests waiting at a relay
   are refused, not evicted, past 4 a source and 64 in all, and members can
   spend the 64 answers a second its rendezvous gives them all.

16. **Strangers can delay a member's log sync that waits on a round trip
   (refactoring 2026-10-19).** A node holds eight connections that have
   said nothing yet, past which it closes the oldest of the host holding
   the most in the group (an IPv6 /56) and site (an IPv4 /24, an IPv6 /48)
   holding the most; who opens about eight a round trip from seven sites,
   from fewer against several silent members of one site (a household, a
   CGNAT pool), or four from the member's own host, still closes a member's
   before it authenticates where that takes a round trip, as a catch-up
   does. A member whose hello comes at once is rarely held up. A member, or
   a device removed within the keyring's window where log sync listens on
   the underlay, is off these bounds once a frame of its opens: it can hold
   all 16 inbound sessions, 20 s each, and a newcomer is refused.
17. **Members are on one link for discovery (M25).** A member's UDP to a
   multicast group, mDNS, SSDP and LLMNR among it, its IPv4 UDP broadcasts, and its pings to an IPv6
   group, reach every other member's host, as a LAN neighbour's would:
   it can answer for any name or service those protocols ask about, as a
   printer or a media server, and a host that trusts a discovered service
   trusts the member. Each datagram carries its sender's own address, so
   the answer names who gave it; nothing but the sender's own address
   passes, at most 100 datagrams a second from each after a burst of 200. Under an access
   policy only what a `pass multicast` rule passes crosses, with the
   unicast answers to it for ten seconds. On Linux, echo replies to a
   member's link-local address on its device go untracked, since conntrack
   takes an answer to a group ping for invalid and firewalld drops those.
   Where multicast is enabled, Linux copies this host's UDP broadcasts and
   automatically copied or selected IPv4 groups from
   local output into the tunnel, rewriting only the marked copy's source
   to its overlay address; the original stays on the LAN. Copies fit 1280
   bytes and are unfragmented. Subnet broadcasts arrive as limited broadcast;
   DHCP broadcasts never cross. NetBIOS uses the ordinary broadcast path.
   Forwarded LAN traffic is not copied, and addresses inside a discovery message are not translated.
   Bypass-marked sockets, including juist's own mDNS beacons, stay on the underlay.
   Automatic or explicitly selected IPv4 groups get a local unicast copy too, for sockets such as
   Java's which joined only the LAN. This needs the sender's ordinary
   unicast permission on that UDP port as well; the source is unchanged,
   native multicast delivery remains, and fragments get no such copy.

18. **Host-wide discovery leaves the LAN.** With copying enabled, discovery
   broadcasts and automatically copied IPv4 groups from every program on a
   Linux host reach permitted members, even if the user never selected that
   program. They may disclose device names, service identifiers and other
   details programs intended for their local LAN. Without a policy this is
   enabled by default for the network; a policy defaults to no discovery
   and enables it only where `pass multicast` permits it. The local
   `--multicast=false` switch disables it even where policy permits it.
   Group lists and packet/rate bounds do not make permitted discovery
   messages private from the members that receive them.
19. **An IPv4 address binds to a key only as freshly as the receiver's log
    (schema 25).** A renumbering's old address, once retired, may be given to
    another member, and an old range may be covered by a subnet route. A
    device that has not applied that record still sends the address's
    traffic to the former holder, which can read it and answer as the new
    holder, over IPv4: until the old address's deadline by that device's
    clock where it knew of the move; else until its freshness lease runs out
    (48 h) where the network has vouchers. With none, as in a network of
    phones, or where the former holder is itself a voucher, which a stale
    device keeps its tunnel to, until that device next syncs; longer still
    where an admin device keeps it stale (weakness 1).
    Devices that applied the record drop the address from the former holder
    at once; IPv6 addresses derive from the identity and are never given
    again. The log is time-free, so a quorum whose clock runs ahead, or one
    admin at quorum 1, can take an old address before its deadline; the CLI
    refuses that by its own clock, and an approval says what a record takes.
    Mitigation: take an old address once `juist health` names no device
    to wait for; it names only devices this one syncs with, so under a
    policy that keeps members apart "all heard from" says nothing of the
    others. A device counts only by a hello the tunnel delivers from its
    own IPv6 address since juistd started, so on a device that syncs
    without a tunnel none ever does.
20. **A fork alarm clears only by what the chain holds (M33).** A rollback
    clears by `juist rotate group-secret`, keys removing each other by the
    lost removal redone with keys neither removed (weakness 21 where none
    is left), a revocation the head cannot take by the changes
    that let it take it and then it. Two changes made at once that
    disagree, as rotating a device's keys beside its removal, clear only
    once the chain has held the lost one in effect at some point, and no
    record says that an alarm was seen and the chain's side chosen. Where
    that takes an admission, as readmitting the device with its new keys,
    nothing the CLI signs clears it, since it admits nothing under an
    alarm: every device that holds both records refuses membership for
    good. Two raises of the quorum made at once, or a raise beside a
    removal of one of its signers, can end the same way.
21. **A removed admin key that was a quorum can stop the network, and
    capture a device that is behind (M34).**
    A key removed at quorum 1, or k removed keys that were a quorum
    together, still signs records the log verifies on any record below its
    removal, until devices compact past that (two checkpoints: the CLI
    drafts one every 256 records, the log itself spaces none); a member, or
    a device removed within the keyring's window, hands them on, and an
    alarm holds compaction off. On a device that holds its removal it gains
    no membership or authority by itself, but:
    (a) a branch of its own that removes the key that removed it raises a
    fork alarm on every device holding it, as two admins removing each
    other at once do. Only admin keys that neither branch removes clear it,
    by redoing the lost removals on the chain the log shows, and that chain
    may be the removed key's own: a redo there adopts it, the key's
    changes on it included. So an admin redoes a lost removal under an
    alarm only after `juist log` shows the chain is signed by keys still
    trusted; `juist log` says so, and `juist health` shows the alarm alone.
    With no such key left, as at two admin
    keys, or at quorum 2 where the keys neither branch removes fall short
    of it, nothing clears the alarm, and every device refuses membership
    for good. A change signed on the ruled-out branch by a key the removed
    key added there also raises it, and a removal so signed waits to be
    redone, holding compaction off; a key whose own removal lost and who
    redoes it raises it too.
    (b) A log resolves 64 branches off its chain. The key can sign that
    many below its removal, each ruled out and silent; a device holding
    them refuses every batch that would add a fork, so two honest changes
    made at once reach each device by arrival order alone, a removal among
    them, with no alarm, and devices holding different 64 take nothing from
    each other.
    (c) A device that has not heard of the removal, asleep or off since
    before it, takes two checkpoints the key signs on a record it was still
    the quorum at, and compacts onto the first by one hello naming it as
    the sender's anchor, which is unsigned (weakness 14). From then on it
    refuses the removal and every record of the honest chain, which no
    longer descend from its anchor, without an alarm: the key stays its
    quorum for good, admits devices and names admin devices it trusts, whose
    leases keep it fresh past weakness 1's TTL.
    (d) A hand-built record that takes votes from a holder and asks fewer
    of its keys in one counts as no withdrawal, so a branch that holder
    signs beside it is not ruled out and can win by its hash, the record
    named as lost, with no alarm. The CLI writes no such record.
    Mitigation: give no key the quorum alone where a holder
    may turn (quorum 2 or more needs as many removed keys); a network
    stopped so is created anew, and a device captured so, whose `juist log`
    shows checkpoints the removed key signed, runs `juist reset` and is
    invited again.
22. **A subnet router in two networks can forward one into the other
    (Linux).** A route may not overlap its own network's overlay, but it
    may be another network's /48, a /64 in it, or a private IPv4 range
    that network renumbered to.
    Where a quorum grants such a route to a host that is a member of that
    other network too and routes subnets, the host serves it with nothing
    said, and nothing juist installs keeps what one juist device brings
    from leaving by another: the granting network's members can reach the
    other's as that host, from its address there and with its access. The
    other network's quorum agreed to nothing. That juistd serves the route
    was run; the kernel's forwarding and masquerading between the two
    devices is read, not run. Bounded by: the host's operator agreed to
    route (`juist subnet serve`, one consent for every route granted), and
    the other network's access policy, where it has one, passes that host's
    address no more than it passes the host. Mitigation: on a host in two
    networks, read `juist subnet` before agreeing to route and after every
    grant; the other network removes a host that forwards into it.
23. **A network's domain is taken on every member's host by the quorum's
    word.** `juist network domain` takes any host name, with no proof that
    the network holds it, and a published name may lie outside it: every
    member's host then asks juistd for that domain, DNSSEC off for it, and
    is answered with a member's address for a name published there. So the
    quorum decides where such names lead on every member's host, and on a
    host in two networks either quorum can take the other's domain, since
    only the networks' own names domains yield to each other (weakness 9).
    Bounded by: the approval says what the record makes every member
    resolve; a name's TLS certificate is still its holder's alone to get.
    Mitigation: a quorum of 2 or more, and reading the approval.
24. **Published names face strangers.** An ingress passes strangers'
    connections, by the name they ask for and unread, to the device that
    serves it, whose terminator gives ingresses half its connections at
    most. Strangers that fill that half, which an ingress bounds by source
    and site alone, shut out every other outside client of every
    name that device serves: a newcomer is refused, none evicted. Members,
    who reach the device directly, keep the other half.
25. **A package repository is trusted on first use.** The apt, dnf and
    pkg repositories sign their indexes with keys of their own, not the
    release key, which a host fetches from the repository over TLS when it
    adds it, as it fetches `install.sh`: whoever holds the repository or
    its name serves what they choose, and neither the signed SHA256SUMS
    nor the reproducible builds are consulted. `install.sh` checks the
    release key on macOS alone. Mitigation: download
    the release's package, verify SHA256SUMS against
    `packaging/release-signers`, and install the file.

## Security design rules derived from the above

- No component outside the member set is ever trusted for *integrity* of membership —
  only, at worst, for *liveness* of discovery.
- Every record that changes the network's state is signed and chained. What else
  carries state, announcements, address keys, leases, waiting changes and pair-key
  messages, is signed, not chained; gossip frames, unsigned, and leases name the
  log head.
- Freshness is enforced by the *acceptor* (fail closed), never assumed from the sender.
- juistd forwards a name only where the host's systemd-resolved would send it, else
  refuses it (without resolved, to the resolvers resolv.conf names), and refuses one resolved would ask over DNS over TLS only where the
  plaintext would cross the device's own local network (its resolver, no exit node
  in use), not for members, whose queries leave at the exit node's site.
- On a phone, juistd's resolver (M23) answers the phone's own packets alone,
  taken before the engine, never a member's, and the reverse names of the
  network's addresses itself, as every resolver of juistd's that the host
  asks alone does; it asks the network beneath the
  VPN what it does not answer as Android would, over unauthenticated TLS where
  Android's automatic Private DNS found the resolvers answering it and in plain
  text otherwise, and leaves the phone's DNS alone where Private DNS names a
  host, which then sees every lookup as it did before juist.
- On a phone without an exit node the VPN may be bypassed, as Google's push
  channel needs: an app that binds to the network beneath on purpose reaches
  the network's addresses and names there, not through juist, and a hostile
  LAN may answer for them. Through an exit node nothing bypasses it while
  the VPN runs; once the app or its service stops, Android sends traffic
  directly, unless Always-on VPN with blocking is set.
- Prefer attributable signatures (audit trail) over threshold/aggregated ones.
- User traffic never rides the group secret: a tunnel on the group key
  carries juist's own traffic alone until both ends confirm a pair key from
  ML-KEM and FrodoKEM; discovery privacy never gates data-plane security.
- The daemon runs with the narrowest host privilege that lets it own a TUN device:
  `CAP_NET_ADMIN` as an ambient capability on a dedicated unprivileged user, never
  as root (M3a; see `packaging/systemd/juistd.service`). That is the packaging's
  doing: started as root by hand, juistd keeps root, parsers and all, on
  Linux, and as a service member on FreeBSD and macOS; nothing the project
  ships starts it so. `CAP_NET_BIND_SERVICE`
  joins it on a relay named on 443 alone, by a drop-in root's
  `juist set --relay-name` writes and takes back; on FreeBSD the root helper
  binds 443 alone, while root's grant is in place and nothing answers there.
  The ingress's and the terminator's helpers, started as root, keep a root
  process that listens where juistd says a name is published or served and
  hands the listener to the helper's own user: a compromised juistd can have
  it listen on any free port, never one another program holds.
  This widens what a
  compromised `juistd` can do to the *host*, not to the *network*: it still holds
  no admin keys and still cannot authorize a membership change, though on an
  admin's device it chooses which device `juist invite --yes` admits, since
  no words are compared then. On the host,
  `CAP_NET_ADMIN` over netlink is broad. `ProtectKernelTunables` keeps it from
  setting sysctls, but it can create and rename interfaces (a `juist0` of its
  own choosing inherits the trusted firewall zone), set routes, flush the
  host's nftables rules, and mirror traffic from other interfaces with `tc`.
  Treat a compromised `juistd` as one that controls the host's network
  configuration. Attacker-facing parsers (gossip, IPC,
  the DHT) get no privilege from this. FreeBSD has no such capability, so
  there juistd splits (M7a): a helper stays root and does four things, for
  devices named `juist0`–`juist9` it made itself and holds a lock on —
  create, address with single hosts, route, destroy — and the daemon runs as
  `juist`. A compromised daemon can route any prefix but a default into its
  own device, and so take the host's traffic, as on Linux; it reaches no other
  interface, and the firewall and sysctls only as M7b's anchors below do. The helper parses one CBOR request at a time
  from the daemon alone, and a compromised helper is root. Serving and using
  an exit node (M7b) add sysctl forwarding, pf anchors under `juist/`, and
  resolvconf(8) for the device's resolvers; the pf rules are the helper's
  own text around the daemon's prefixes and addresses, never text the
  daemon wrote, and juistd's uid in them is the one the helper started it
  as. They act on the host's other devices too, ahead of the host's own
  rules: the guard drops what comes in by them for or from the overlay's
  addresses, serving blocks its sources on every uplink, and egress passes
  out private and special space on every device, and all TCP and UDP of
  juistd's own user. So a compromised daemon
  can keep a LAN host from this one by naming its private address as a
  member's (never the host's own or a gateway's), and pass out to those
  ranges what the host's rules would block. macOS splits the same way (M29): its helper's devices are
  `utun100`–`utun109`, the daemon runs as `_juist` (`_juistN` for another
  network's instance), and it does not serve;
  its guard and an exit node's egress are FreeBSD's pf rules in anchors
  under `com.apple/juist.*`, with pf enabled by a token it gives back, and
  DNS through the exit node a SystemConfiguration key of the device's that
  scutil(8) sets from the addresses the helper checked; for the network's names it writes `/etc/resolver` files, one
  per domain, naming the device's own addresses alone, and replaces or
  removes only files whose first line says they are its device's, so a
  compromised daemon can route a domain's lookups to itself but rewrite no
  other resolver file.
