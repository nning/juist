---
title: Security in short
linkTitle: Security
description: What juist trusts and what it does not, where the keys live, and which weaknesses it accepts on purpose.
lead: What juist protects, what it relies on, and where its limits are, for readers who are not security experts. juist has not had a security audit.
---

How agent-written code is checked, and what those checks establish:
[Quality assurance]({{< relref "docs/quality-assurance" >}}).

## Who decides

juist has no server in the middle that decides who belongs to the network.
Your admins decide, by signing changes, and every device checks those changes
itself. This page explains what follows from that: what you have to trust,
where the keys are, and what juist cannot do.

The full analysis, with every remaining weakness, is in the
[threat model](https://github.com/nning/juist/blob/main/docs/02-threat-model.md).

## What you have to trust

- Your admins, as a group. A change, such as admitting or removing a device,
  needs the quorum: as many admin votes as the network requires. An admin
  with fewer votes than that cannot change anything alone, and the log
  records who signed each change.
- The start of the network. Every device checks each change in the
  [membership log]({{< relref "docs/how-it-works" >}}#the-membership-log) all
  the way back to the first one, made when the network was created, or to a
  checkpoint the admins signed.
- Every member, as far as the [access policy]({{< relref "docs/access" >}})
  lets it in. Without a policy, an admitted device reaches every port of every
  other member through the tunnel. With one, each device refuses whatever no
  rule allows, no matter what the sender does.
- An exit node, for the traffic it carries. The internet traffic you send
  through an [exit node]({{< relref "docs/exit-nodes" >}}) can be read there,
  just as at any VPN provider.

## What you don't have to trust

- The paths in between. Every change is signed and checked by every device,
  however it arrived. Traffic between members is encrypted by WireGuard.
- The public helpers. The public BitTorrent DHT and the STUN servers help
  devices find each other. They can delay a connection, but they cannot change
  who belongs to the network or read traffic. They do see the addresses of the
  devices that use them, and the DHT sees which of them look each other up.
  Devices ask the network's relays first, and of the devices that reach one
  another only one asks the DHT.
- The relay. A [relay]({{< relref "docs/relays" >}}) is one of your own
  members. Only members can use it, and it sees only encrypted WireGuard
  traffic.
- Tailscale's public DERP servers, where the network chooses them, as one
  the Android app creates does: they too see only encrypted WireGuard
  traffic, but also every device's public address and which devices talk to
  which, when and how much ([Relays]({{< relref "docs/relays" >}}#public-derp)).
- The daemon, for signing. juistd never holds an admin key, so a compromised
  juistd cannot sign changes.

## Where the keys live

- Admin keys are in your keystore, `~/.config/juist`, on each machine you
  approve from. Never copy a key: an admin with two laptops creates a key on
  each. Each network gets its own key, so a lost or stolen key affects only
  one network.
- The device's own keys are held by juistd. On Linux the package keeps them in
  `/var/lib/juist`, and juistd runs as its own user, with only
  `CAP_NET_ADMIN`. On a phone, the [Android app]({{< relref "docs/android" >}})
  seals them with a key held by the Android Keystore.
- The `juist` command signs only what it has rebuilt from its own verified
  copy of the log, whatever juistd asks it to sign.
- The break-glass secret, which `juist create` shows once and stores nowhere,
  ends the network for good without any admin. Keep it offline and apart from
  the admin keys: whoever holds a vault with both can run the network and end
  it.

## What invites protect against

An [invite]({{< relref "docs/invites" >}}) lets one device join. It protects
against three things:

- Guessing. A code allows exactly one guess, and only from the LAN. A link
  holds a 128-bit secret, far too long to guess.
- Someone in the middle. Before anything is signed, the admin compares four
  words with the new device. The words cover every key of the new device, and
  are chosen so that an attacker in the middle cannot search for a matching
  set. Both devices need the same version of juist for the words to match.
- A compromised daemon on the inviting device. The link binds the new device
  to the inviting admin's signature, so that daemon cannot enroll it into a
  network the daemon controls. A code has no such anchor: the new device
  trusts the network its daemon shows the first time.

## Removing a device

`juist remove phone` takes a device out of the network. It replaces the
network's group secret, which members use to find each other. Every member
drops its tunnel to the device as soon as it learns of the removal. See
[Removing a device]({{< relref "docs/remove" >}}).

The limit: a member that is cut off from the rest learns of the removal late,
and until then keeps its tunnel to the removed device. Freshness limits that
to 48 hours: a member that no voucher has vouched for in 48 hours keeps
tunnels only to vouchers. With `juist admins vouchers M`, that
limit holds even if M − 1 vouchers lie. See
[freshness]({{< relref "docs/how-it-works" >}}#freshness-and-vouchers).

A lost or stolen device stays a member until you remove it. Remove it as soon
as you notice.

## Accepted trade-offs

Some things are weaker without a server in the middle. The
[trade-offs]({{< home "trade-offs" >}}) explain for each one what can happen,
why it is accepted, and what you can change. In short:

- If the admin keys of a quorum are lost, the network cannot be recovered.
  Give it more admins than the quorum needs.
- A network where every device sits behind symmetric NAT needs a relay member.
- The public DHT and STUN servers see the addresses of the devices that use
  them. If a device has lost track of another and no relay knows where it is,
  it looks it up in the DHT. The DHT then sees that two addresses belong to
  one network, but not to which, nor whose they are. With a relay of your
  own, juistd can run without them.

## Post-quantum

A future quantum computer, or a classical break of RSA or elliptic curves,
could break today's common encryption and forge today's common signatures, and
traffic recorded now could be decrypted then. juist protects against both:

- Every WireGuard handshake mixes in a preshared key. Two devices first bring
  their tunnel up on a key derived from the network's group secret, and on
  that key the tunnel carries log sync alone — none of your traffic, but for
  the rest of a packet too large for the path, whose first fragment it drops.
  Once they have synced and both confirmed a pair key, they reset the session
  onto that key, which can pause the tunnel for about five seconds and now and
  then half a minute, and start carrying traffic: one seals a secret to the
  other's recipient key (ML-KEM-1024 with P-384) and draws an ML-KEM-1024
  and a [FrodoKEM-976](https://frodokem.org/) key for this exchange alone,
  forgotten once it is answered; the other encapsulates a secret to each.
  The pair key takes all three, so it holds as long as either ML-KEM or
  FrodoKEM does, which rest on different problems. This key is renewed with every
  change to the members, without interrupting the tunnel, and a device stolen
  later gives away its current and previous key alone. juist deletes older
  ones but does not overwrite them, so someone who reads the disk's free
  blocks, a snapshot, a backup or swap may still find one.
- Group secrets are sealed with ML-KEM-1024 combined with P-384.
- Every change to the network, and every message devices sign for one
  another, is signed with ML-DSA-87; Ed25519 alone is refused. The only
  exception are copies of a device's announcement from the DHT, a relay or
  the LAN, which say no more than where to reach the device.
- Each device's and admin's ML-DSA key derives from the key it already has,
  so its backup covers it.
- Joining agrees a key with ML-KEM-1024 after the code or link is checked, so
  someone who records a join and later breaks elliptic curves or has a quantum
  computer learns nothing from it, unless they also break ML-KEM.
- Relays and juist's other ends accept TLS 1.3 with X25519 and ML-KEM-768
  alone, and devices that reach only HTTPS require it. Connections
  through the ingress agree their key that way wherever the other end offers
  it, as current browsers do.

Every tunnel carrying your traffic is protected by a pair key between its two
devices. A device on an older version, or one that has not agreed a pair key
yet, gets none of your traffic: `juist health` warns, and `juist devices`
shows `outdated` or `no pair key`.

A network created before juist 0.37 uses ML-DSA-44, ML-KEM-768 and no
FrodoKEM until it is moved, in two steps of `juist log upgrade`: in the
first, every device announces its new keys; the second, once every device
has, takes them, needs every admin key and not only a quorum, and moves
the whole network at once. `juist log upgrade` names the devices and admin
keys it still waits for. From the first step on a network holds at most
256 devices.

The limit: whoever steals a device and breaks X25519 (or has a quantum
computer) reads what that device could still read. Of its own tunnels' traffic
recorded today, that is what was sent since the change to the members before
last, and what was sent to a device on a release from before schema 26.
Signatures and the group secret rest on ML-DSA and ML-KEM alone: whoever
breaks those forges changes and reads what the group secret protects, though
not the pair keys, which FrodoKEM still holds. Remove
a lost device at once.

juist reads networks whose log starts at schema 25 or later, where every
change is signed this way. A network whose log starts below is read no more:
its admins create it again, and its devices join the new one.

A release's `SHA256SUMS` is signed with SLH-DSA, a hash-based signature,
beside Ed25519; the install script checks both on a Mac
([Verifying a download]({{< relref "docs/install" >}}#verifying-a-download)).

What stays classical: the HTTPS the install script comes over, package
repository keys and the Android APK's certificate; the SPAKE2 step of an invite against
an active attacker who breaks it while the invite runs (comparing the four
words catches it; `juist invite --yes` does not); a relay's TLS certificate
and ACME account keys, a relay being trusted only to pass traffic; and
discovery hints, path probes and DHT records, which can delay or redirect
dials but cannot read traffic or change membership. A proxy that ends TLS
without ML-KEM cannot carry a device that reaches only HTTPS.

## Good to know

- On Linux, FreeBSD and macOS, juist drops traffic that reaches a device's
  juist addresses without coming through the tunnel, and traffic that claims
  to come from a member but arrives from the LAN. As a result, a container on
  the device can no longer reach the device's own juist address. On FreeBSD
  and macOS this runs in pf; where the host loads pf rules of its own that
  leave juist's out, it cannot, and `juist health` says so. Have
  services check who connects all the same.
- Every change to the network, and who approved it, is in `juist log`.

## Reporting a vulnerability

Report it privately, through **Report a vulnerability** on the
[repository's Security tab](https://github.com/nning/juist/security), not in
a public issue. You get an answer within a week, and a fix is released before
the details are published.
