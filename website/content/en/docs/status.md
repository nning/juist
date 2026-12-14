---
title: Status and devices
linkTitle: Status and devices
description: See whether a device is connected, what needs attention, which devices are in the network, and every change made to it.
lead: Four commands tell you how things stand. juist status shows this device, juist health says what needs attention, juist devices lists every device, and juist log shows every change and who approved it.
---

These commands ask the daemon `juistd` how things stand, and read the
device's copy of the
[membership log]({{< relref "docs/how-it-works" >}}#the-membership-log).
If something seems wrong, start with `juist health`. It names each problem,
mostly with a `hint:` line that fixes it.

Any local user may run `juist status` and `juist health`. All other commands
are for root and the device's [operator]({{< relref "docs/operator" >}}). On a
device in [several networks]({{< relref "docs/networks" >}}), the commands
show each network in turn; `juist devices work` shows just one.

## Checking a device

{{< step on="laptop" >}}
See whether this device is connected:

```sh
juist status
```

```console
$ juist status
home · connected
  This device   laptop  198.18.36.1  fd4c:8a21:e3f:5b1a:9d02:c4e7:31f8:a6b0
  Devices       3 others
  Relays        1 available, via vps
  Underlay      IPv4, IPv6
  Names         laptop.home.juist
  Multicast     on
  Freshness     vouched 12m ago, valid 48h
  Ports         udp/41643
  Schema        20
  Updated       just now
```

The first line shows the network's name and its state; the details follow.
Where something needs attention, at most two hints point on:

```console
hint: 1 change waits for your vote: juist approve
hint: 3 warnings: juist health
```
{{< /step >}}

On a device in several networks, the second hint names the network, as in
`juist health work`. `juist status` itself says only what stops the network:
a fork or rollback alarm, or a schema this version of juist cannot read.

The state on the first line is one of these:

| State | Meaning |
|---|---|
| `connected` | everything works |
| `no network` | this device is in no network yet; `juist health` says how to join or create one |
| `not connected` | juistd holds the network but has no tunnels up, or the network runs on this host already; `juist health` says why |
| `waiting for peers` | there are other devices, but none of them has been heard from yet |
| `no tunnel up` | other devices are known, but no tunnel to them carries traffic |
| `limited` | this device's view may be out of date, so it keeps tunnels only to vouchers (see `Freshness` below) |
| `disabled` | the network was ended with a break-glass secret; start over with `juist reset` |
| `removed` | this device is no longer in the network |
| `refused` | the other devices refuse this one; most likely it was removed |
| `behind` | this device was away so long that the others no longer keep the part of the log it needs; join again with a new invite link ([Troubleshooting]({{< relref "docs/troubleshooting" >}}#warning-this-device-fell-too-far-behind-to-catch-up)) |
| `disconnected` | the log has split or gone back, and every tunnel stays down until an admin resolves it ([Troubleshooting]({{< relref "docs/troubleshooting" >}}#warning-log-rollback-alarm-the-chain-went-back-from-epoch-4-to-3-)) |
| `joining a network` | this device is joining a network |
| `not running` | the daemon is not running, as in `juist0 · not running`, or `juistd not running` where no juist package is installed; `juist health` says how to start it (see [Troubleshooting]({{< relref "docs/troubleshooting" >}}#not-running)) |

## What each line means

- `This device`: its name and its addresses in the network, IPv4 first, then IPv6.
- `Devices`: how many other devices there are, and how many had no tunnel
  carrying traffic at the last check; `juist devices` says why.
- `Relays`: how many devices may [relay]({{< relref "docs/relays" >}}), and
  which one this device uses; `Tailscale's public DERP` where the network
  chose those ([Relays]({{< relref "docs/relays" >}}#public-derp)).
- `Underlay`: what juistd last measured of the network beneath: whether UDP
  gets out over IPv4 and IPv6. Where the router offers UPnP, NAT-PMP or PCP,
  it says so, and the public address of the port it opened for this device,
  as in `UPnP maps 203.0.113.7:41643`; `port mapping off` after
  `sudo juist set --port-mapping=false`, when the router is not asked.
- `HTTPS`: on a device that sends only HTTPS, the relays on port 443 it uses, and its proxy. See [HTTPS only]({{< relref "docs/https-only" >}}).
- `Relay name`: the public name this device's relay serves on port 443. Root and the operator also see whether it serves it yet.
- `Exit node`: which device carries this device's internet traffic, if any. See [Exit nodes]({{< relref "docs/exit-nodes" >}}).
- `Names`: this device's own names, such as `laptop.home.juist`; `juist names` lists the network's, and `juist health` says why where they are not resolved. See [Names]({{< relref "docs/names" >}}).
- `Multicast`: whether this device carries multicast and UDP broadcast to
  the members. `on` includes the Linux default of copying local IPv4 UDP
  groups where discovery is permitted; an explicitly selected list appears
  after `copying`, and `on (groups off)` after `--groups ""`. With a policy, `off` remains until a matching `pass
  multicast` rule enables discovery; `--multicast=false` overrides that
  permission. See [Multicast]({{< relref "docs/multicast" >}}).
- `Freshness`: when a [voucher]({{< relref "docs/how-it-works" >}}#freshness-and-vouchers)
  last confirmed this device's view, and how long that stays valid. After 48
  hours without one, it reads `expired; vouchers only`, and `juist health`
  warns a day before. Without vouchers, it reads `unchecked: no voucher`.
- `Published`: the published names this device serves, or why it does not
  serve them. See [Publishing services]({{< relref "docs/publishing" >}}).
- `Ingress`: on an ingress, whether it runs, the names it serves, the ports
  it passes on by TCP, and any ports another program holds.
- `Sharing`: how many shares this device has (`juist share` lists them), or
  why nobody can reach them.
- `Ports`: the ports juistd listens on. `udp/41643` is the one for the tunnels.
- `Schema`: the version of the record format the network's log is at. Where
  this version of juist implements a newer one, it follows in yellow, as in
  `27 (28)`; on a device with an admin key, `juist health` then says how to
  upgrade (see [Updating juist]({{< relref "docs/updating" >}})).
- `Updated`: when juistd last applied the network's state.

Lines such as `Subnets`, `Published` or `Renumbering` appear only while those
features are in use.

## What needs attention

`juist health` says what needs attention on this device, each warning with a
`hint:` that fixes it, and which devices it does not reach:

```console
$ juist health
warning: log sync to vps fails in the tunnel: tcp/41644 does not answer there
hint: where it runs Linux: sudo ufw allow in on juist0, or add juist0 to firewalld's trusted zone

no answer from phone: offline, or udp/41643 blocked
```

A plain line such as `no answer from phone` needs nothing done while that
device is off. Below the warnings follow the changes that wait for your
vote (see [Admins]({{< relref "docs/admins" >}})) and, on a device with an
admin key, how to upgrade the network's schema. Where nothing needs
attention it says so:

```console
$ juist health
nothing needs attention
```

On a device in several networks, `juist health` prints each network's under
its name.

## Listing the devices

`juist devices` lists every device in a table:

```console
$ juist devices
NAME                  IPV4         REACHED  SCHEMA  ROLES
laptop (this device)  198.18.36.1  -        20      -
nas                   198.18.36.2  direct   20      voucher, names, publishes 3 names
vps                   198.18.36.3  direct   20      voucher, relay
phone                 198.18.36.4  relayed  20      -
```

`ROLES` lists, for each device:

- the roles the network gives it, such as `voucher`, `relay` or `exit`;
- its subnets;
- `names` if public names point at it ([`juist names`]({{< relref "docs/names" >}}) lists them);
- `publishes 3 names` with how many names it publishes ([`juist publish`]({{< relref "docs/publishing" >}}) lists them), apart from the role `publish`, which lets it [share]({{< relref "docs/sharing" >}}) under its own name;
- `-` if none of these apply.

`REACHED` says how juistd reached the device at its last check:

| `REACHED` | Meaning |
|---|---|
| `direct` | a direct tunnel works |
| `relayed` | the tunnel goes through a relay |
| `outdated` | the device runs an older juist, and is unreachable until it is updated |
| `no pair key` | the tunnel is up, but the two devices have not agreed a pair key yet, so it carries juist's own traffic alone, log sync and `juist ping` |
| `no answer` | the device did not answer: it is offline, or a firewall blocks it |
| `offline`, `offline, heard 3h ago` | the device is most likely offline and has not been heard from since |
| `not heard from` | the device has not announced where to reach it yet |
| `not checked yet` | juistd has not checked yet |
| `not connected` | the device was heard from, but has no tunnel, for example while this device's view is out of date |
| `-` | this device itself |

`SCHEMA` is the newest schema each device's juist implements, as the device
announces it. It is yellow where older than this device's, and `-` where
this device has heard no announcement of it yet. Where juistd does not run
or has heard none, the column is left out.

With an [access policy]({{< relref "docs/access" >}}), `juist devices`
lists only this device and the members it has a tunnel with, and ends with
`hint: 2 more devices the access policy keeps apart: juist devices --all`.

`juist devices -6` adds each device's IPv6 address. `juist devices --keys`
adds its identity key, which [`juist remove`]({{< relref "docs/remove" >}})
also accepts.

## One device

`juist devices DEVICE` shows one device, this one too, by its name, its
address or its key:

```console
$ juist devices nas
nas
  Addresses     198.18.36.2  fd5a:dc80:3641:657f:932f:eace:c783:974b
  Reached       direct, 203.0.113.7:41641
  Last heard    2026-12-14 16:02 (4m ago)
  juist         v0.38.0, linux/arm64
  Schema        28
  Signing       ML-DSA-87
  Recipient     MLKEM1024-P384
  Group key     MLKEM1024-P384/HKDF-SHA256/ChaCha20-Poly1305
  Pair key      generation 12, of ML-KEM-1024, FrodoKEM-976 and MLKEM1024-P384
  Roles         voucher, names, publishes 3 names
```

- `Reached` is the `REACHED` of the table, with the address a direct tunnel
  goes to or the device whose relay carries it.
- `Last heard` is the newest of the tunnel's last handshake and the device's
  announcement. juistd keeps it, so it is known while the device is offline
  and after juistd restarts.
- `juist` is the version and platform the device says it runs. juistd asks
  every device it reaches through the tunnel, once an hour and again a few
  minutes after it restarts. `unknown` is a device not asked yet, or one whose juist is older
  than this feature; one that went back to such a juist keeps the version it
  said last.
- `Signing`, `Recipient` and `Group key` are the algorithms of the network's
  schema, the same for every device: the signatures, the keys secrets are
  sealed to, and the group secret's suite. `Pair key` is the device's own:
  which generation of the [pair key]({{< relref "docs/security" >}}) its tunnel
  uses, and of what it is made; `none, the group key` before there is one,
  `none` towards a juist that announces no pair keys, and `unknown` where
  there is no tunnel or the two hold no epoch in common.
- At schema 27, `New keys` says whether the device has announced the keys the
  [switch to schema 28]({{< relref "docs/updating" >}}) needs.

`Last heard`, `juist` and `Pair key` come from juistd and are left out while
it does not run. A device the access policy keeps apart is shown as well.

`juist status -d` (`--devices`) prints the status and, after an empty line,
the device table, as `juist status` and `juist devices` one after the other.

`juist status -v` (`--verbose`) adds a line under `Relays` for each device
the last check reached through a relay, naming the device whose relay
carries the traffic to it:

```console
  Relays        1 available, via vps
                phone via vps
```

## Seeing every change

```console
$ juist log
   0  network creation                             K2JS2DNGYZWZ
      approved by alice, written 2026-12-01 09:12, taken in 09:12
   1  device admission: nas                        EU7V5XCUUOSO
      approved by alice, written 2026-12-01 09:20, taken in 09:20
   2  device admission: vps                        QH4T7MWD2LXA
      approved by alice, written 2026-12-01 09:31, taken in 09:31
   3  change of a device's roles or subnets: vps   MMOPGHJRKJ7D
      approved by alice, written 2026-12-02 18:05, taken in 18:06
4 changes
```

Each entry is one change, followed by the
[admins]({{< relref "docs/admins" >}}) whose keys approved it.

`juist log show` shows what a single change did and which keys signed it.
Give the change by its number, by -N counting back from the last (`-1` is the
latest), or by the start of its hash:

```console
$ juist log show 3
   3  change of a device's roles or subnets: vps
      gives vps (nid:QH4T7MWD…) the role relay
      approved by alice, with nid:Kc3vR8dE…
      written 2026-12-02 18:05:41 by the author's clock
      taken in 2026-12-02 18:06:03
      hash MMOPGHJRKJ7DTZ2QWLQ6N5LXGZ4VQ3RJ4M2B7ZPXS2YQFG6C5WDA
```

Each change is described against the network as it was just before, so a
change to the access policy shows up as a diff. A checkpoint, and the change
that created the network, also name the network's schema.

Two times stand beside each change. *Written* is when its author's juist
signed it, by the author's clock, from schema 28 on; *taken in* is when this
device stored it, by its own clock. Both are for reading only: no time decides what the log says, so a wrong clock or
a wrong date changes nothing in the network. `juist log verify` checks the
whole log again.

## The daemon's log

```sh
journalctl -u juistd
```

This shows what juistd itself reports; on FreeBSD it is `/var/log/juistd.log`.
A second network on the same device has its own daemon, `juistd@juist1`, with
its own log, on FreeBSD `/var/log/juistd.juist1.log`.

## Troubleshooting

`juist health` lists warnings, each followed by a `hint:` line.
[Troubleshooting]({{< relref "docs/troubleshooting" >}}) explains the common
ones and what to do about them.
