---
title: Updating juist
linkTitle: Updating juist
description: Install a new release on every device, and move the network to a new schema once all of them run it.
lead: To update juist, install the new release's package on each device. Some releases also bring a new format for the network's log; the network switches to it only when an admin runs juist log upgrade, after every device has the new release.
---

## Installing a new release

Install the new package the same way as the first one
([Install]({{< relref "docs/install" >}})). The device keeps its keys, its
networks and its settings.

Installed from the
[package repository]({{< relref "docs/install" >}}#from-the-package-repository),
juist updates with the system: `sudo apt update && sudo apt upgrade` on Debian
and Ubuntu, `sudo dnf upgrade` on Fedora, and `pkg upgrade` as root on
FreeBSD, followed by the restarts below. A package from a release is
installed again:

{{< step on="a Debian or Ubuntu device" >}}
```sh
curl -LO https://github.com/nning/juist/releases/latest/download/juist_amd64.deb
sudo apt install ./juist_amd64.deb
```

The package restarts juistd, and `juist-ingress` and `juist-serve` where they
run. Fedora's `sudo dnf install` of the new RPM does the same.
{{< /step >}}
{{< step on="a FreeBSD device" >}}
As root, install the package, then restart the daemon yourself, since pkg
cannot:

```sh
pkg add https://github.com/nning/juist/releases/latest/download/juist-freebsd15-amd64.pkg
service juistd restart
```

This restarts the daemons of every network on the device. Where they run,
restart `juist_ingress` and `juist_serve` too. Until then, the old daemons
keep running.
{{< /step >}}

Devices on different releases keep working together while the network stays
on its schema, so you can update them one at a time. Where admin keys are
removed, the quorum is raised or an admin is given fewer votes while other
changes are made at the same time, or two checkpoints follow one of two
changes made at the same time, two releases can settle the changes
differently, so do not leave devices on an older release for long. An admin
device on an older release may not list a change waiting for votes that a
newer one handed on, so update the devices with admin keys together, or
approve such a change from its file. On a phone, install the new APK over the
old one, or let F-Droid update it
([Android]({{< relref "docs/android" >}}#installing-the-app)).

## The schema

Every device checks every change in the network's log, so all of them have to
understand the format the changes are written in. That format is the
**schema**, and it has a number, such as 26 or 27. Each release of juist
implements one schema and reads the older ones down to 25.

A new release does not change the network's schema by itself. The network
stays on its schema until an admin raises it, so a device that has not been
updated yet keeps working.

When this device's release implements a newer schema than the network uses:

- the `Schema` line of `juist status` shows the network's schema and, in
  parentheses, this release's, as in `26 (28)`;
- on a device with an admin key, once every device's juist implements it,
  `juist health` adds `hint: every device supports schema 27: juist log upgrade`.

## Raising the schema

{{< step on="any device" >}}
Check that every device runs the new release. The `SCHEMA` column of
`juist devices` shows the newest schema each device's juist implements, in
yellow where it is older than this device's:

```console
$ juist devices
NAME                  IPV4         REACHED  SCHEMA  ROLES
laptop (this device)  198.18.36.1  -        28      -
nas                   198.18.36.2  direct   28      voucher
phone                 198.18.36.4  relayed  26      -
```

Here the phone still needs the new app. A `-` in place of a number means
juistd has heard nothing of that device yet: it has been off since it
joined, or its membership has expired.
{{< /step >}}
{{< step on="an admin's device" >}}
Raise the network's schema:

```console
$ juist log upgrade
warning: raising schema 26 to schema 27, which cannot be undone
continue? [y/N] y
upgraded to schema 27
```

As long as a device's juist does not implement the new schema, or juistd has
heard nothing of it, `juist log upgrade` changes nothing and names it:

```console
$ juist log upgrade
juist: not every device supports schema 27: phone (26)
hint: update them, or raise it anyway: juist log upgrade --force
```

`--force` raises the schema all the same, and the devices it names stop until
they are updated. juist learns each device's schema from juistd, so run the
command on a device of the network whose juistd is running.

Like any change, it needs the quorum's votes; with a quorum above one, it
waits for the other admins ([Several admins]({{< relref "docs/admins" >}})).
{{< /step >}}

## Schema 28: two steps

A network below schema 27 reaches 28 by two runs of `juist log upgrade`.
The first raises it to 27, after which every device announces its new
keys. The second moves the network to them at once, and is no ordinary
upgrade:

- it waits until every device has announced its new keys, and names those
  it waits for, as `juist health` does on a device with an admin key.
  `--force` does not skip them: bring them online, or remove them;

  ```console
  $ juist log upgrade
  juist: not every device has announced its new keys: phone
  hint: bring them online, or remove them: juist remove DEVICE
  ```

- it needs every admin key's own signature, not only the quorum's votes.
  With several admin keys it waits as `cut-over.rec` and names the keys
  still to sign, as in `pending cut-over.rec: needs the key's own
  signature: bob`; each of them approves it on a device in the network.
- it runs on a member, whose juistd knows the devices' new keys, with an
  admin key there. Where the admin keys stay on a machine that only signs
  (`juist create --no-device`), restore one on a member for this step from
  its [backup line]({{< relref "docs/keys" >}}#backing-up-admin-keys).

## Raising it by itself

`juist log upgrade --when-ready` raises the schema without asking once every
device implements it, and until then does nothing and prints nothing;
`juist log upgrade` says which devices it waits for.

{{< step on="an admin's device" >}}
Run it from a timer as the user whose keystore holds the admin key, on a
device that is usually on. The Linux packages bring one that runs hourly;
name the network as `juist status` does:

```console
$ systemctl --user enable --now juist-upgrade@home.timer
$ loginctl enable-linger      # where nobody stays logged in
```

`journalctl --user -u juist-upgrade@home` shows what it did. On FreeBSD, or
without the packages, the user's crontab (`crontab -e`) does the same, with
juist's path as `command -v juist` prints it, `/usr/local/bin/juist` on
FreeBSD:

```
0 * * * * /usr/local/bin/juist log upgrade --when-ready home
```

With a quorum above one, your vote alone does not raise the schema:
`--when-ready` then proposes nothing and fails, and you run
`juist log upgrade` yourself. It fails the same way for the step to schema
28 with more than one admin key, whatever the quorum:
`juist: raising schema 27 to schema 28 needs every admin key`.
{{< /step >}}

## A device that missed the update

A device whose juist does not know the network's new schema stops applying
changes, a removal included, until it is updated. The other devices warn
about it in `juist health`:

```console
warning: nas runs an older juist and applies no changes until updated
```

A device on an older release can also be cut off from traffic altogether:
the others send it nothing but the network's changes. `juist devices` shows
it as `outdated`, and `juist health` says
`nas runs an older juist, unreachable until updated`.

In both cases, install the new release on that device. It catches up with
the log by itself. The Android app stops following the network the same way
until it is updated.

## Good to know

- juist reads networks whose log starts at schema 25 or later, as juist
  0.32 writes it; `juist log show 0` names the schema it starts at. A
  network whose log starts below cannot be read any more: its admins create
  it again, and its devices join the new one.
- `juist log` lists the upgrade as `schema upgrade`, and the step to schema
  28 as `move to the stronger keys`, each with the admins who approved it.
  Neither can be undone.
- An invite between two devices on releases that do not understand each other
  fails with `the inviting device runs an incompatible version of juist`.
  Update both, then invite again.
- `juist version` prints the release this device runs, as `v0.23.0`; a build
  from between two releases prints the next one and its commit, as
  `v0.23.1-0.20261024075157-M23`. The app's About shows the same,
  without the `v`.
