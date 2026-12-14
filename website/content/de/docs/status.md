---
title: Status und Geräte
linkTitle: Status und Geräte
description: Nachsehen, ob ein Gerät verbunden ist, was zu tun ist, welche Geräte im Netz sind und welche Änderungen es gab.
lead: Vier Befehle zeigen dir, wie es um dein Netz steht. juist status zeigt dieses Gerät, juist health alles, worum du dich kümmern solltest, juist devices listet alle Geräte auf, und juist log zeigt jede Änderung und wer sie bestätigt hat.
---

Diese Befehle fragen den Daemon `juistd`, wie es steht, und lesen die Kopie
des [Mitgliederlogs]({{< relref "docs/how-it-works" >}}#the-membership-log)
auf dem Gerät. Scheint etwas nicht zu stimmen, fang mit `juist health` an. Der Befehl
nennt jedes Problem, meist mit einer Zeile `hint:`, die es behebt.

`juist status` und `juist health` darf jeder lokale Benutzer ausführen, alle
anderen Befehle nur root und der [Operator]({{< relref "docs/operator" >}})
des Geräts. Auf einem Gerät in [mehreren Netzen]({{< relref "docs/networks" >}})
zeigen die Befehle jedes Netz nacheinander; `juist devices work` zeigt nur
eines.

## Ein Gerät prüfen

{{< step on="laptop" >}}
Sieh nach, ob dieses Gerät verbunden ist:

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

Die erste Zeile nennt das Netz und seinen Zustand, darunter folgen die
Einzelheiten. Ist etwas zu tun, verweisen höchstens zwei Hinweise weiter:

```console
hint: 1 change waits for your vote: juist approve
hint: 3 warnings: juist health
```
{{< /step >}}

Ist das Gerät in mehreren Netzen, nennt der zweite Hinweis das Netz, etwa
`juist health work`. `juist status` selbst meldet nur, was das Netz anhält:
einen Fork- oder Rollback-Alarm oder ein Schema, das diese Version von juist nicht lesen
kann.

In der ersten Zeile steht einer dieser Zustände:

| Zustand | Bedeutung |
|---|---|
| `connected` | alles funktioniert |
| `no network` | dieses Gerät ist noch in keinem Netz; `juist health` sagt, wie du einem beitrittst oder eines gründest |
| `not connected` | juistd hält das Netz, hat aber keine Tunnel aufgebaut, oder das Netz läuft auf diesem Host schon; `juist health` sagt, warum |
| `waiting for peers` | es gibt andere Geräte, aber noch keines hat sich gemeldet |
| `no tunnel up` | andere Geräte sind bekannt, aber durch keinen Tunnel zu ihnen fließt Verkehr |
| `limited` | der Stand dieses Geräts ist womöglich veraltet, deshalb hält es nur Tunnel zu Vouchern (siehe `Freshness` unten) |
| `disabled` | das Netz wurde mit einem Break-glass-Geheimnis beendet; mit `juist reset` beginnst du von vorn |
| `removed` | dieses Gerät gehört nicht mehr zum Netz |
| `refused` | die anderen Geräte weisen dieses ab; vermutlich wurde es entfernt |
| `behind` | dieses Gerät war so lange weg, dass die anderen den Teil des Logs, den es braucht, nicht mehr aufbewahren; tritt mit einem neuen Einladungslink wieder bei ([Fehlersuche]({{< relref "docs/troubleshooting" >}}#warning-this-device-fell-too-far-behind-to-catch-up)) |
| `disconnected` | das Log hat sich gespalten oder ist zurückgesprungen, und alle Tunnel bleiben unten, bis ein Admin das auflöst ([Fehlersuche]({{< relref "docs/troubleshooting" >}}#warning-log-rollback-alarm-the-chain-went-back-from-epoch-4-to-3-)) |
| `joining a network` | dieses Gerät tritt gerade einem Netz bei |
| `not running` | der Daemon läuft nicht, etwa `juist0 · not running`, oder `juistd not running`, wo kein juist-Paket installiert ist; `juist health` sagt, wie du ihn startest (siehe [Fehlersuche]({{< relref "docs/troubleshooting" >}}#not-running)) |

## Was die Zeilen bedeuten

- `This device`: Name und Adressen dieses Geräts im Netz, erst IPv4, dann IPv6.
- `Devices`: wie viele andere Geräte es gibt und zu wie vielen bei der
  letzten Prüfung kein Tunnel Verkehr trug; `juist devices` sagt, warum.
- `Relays`: wie viele Geräte [weiterleiten]({{< relref "docs/relays" >}})
  dürfen und welches davon dieses Gerät nutzt; `Tailscale's public DERP`, wo
  das Netz diese gewählt hat ([Relays]({{< relref "docs/relays" >}}#public-derp)).
- `Underlay`: was juistd zuletzt am Netz darunter gemessen hat: ob UDP über
  IPv4 und IPv6 hinauskommt. Bietet der Router UPnP, NAT-PMP oder PCP, steht
  das dort, mit der öffentlichen Adresse des Ports, den er für dieses Gerät
  geöffnet hat, etwa `UPnP maps 203.0.113.7:41643`; `port mapping off` nach
  `sudo juist set --port-mapping=false`, dann wird der Router nicht gefragt.
- `HTTPS`: auf einem Gerät, das nur HTTPS sendet, die Relays auf Port 443, über die es läuft, und sein Proxy. Siehe [Nur HTTPS]({{< relref "docs/https-only" >}}).
- `Relay name`: der öffentliche Name, den das Relay dieses Geräts auf Port 443 bedient. root und der Operator sehen außerdem, ob es ihn schon bedient.
- `Exit node`: über welches Gerät der Internetverkehr dieses Geräts läuft, falls überhaupt. Siehe [Exit-Nodes]({{< relref "docs/exit-nodes" >}}).
- `Names`: die eigenen Namen dieses Geräts, etwa `laptop.home.juist`; `juist names` listet die des Netzes, und warum sie nicht aufgelöst werden, sagt `juist health`. Siehe [Namen]({{< relref "docs/names" >}}).
- `Multicast`: ob dieses Gerät Multicast und UDP-Broadcast zu den Mitgliedern
  überträgt. `on` umfasst unter Linux standardmäßig das Kopieren eigener
  IPv4-UDP-Gruppen, soweit Discovery erlaubt ist; eine ausdrücklich gewählte
  Liste folgt auf `copying`, und nach `--groups ""` heißt es `on (groups off)`. Mit Policy bleibt es `off`, bis eine passende
  Regel `pass multicast` Discovery erlaubt; `--multicast=false` hat Vorrang.
  Siehe [Multicast]({{< relref "docs/multicast" >}}).
- `Freshness`: wann ein [Voucher]({{< relref "docs/how-it-works" >}}#freshness-and-vouchers)
  den Stand dieses Geräts zuletzt bestätigt hat und wie lange das gilt. Nach
  48 Stunden ohne Bestätigung steht dort `expired; vouchers only`, und
  `juist health` warnt einen Tag vorher. Ohne Voucher steht dort
  `unchecked: no voucher`.
- `Published`: die veröffentlichten Namen, die dieses Gerät bedient, oder
  warum es sie nicht bedient. Siehe [Dienste veröffentlichen]({{< relref "docs/publishing" >}}).
- `Ingress`: auf einem Ingress, ob er läuft, welche Namen er bedient,
  welche Ports er per TCP weiterreicht und welche Ports ein anderes Programm
  belegt.
- `Sharing`: wie viele Freigaben dieses Gerät hat (`juist share` listet sie
  auf), oder warum niemand sie erreicht.
- `Ports`: die Ports, auf denen juistd lauscht. `udp/41643` ist der für die Tunnel.
- `Schema`: die Version des Formats, in dem das Log des Netzes steht. Kennt
  diese Version von juist eine neuere, folgt sie gelb in Klammern, etwa
  `27 (28)`; auf einem Gerät mit Admin-Schlüssel sagt `juist health` dann,
  wie du es anhebst (siehe [juist aktualisieren]({{< relref "docs/updating" >}})).
- `Updated`: wann juistd zuletzt einen neuen Stand des Netzes übernommen hat.

Zeilen wie `Subnets`, `Published` oder `Renumbering` erscheinen nur, wenn
die jeweilige Funktion genutzt wird.

## Was zu tun ist

`juist health` sagt, worum du dich auf diesem Gerät kümmern solltest, jede
Warnung mit einem `hint:`, der sie behebt, und welche Geräte es nicht
erreicht:

```console
$ juist health
warning: log sync to vps fails in the tunnel: tcp/41644 does not answer there
hint: where it runs Linux: sudo ufw allow in on juist0, or add juist0 to firewalld's trusted zone

no answer from phone: offline, or udp/41643 blocked
```

Eine schlichte Zeile wie `no answer from phone` verlangt nichts, solange das
Gerät aus ist. Nach den Warnungen folgen die Änderungen, die auf deine Stimme
warten (siehe [Admins]({{< relref "docs/admins" >}})), und auf einem Gerät
mit Admin-Schlüssel, wie du das Schema des Netzes anhebst. Ist nichts zu tun,
sagt der Befehl das:

```console
$ juist health
nothing needs attention
```

Ist das Gerät in mehreren Netzen, gibt `juist health` jedes Netz unter seinem
Namen aus.

## Die Geräte auflisten

`juist devices` listet alle Geräte in einer Tabelle auf:

```console
$ juist devices
NAME                  IPV4         REACHED  SCHEMA  ROLES
laptop (this device)  198.18.36.1  -        20      -
nas                   198.18.36.2  direct   20      voucher, names, publishes 3 names
vps                   198.18.36.3  direct   20      voucher, relay
phone                 198.18.36.4  relayed  20      -
```

`ROLES` zeigt für jedes Gerät:

- die Rollen, die das Netz ihm gegeben hat, etwa `voucher`, `relay` oder `exit`;
- seine Subnetze;
- `names`, wenn öffentliche Namen auf das Gerät zeigen ([`juist names`]({{< relref "docs/names" >}}) listet sie auf);
- `publishes 3 names` mit der Zahl der Namen, die es veröffentlicht ([`juist publish`]({{< relref "docs/publishing" >}}) listet sie auf), getrennt von der Rolle `publish`, mit der es unter seinem eigenen Namen [teilt]({{< relref "docs/sharing" >}});
- `-`, wenn nichts davon zutrifft.

`REACHED` gibt an, wie juistd das Gerät bei der letzten Prüfung erreicht hat:

| `REACHED` | Bedeutung |
|---|---|
| `direct` | ein direkter Tunnel funktioniert |
| `relayed` | der Tunnel läuft über ein Relay |
| `outdated` | auf dem Gerät läuft ein älteres juist, und bis es aktualisiert ist, ist es nicht erreichbar |
| `no pair key` | der Tunnel steht, aber die beiden Geräte haben noch keinen Paarschlüssel vereinbart, sodass er nur juists eigenen Verkehr trägt, den Log-Abgleich und `juist ping` |
| `no answer` | das Gerät hat nicht geantwortet, weil es offline ist oder eine Firewall es blockiert |
| `offline`, `offline, heard 3h ago` | das Gerät ist wahrscheinlich offline und hat sich seitdem nicht gemeldet |
| `not heard from` | das Gerät hat noch nicht mitgeteilt, wo es erreichbar ist |
| `not checked yet` | juistd hat noch nicht nachgesehen |
| `not connected` | das Gerät hat sich gemeldet, aber es gibt keinen Tunnel, etwa weil der Stand dieses Geräts veraltet ist |
| `-` | dieses Gerät selbst |

`SCHEMA` ist das neueste Schema, das das juist eines Geräts kennt, so wie das
Gerät es ankündigt. Es ist gelb, wo es älter ist als das dieses Geräts, und
`-`, wo dieses Gerät noch keine Ankündigung von ihm gehört hat. Läuft juistd
nicht oder hat es keine gehört, fehlt die Spalte.

Gelten [Zugriffsregeln]({{< relref "docs/access" >}}), zeigt `juist devices`
nur dieses Gerät und die Mitglieder, zu denen es einen Tunnel hat, und endet mit
`hint: 2 more devices the access policy keeps apart: juist devices --all`.

`juist devices -6` zeigt zusätzlich die IPv6-Adresse jedes Geräts,
`juist devices --keys` seinen Identitätsschlüssel. Auch
[`juist remove`]({{< relref "docs/remove" >}}) akzeptiert diesen Schlüssel.

## Ein Gerät

`juist devices GERÄT` zeigt ein Gerät, auch dieses, über seinen Namen,
seine Adresse oder seinen Schlüssel:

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

- `Reached` ist das `REACHED` der Tabelle, dazu die Adresse, zu der ein
  direkter Tunnel geht, oder das Gerät, dessen Relay ihn trägt.
- `Last heard` ist das Neuere von letztem Handshake des Tunnels und der
  Ankündigung des Geräts. juistd merkt es sich, so ist es bekannt, während
  das Gerät offline ist, und nach einem Neustart von juistd.
- `juist` ist die Version und Plattform, die das Gerät nennt. juistd fragt
  jedes Gerät, das es erreicht, durch den Tunnel, einmal in der Stunde und
  wenige Minuten nach dessen Neustart wieder. `unknown` heißt: noch nicht gefragt, oder ein
  juist, das älter als diese Funktion ist; ein Gerät, das zu so einem juist
  zurückgekehrt ist, behält die Version, die es zuletzt genannt hat.
- `Signing`, `Recipient` und `Group key` sind die Verfahren des Schemas des
  Netzes, für jedes Gerät dieselben: die Signaturen, die Schlüssel, an die
  Geheimnisse versiegelt werden, und die Suite des Gruppengeheimnisses.
  `Pair key` gehört dem Gerät allein: welche Generation des
  [Paarschlüssels]({{< relref "docs/security" >}}) sein Tunnel nutzt und
  woraus sie gemacht ist; `none, the group key`, solange es keinen gibt,
  `none` zu einem juist, das keine Paarschlüssel ankündigt, und `unknown`, wo
  kein Tunnel besteht oder die beiden keine Epoche gemeinsam haben.
- Auf Schema 27 sagt `New keys`, ob das Gerät die Schlüssel angekündigt
  hat, die der [Wechsel auf Schema 28]({{< relref "docs/updating" >}})
  braucht.

`Last heard`, `juist` und `Pair key` kommen von juistd und fehlen, solange es
nicht läuft. Ein Gerät, das die Zugriffsregeln fernhalten, wird ebenso
gezeigt.

`juist status -d` (`--devices`) zeigt den Status und nach einer Leerzeile die
Gerätetabelle, wie `juist status` und `juist devices` nacheinander.

`juist status -v` (`--verbose`) fügt unter `Relays` eine Zeile für jedes
Gerät hinzu, das die letzte Prüfung über ein Relay erreicht hat, und nennt
das Gerät, dessen Relay den Verkehr dorthin trägt:

```console
  Relays        1 available, via vps
                phone via vps
```

## Alle Änderungen ansehen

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

Jeder Eintrag ist eine Änderung, darunter stehen die
[Admins]({{< relref "docs/admins" >}}), die sie mit ihrem Schlüssel bestätigt
haben.

`juist log show` zeigt, was eine einzelne Änderung bewirkt hat und welche
Schlüssel sie signiert haben. Du gibst sie mit ihrer Nummer an, mit -N vom
Ende her gezählt (`-1` ist die neueste) oder mit dem Anfang ihres Hashes:

```console
$ juist log show 3
   3  change of a device's roles or subnets: vps
      gives vps (nid:QH4T7MWD…) the role relay
      approved by alice, with nid:Kc3vR8dE…
      written 2026-12-02 18:05:41 by the author's clock
      taken in 2026-12-02 18:06:03
      hash MMOPGHJRKJ7DTZ2QWLQ6N5LXGZ4VQ3RJ4M2B7ZPXS2YQFG6C5WDA
```

Jede Änderung wird gegenüber dem Netz beschrieben, wie es direkt davor war.
Eine Änderung der Zugriffsregeln erscheint deshalb als Diff. Ein Checkpoint
und die Änderung, die das Netz angelegt hat, nennen auch sein Schema.

Neben jeder Änderung stehen zwei Zeiten. *written* ist, wann juist beim Autor
sie signiert hat, nach dessen Uhr, ab Schema 28; *taken in* ist, wann dieses
Gerät sie gespeichert hat, nach seiner eigenen Uhr. Beide sind nur zum Lesen
da: Keine Zeit entscheidet, was das Log sagt, eine falsche Uhr oder ein
falsches Datum ändert also nichts am Netz. `juist log verify` prüft das
gesamte Log noch einmal.

## Das Log des Daemons

```sh
journalctl -u juistd
```

Hier steht, was juistd selbst meldet; unter FreeBSD steht es in
`/var/log/juistd.log`. Ein zweites Netz auf demselben Gerät hat einen eigenen
Daemon, `juistd@juist1`, mit eigenem Log, unter FreeBSD
`/var/log/juistd.juist1.log`.

## Fehlersuche

`juist health` gibt Warnungen aus, jeweils mit einer Zeile `hint:` darunter.
Die häufigsten und was du dagegen tun kannst, stehen unter
[Fehlersuche]({{< relref "docs/troubleshooting" >}}).
