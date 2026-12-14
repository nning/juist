---
title: juist
description: Ein Peer-to-Peer-Mesh-VPN ohne Koordinationsserver. WireGuard überträgt den Verkehr, und wer zum Netz gehört, steht in einem Log, das deine Admins signieren.
headline: Ein Mesh-VPN ohne Koordinationsserver
lead: WireGuard überträgt den Verkehr. Wer zum Netz gehört, steht in einem Log, das deine Admins signieren, und jedes Gerät prüft dieses Log selbst.
links:
  - {label: Funktionen, anchor: features}
  - {label: Trade-offs, anchor: trade-offs}
  - {page: docs/architecture}
  - {page: docs/compare}
  - {page: docs}
---

{{< rules >}}
Kein Server in der Mitte
: Geräte finden einander im LAN, über andere Mitglieder oder über den öffentlichen BitTorrent-DHT. Sie kommen durch NAT, und wo das nicht klappt, springt ein Relay ein, das auf einem deiner eigenen Geräte läuft, oder, wenn das Netz es wählt, Tailscales öffentliche DERP-Server.

Änderungen brauchen deine Admins
: Um ein Gerät aufzunehmen oder zu entfernen, braucht es ein Quorum von Admins, jeder mit einem Schlüssel auf seinen eigenen Geräten. Die Schlüssel bleiben im Keystore, der Daemon bekommt sie nie.

Fail-closed
: Hat ein Netz Voucher und haben sich 48 Stunden lang zu wenige für ein Gerät verbürgt, behält es nur Tunnel zu Vouchern. Ein entferntes Gerät bleibt so nicht verbunden.
{{< /rules >}}

## Das erste Netz

Auf dem ersten Gerät legst du mit `juist create` ein Netz an. `juist invite`
gibt dann einen Code fürs LAN und einen Link für alle anderen Fälle aus, und
das neue Gerät tritt mit einem von beiden bei. Anschließend zeigen beide
Geräte vier Wörter. Erst wenn du sie verglichen hast, wird das Gerät
aufgenommen.

```console {device="laptop"}
$ juist create home
created network "home"
$ juist invite
invite to "home", expires in 1h; on the new device:

  juist join 'juist:Kx7q…@192.168.1.20:41642'

  juist join 42-drumbeat-tolerance-glucose  # same LAN

nas wants to join; compare with the words it shows:
  atlas-amulet-banjo-asteroid
same? [y/N] y
admitting nas (nid:fcRW83T_…)
admitted nas at 198.18.36.2
nas joined
```

## Funktionen {#features}

Gedacht für Netze mit bis zu etwa 100 Geräten und wenigen Admins. Ein Netz fasst höchstens 256 Geräte.

{{< features >}}

## Dienste veröffentlichen {#publishing}

Dienste auf deinen Mitgliedern, etwa auf dem NAS zu Hause, kannst du unter
einem Namen im Internet erreichbar machen. Ein Gerät mit öffentlicher Adresse,
der Ingress, liest den Namen, den der Client anfragt, und reicht die
Verbindung durch den Tunnel weiter. TLS endet erst beim Mitglied, der Ingress
bekommt den Inhalt also nie zu sehen.

{{< flow publish >}}

Wie du das einrichtest, steht im [Handbuch]({{< relref "docs/publishing" >}}).

## Trade-offs {#trade-offs}

Ohne Server in der Mitte ist manches schwächer als mit einem. Zu jedem Punkt
steht hier, was passieren kann, warum juist das in Kauf nimmt und was du
dagegen tun kannst. Die vollständige Liste steht in [02-threat-model.md](https://github.com/nning/juist/blob/main/docs/02-threat-model.md).

### Mitgliedschaft

{{< trade title="Entfernen wirkt nicht überall sofort" knob="juist admins vouchers M" >}}
Was passiert
: Ist ein Gerät vom Netz abgeschnitten, hält es Tunnel zu einem entfernten Gerät, bis es davon erfährt.

Warum juist das hinnimmt
: Es gibt keinen Server, den jedes Gerät fragen könnte. Die Frische setzt dem eine Grenze: Hat sich 48 Stunden lang kein Voucher für ein Gerät verbürgt, behält es nur noch Tunnel zu Vouchern.

Was du tun kannst
: Geräte, die ständig laufen, zu Vouchern machen und M von ihnen verlangen. Dann hält die Grenze auch, wenn M − 1 von ihnen lügen. Ein neues Netz hat keine Voucher und damit keine Grenze.
{{< /trade >}}

{{< trade title="Ein verlorenes Quorum ist endgültig" knob="mehr Admins, als das Quorum braucht" >}}
Was passiert
: Bleiben weniger als k Admin-Schlüssel übrig, lässt sich keine Änderung mehr signieren, nie wieder.

Warum juist das hinnimmt
: Jeder Weg am Quorum vorbei stünde auch Angreifern offen.

Was du tun kannst
: Mehr Admins einsetzen, als das Quorum braucht, jeden mit eigenen Geräten.
{{< /trade >}}

### Erreichbarkeit

{{< trade title="Symmetrisches NAT überall braucht ein Relay" knob="juist grant vps relay" >}}
Was passiert
: Stehen alle Geräte hinter symmetrischem NAT, kommt kein direkter Tunnel zustande.

Warum juist das hinnimmt
: Das Relay ist eines deiner eigenen Mitglieder und sieht nur verschlüsselten WireGuard-Verkehr.

Was du tun kannst
: Einem Gerät mit öffentlicher Adresse die Rolle `relay` geben.
{{< /trade >}}

{{< trade title="Öffentliche Helfer sehen Adressen" knob="--no-dht --no-stun" >}}
Was passiert
: Der öffentliche BitTorrent-DHT und die STUN-Server sehen die Adressen der Geräte, die sie nutzen, ebenso Tailscales DERP-Server, wenn das Netz sie wählt.

Warum juist das hinnimmt
: juist vertraut nichts, was sie liefern. Ein kompromittierter Helfer kann Verbindungen verzögern, aber nicht ändern, wer zum Netz gehört.

Was du tun kannst
: juistd ohne sie betreiben, Tailscales DERP-Server mit `juist network derp off` abschalten und den Geräten selbst Adressen mitgeben, unter denen sie sich erreichen.
{{< /trade >}}

### Kryptographie

{{< trade title="Ein neuer Tunnel wartet auf den Schlüssel des Paars" knob="keine Einstellung" >}}
Was passiert
: Zwei Geräte vereinbaren ihren eigenen Schlüssel einen Log-Abgleich nach dem Aufbau ihres Tunnels. Bis beide ihn bestätigt haben, trägt der Tunnel nur den Log-Abgleich, und dein Verkehr wartet.

Warum juist das hinnimmt
: Der erste Handshake nutzt einen Schlüssel aus dem Gruppengeheimnis, das jedes Mitglied dieser Epoche hat. Erst auf den eigenen Schlüssel des Paars aus ML-KEM-1024 und FrodoKEM-976 zu warten hält andere Mitglieder und entfernte Geräte auch dann draußen, wenn elliptische Kurven gebrochen werden.

Was du tun kannst
: Nichts; es dauert einen Log-Abgleich zwischen den beiden, und `juist health` warnt, falls ein Tunnel ohne Paarschlüssel bleibt.
{{< /trade >}}
