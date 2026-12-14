---
title: Sicherheit im Überblick
linkTitle: Sicherheit
description: Wem juist vertraut und wem nicht, wo die Schlüssel liegen und welche Schwächen es bewusst in Kauf nimmt.
lead: Was juist schützt, worauf es sich verlässt und wo seine Grenzen liegen, verständlich auch ohne Sicherheitswissen. Ein Sicherheitsaudit gab es für juist bisher nicht.
---

Wie agentisch geschriebener Code geprüft wird und was diese Prüfungen belegen:
[Qualitätssicherung]({{< relref "docs/quality-assurance" >}}).

## Wer entscheidet

Bei juist entscheidet kein Server in der Mitte, wer zum Netz gehört. Das tun
deine Admins, indem sie Änderungen signieren, und jedes Gerät prüft diese
Änderungen selbst. Hier erfährst du, was daraus folgt: wem du vertrauen musst,
wo die Schlüssel liegen und was juist nicht leisten kann.

Die vollständige Analyse mit allen verbleibenden Schwächen steht im
[Bedrohungsmodell](https://github.com/nning/juist/blob/main/docs/02-threat-model.md)
(auf Englisch).

## Wem du vertrauen musst

- Deinen Admins, aber nur gemeinsam. Jede Änderung, etwa das Aufnehmen oder
  Entfernen eines Geräts, braucht das Quorum, also so viele Admin-Stimmen, wie
  das Netz verlangt. Wer weniger Stimmen hat, kann allein nichts ändern, und
  das Log hält fest, wer welche Änderung signiert hat.
- Dem Anfang des Netzes. Jedes Gerät prüft jede Änderung im
  [Mitgliederlog]({{< relref "docs/how-it-works" >}}#the-membership-log)
  zurück bis zur allerersten, die beim Anlegen des Netzes entstanden ist,
  oder bis zu einem Checkpoint, den die Admins signiert haben.
- Jedem Mitglied, so weit die [Zugriffsregeln]({{< relref "docs/access" >}})
  es hereinlassen. Ohne Zugriffsregeln erreicht ein aufgenommenes Gerät durch
  den Tunnel jeden Port jedes anderen Mitglieds. Mit ihnen weist jedes Gerät
  ab, was keine Regel durchlässt, egal was der Absender tut.
- Einem Exit-Node, soweit es um den Verkehr geht, den er weiterleitet. Was du
  über einen [Exit-Node]({{< relref "docs/exit-nodes" >}}) ins Internet
  schickst, kann er mitlesen, genau wie jeder VPN-Anbieter.

## Wem du nicht vertrauen musst

- Den Wegen dazwischen. Jede Änderung ist signiert und wird von jedem Gerät
  geprüft, egal auf welchem Weg sie ankam. Den Verkehr zwischen Mitgliedern
  verschlüsselt WireGuard.
- Den öffentlichen Helfern. Der öffentliche BitTorrent-DHT und die
  STUN-Server helfen Geräten, einander zu finden. Sie können eine Verbindung
  verzögern, aber weder ändern, wer zum Netz gehört, noch Verkehr mitlesen.
  Sie sehen allerdings die Adressen der Geräte, die sie nutzen, und der DHT
  sieht, welche davon einander suchen. Geräte fragen zuerst die Relays des
  Netzes, und von den Geräten, die einander erreichen, fragt nur eines den
  DHT.
- Dem Relay. Ein [Relay]({{< relref "docs/relays" >}}) ist eines deiner
  eigenen Mitglieder. Nur Mitglieder können es nutzen, und es sieht nur
  verschlüsselten WireGuard-Verkehr.
- Tailscales öffentlichen DERP-Servern, wenn das Netz sie wählt, wie eines,
  das die Android-App anlegt: Auch sie sehen nur verschlüsselten
  WireGuard-Verkehr, aber dazu die öffentliche Adresse jedes Geräts und welche
  Geräte wann wie viel miteinander austauschen
  ([Relays]({{< relref "docs/relays" >}}#public-derp)).
- Dem Daemon, wenn es ums Signieren geht. juistd bekommt nie einen
  Admin-Schlüssel. Auch ein kompromittierter juistd kann also keine Änderungen
  signieren.

## Wo die Schlüssel liegen

- Admin-Schlüssel liegen in deinem Keystore `~/.config/juist`, und zwar auf
  jedem Rechner, von dem aus du Änderungen bestätigst. Kopiere nie einen
  Schlüssel. Hast du zwei Laptops, erzeugst du auf jedem einen eigenen. Jedes
  Netz bekommt seinen eigenen Schlüssel, ein verlorener oder gestohlener
  Schlüssel betrifft also nur ein Netz.
- Die Schlüssel des Geräts selbst verwahrt juistd. Unter Linux legt das Paket
  sie in `/var/lib/juist` ab, und juistd läuft unter einem eigenen Benutzer
  und hat nur `CAP_NET_ADMIN`. Auf einem Telefon versiegelt die
  [Android-App]({{< relref "docs/android" >}}) sie mit einem Schlüssel, den
  der Android-Keystore hält.
- Der Befehl `juist` signiert nur, was er aus seiner eigenen geprüften Kopie
  des Logs nachvollzogen hat, ganz gleich, worum juistd ihn bittet.
- Das Break-glass-Geheimnis, das `juist create` einmal anzeigt und nirgends
  speichert, beendet das Netz endgültig, ganz ohne Admin. Bewahre es offline
  auf, getrennt von den Admin-Schlüsseln: Wer einen Tresor mit beidem hat,
  kann das Netz lenken und es beenden.

## Wovor Einladungen schützen

Ein neues Gerät tritt mit einer [Einladung]({{< relref "docs/invites" >}})
bei. Sie schützt vor drei Dingen:

- Vor Raten. Mit einem Code gibt es genau einen Versuch, und der muss aus dem
  LAN kommen. Ein Link enthält ein 128-Bit-Geheimnis, das viel zu lang zum
  Raten ist.
- Vor jemandem, der sich dazwischenschaltet. Bevor etwas signiert wird,
  vergleicht der Admin vier Wörter mit dem neuen Gerät. Sie decken jeden
  Schlüssel des neuen Geräts ab und sind so gewählt, dass ein Angreifer
  dazwischen nicht nach passenden Wörtern suchen kann. Damit sie
  übereinstimmen, brauchen beide Geräte dieselbe Version von juist.
- Vor einem kompromittierten Daemon auf dem einladenden Gerät. Der Link bindet
  das neue Gerät an die Signatur des einladenden Admins. Dieser Daemon kann es
  also nicht in ein Netz locken, das er selbst kontrolliert. Ein Code hat
  keinen solchen Anker: Das neue Gerät vertraut dem Netz, das sein Daemon ihm
  beim ersten Mal zeigt.

## Ein Gerät entfernen

`juist remove phone` nimmt ein Gerät aus dem Netz. Dabei wird das
Gruppengeheimnis erneuert, mit dessen Hilfe die Mitglieder einander finden.
Jedes Mitglied baut seinen Tunnel zu dem Gerät ab, sobald es davon erfährt.
Mehr dazu unter [Ein Gerät entfernen]({{< relref "docs/remove" >}}).

Die Grenze: Ein Mitglied, das vom Rest abgeschnitten ist, erfährt erst spät
davon und behält bis dahin seinen Tunnel zum entfernten Gerät. Die Frische
begrenzt das auf 48 Stunden. Hat sich so lange kein Voucher für ein Mitglied
verbürgt, behält es nur noch Tunnel zu Vouchern. Mit
`juist admins vouchers M` hält diese Grenze auch dann, wenn M − 1 Voucher
lügen. Mehr dazu unter
[Frische]({{< relref "docs/how-it-works" >}}#freshness-and-vouchers).

Ein verlorenes oder gestohlenes Gerät bleibt Mitglied, bis du es entfernst.
Entferne es also, sobald du den Verlust bemerkst.

## Was juist bewusst in Kauf nimmt

Ohne Server in der Mitte ist manches schwächer. Unter
[Trade-offs]({{< home "trade-offs" >}}) steht zu jedem Punkt, was passieren
kann, warum juist das hinnimmt und was du dagegen tun kannst. Kurz gefasst:

- Gehen so viele Admin-Schlüssel verloren, dass kein Quorum mehr
  zusammenkommt, ist das Netz nicht mehr zu retten. Setze deshalb mehr Admins
  ein, als das Quorum braucht.
- Stehen alle Geräte eines Netzes hinter symmetrischem NAT, braucht es ein
  Mitglied als Relay.
- Der öffentliche DHT und die STUN-Server sehen die Adressen der Geräte, die
  sie nutzen. Hat ein Gerät die Spur eines anderen verloren und weiß kein
  Relay, wo es ist, sucht es im DHT. Der DHT sieht dann, dass zwei Adressen zu
  einem Netz gehören, aber nicht zu welchem und nicht, wem sie gehören. Mit
  einem eigenen Relay kommt juistd ohne sie aus.

## Post-Quantum

Ein künftiger Quantencomputer oder ein klassischer Bruch von RSA oder
elliptischen Kurven könnte heute übliche Verschlüsselung brechen und heute
übliche Signaturen fälschen, und heute mitgeschnittener Verkehr ließe sich
dann entschlüsseln. juist schützt vor beidem:

- Jeder WireGuard-Handshake mischt einen Preshared Key ein. Zwei Geräte bauen
  ihren Tunnel zuerst mit einem Schlüssel auf, der aus dem Gruppengeheimnis
  des Netzes abgeleitet ist, und mit diesem Schlüssel trägt der Tunnel nur den
  Log-Abgleich — nichts von deinem Verkehr außer dem Rest eines Pakets, das
  für den Weg zu groß ist und dessen erstes Fragment er verwirft. Sobald sie
  sich abgeglichen und beide einen Paarschlüssel bestätigt haben, setzen sie
  die Sitzung auf diesen Schlüssel zurück, was den Tunnel etwa fünf Sekunden
  und mitunter eine halbe Minute anhalten kann, und lassen Verkehr durch:
  Eines versiegelt ein Geheimnis an den Empfängerschlüssel des anderen
  (ML-KEM-1024 mit P-384) und zieht für diesen Austausch allein einen
  ML-KEM-1024- und einen [FrodoKEM-976](https://frodokem.org/)-Schlüssel, die
  es vergisst, sobald er beantwortet ist; das andere kapselt an jeden davon
  ein Geheimnis. Der Paarschlüssel nimmt alle drei auf und hält daher, solange
  ML-KEM oder FrodoKEM hält, die auf verschiedenen Problemen beruhen. Dieser
  Schlüssel erneuert sich
  mit jeder Änderung der Mitglieder ohne Unterbrechung des Tunnels, und ein
  später gestohlenes Gerät gibt nur seinen aktuellen und seinen vorigen
  Schlüssel preis. Ältere löscht juist, überschreibt sie aber nicht: Wer freie
  Blöcke der Platte, einen Snapshot, ein Backup oder den Swap liest, kann noch
  einen finden.
- Gruppengeheimnisse sind mit ML-KEM-1024 und P-384 zusammen versiegelt.
- Jede Änderung am Netz und jede Nachricht, die Geräte füreinander
  signieren, ist mit ML-DSA-87 signiert; Ed25519 allein wird abgewiesen. Die
  einzige Ausnahme sind Kopien der Ankündigung eines Geräts aus dem DHT, von
  einem Relay oder aus dem LAN, die nicht mehr sagen als, wo das Gerät zu
  erreichen ist.
- Der ML-DSA-Schlüssel jedes Geräts und jedes Admins leitet sich aus dem
  Schlüssel ab, den es schon hat, also deckt dessen Backup ihn mit ab.
- Der Beitritt vereinbart nach der Prüfung von Code oder Link einen Schlüssel
  mit ML-KEM-1024. Wer einen Beitritt mitschneidet und später elliptische
  Kurven bricht oder einen Quantencomputer hat, erfährt daraus nichts, solange
  er nicht auch ML-KEM bricht.
- Relays und juists übrige Enden nehmen nur TLS 1.3 mit X25519 und
  ML-KEM-768 an, und Geräte, die nur HTTPS erreichen, verlangen es.
  Verbindungen durch den Ingress vereinbaren ihren Schlüssel so, wo immer die
  Gegenseite es anbietet, wie aktuelle Browser es tun.

Jeder Tunnel, der deinen Verkehr trägt, ist durch einen Paarschlüssel zwischen
seinen beiden Geräten geschützt. Ein Gerät mit einer älteren Version oder
eines, das noch keinen Paarschlüssel vereinbart hat, bekommt nichts von deinem
Verkehr: `juist health` warnt, und `juist devices` zeigt `outdated` oder
`no pair key`.

Ein Netz, das vor juist 0.37 angelegt wurde, nutzt ML-DSA-44, ML-KEM-768 und
kein FrodoKEM, bis es in zwei Schritten von `juist log upgrade` umgestellt
ist: Im ersten kündigt jedes Gerät seine neuen Schlüssel an; der zweite
übernimmt sie, sobald jedes Gerät das getan hat, braucht jeden
Admin-Schlüssel und nicht nur ein Quorum und stellt das ganze Netz auf einmal
um. `juist log upgrade` nennt die Geräte und Admin-Schlüssel, auf die es noch
wartet. Ab dem ersten Schritt hat ein Netz höchstens 256 Geräte.

Die Grenze: Wer ein Gerät stiehlt und X25519 bricht (oder einen
Quantencomputer hat), liest, was dieses Gerät noch lesen kann. Vom heute
mitgeschnittenen Verkehr seiner eigenen Tunnel ist das, was seit der
vorletzten Änderung der Mitglieder gesendet wurde, und was an ein Gerät mit
einer Version vor Schema 26 ging. Signaturen und das Gruppengeheimnis beruhen
allein auf ML-DSA und ML-KEM: Wer diese bricht, fälscht Änderungen und liest,
was das Gruppengeheimnis schützt, nicht aber die Paarschlüssel, die FrodoKEM
weiter hält. Entferne ein verlorenes Gerät sofort.

juist liest Netze, deren Log auf Schema 25 oder später beginnt, in denen
jede Änderung so signiert ist. Ein Netz, dessen Log darunter beginnt, liest
es nicht mehr: Seine Admins legen es neu an, und seine Geräte treten dem
neuen bei.

Die `SHA256SUMS` eines Releases ist neben Ed25519 mit SLH-DSA signiert, einer
hashbasierten Signatur; das Installationsskript prüft auf einem Mac beide
([Den Download prüfen]({{< relref "docs/install" >}}#verifying-a-download)).

Was klassisch bleibt: das HTTPS, über das das Installationsskript kommt,
Schlüssel der Paket-Repositorys und das Zertifikat der Android-APK; der SPAKE2-Schritt einer
Einladung gegen einen aktiven Angreifer, der ihn während der Einladung bricht
(das Vergleichen der vier Wörter erkennt es, `juist invite --yes` nicht); das
TLS-Zertifikat eines Relays und ACME-Kontoschlüssel, da einem Relay nur das
Weiterreichen von Verkehr anvertraut ist; sowie Discovery-Hinweise,
Pfadproben und DHT-Einträge, die Anwahlversuche verzögern oder umlenken, aber
weder Verkehr lesen noch die Mitgliedschaft ändern können. Ein Proxy, der TLS
ohne ML-KEM beendet, kann ein Gerät, das nur HTTPS erreicht, nicht tragen.

## Gut zu wissen

- Unter Linux, FreeBSD und macOS verwirft juist Verkehr, der die
  juist-Adressen eines Geräts nicht durch den Tunnel erreicht, und Verkehr,
  der vorgibt, von einem Mitglied zu kommen, aber aus dem LAN eintrifft. Ein
  Container auf dem Gerät erreicht dessen eigene juist-Adresse deshalb nicht
  mehr. Unter FreeBSD und macOS geschieht das in pf; lädt der Rechner eigene
  pf-Regeln, die juists Regeln auslassen, geht das nicht, und
  `juist health` sagt es. Dienste sollten trotzdem selbst prüfen, wer sich
  verbindet.
- `juist log` zeigt jede Änderung am Netz und wer sie bestätigt hat.

## Eine Schwachstelle melden

Melde sie vertraulich über **Report a vulnerability** im
[Security-Tab des Repositorys](https://github.com/nning/juist/security), nicht
in einem öffentlichen Issue. Du bekommst innerhalb einer Woche eine Antwort,
und ein Fix erscheint, bevor die Einzelheiten veröffentlicht werden.
