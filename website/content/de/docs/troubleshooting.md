---
title: Fehlersuche
linkTitle: Fehlersuche
description: Was juist health meldet, wenn etwas nicht stimmt, was das bedeutet und mit welchem Befehl du es behebst.
lead: Funktioniert etwas nicht, führe zuerst juist health aus. Der Befehl zeigt, worum du dich kümmern musst, und gibt einen Hinweis zur Lösung aus. Hier findest du die häufigsten Fälle.
---

## Wo du nachsiehst

Führe auf dem Gerät, das das Problem hat, Folgendes aus:

```sh
juist health
```

Warnungen beginnen mit `warning:`, und auf die meisten folgt eine Zeile
`hint:` mit dem Befehl, der weiterhilft. Schlichte Zeilen nennen die Geräte,
die dieses nicht erreicht. Eine Leerzeile trennt die einzelnen Punkte. Ist nichts zu tun, steht dort `nothing needs attention`.
`juist status` zeigt den Zustand des Netzes und die Einzelheiten. Jeder lokale
Benutzer darf beide ausführen. Was die einzelnen Zeilen bedeuten, steht unter
[Status und Geräte]({{< relref "docs/status" >}}).

Weitere Einzelheiten stehen im Log des Daemons:

```sh
journalctl -u juistd
```

Unter FreeBSD ist es `/var/log/juistd.log`. Ein zweites Netz auf demselben
Gerät hat einen eigenen Daemon mit eigenem Log: `journalctl -u juistd@juist1`,
unter FreeBSD `/var/log/juistd.juist1.log`.

## Nach Symptom

| Was nicht geht | Wo du nachsiehst |
|---|---|
| `juist status` meldet `not running` | [unten](#not-running) |
| ein Befehl meldet `operator only` oder braucht jedes Mal sudo | [unten](#read-only-to-manage-this-device-) |
| ein anderes Gerät antwortet nicht auf Ping | `juist health`, dann [no answer](#no-answer-from-nas-offline-or-udp41643-blocked) oder [no tunnel traffic](#no-tunnel-traffic-from-nas) unten |
| Ping geht, aber ssh oder ein anderer Dienst hängt | [kein Paarschlüssel](#warning-no-pair-key-with-nas-yet-so-only-juists-own-traffic-passes) in `juist health`, die [Zugriffsregeln]({{< relref "docs/access" >}}#warum-eine-verbindung-nicht-durchkommt) oder die Firewall des anderen Geräts |
| `nas.home.juist` wird nicht aufgelöst | [Namen]({{< relref "docs/names" >}}#fehlersuche) |
| kein Internet, solange ein Exit-Node genutzt wird | [unten](#exit-node--vps-internet-refused-) |
| ein neues Gerät kann nicht beitreten | [Geräte einladen]({{< relref "docs/invites" >}}#fehlersuche) |
| eine Änderung wird nicht wirksam | sie wartet vielleicht auf Stimmen anderer Admins: [Mehrere Admins]({{< relref "docs/admins" >}}#wenn-eine-änderung-einen-weiteren-admin-braucht) |
| ein veröffentlichter Name öffnet sich nicht | [Dienste veröffentlichen]({{< relref "docs/publishing" >}}#fehlersuche) |
| die Android-App zeigt einen Fehler | [Android]({{< relref "docs/android" >}}#fehlersuche) |

## Häufige Probleme

### `not running`

`juist status` meldet `juist0 · not running`, `juistd not running` (unter
FreeBSD, solange juistd nicht aktiviert ist) oder `home · juistd not running`: Der Daemon läuft nicht. Starte ihn:

```sh
sudo systemctl enable --now juistd
```

Für ein zweites Netz auf dem Gerät heißt der Daemon `juistd@juist1`. Unter
FreeBSD startest du ihn als root mit
`sysrc juistd_enable=YES && service juistd start`. Siehe
[Installation]({{< relref "docs/install" >}}).

### `read-only; to manage this device …`

Du bist weder root noch der [Operator]({{< relref "docs/operator" >}}) des
Geräts. Du siehst den Status, mehr nicht. Mach dich
einmalig zum Operator:

```sh
sudo juist set --operator=$USER
```

Siehe [Ohne sudo verwalten]({{< relref "docs/operator" >}}).

### `no answer from nas: offline, or udp/41643 blocked`

Das Gerät `nas` hat nicht geantwortet. Entweder ist es aus oder offline, oder
eine vorgeschaltete Firewall sperrt Port 41643/udp. Prüfe, ob es läuft. Hat
es eine öffentliche Adresse, öffne dort 41643/udp. Siehe
[Relays]({{< relref "docs/relays" >}}).

### `no answer from nas: offline, or not at Tailscale's DERP`

Dasselbe in einem Netz mit Tailscales öffentlichen DERP-Servern, die ein
Gerät mit gesperrtem UDP tragen: `nas` ist offline, oder sein Netz sperrt
Tailscales Server.

### `no tunnel traffic from nas`

`nas` ist bekannt, aber von dort kommt kein Verkehr an. Entweder ist Port
41643/udp gesperrt, oder beide Geräte stehen hinter NAT und es gibt kein
[Relay]({{< relref "docs/relays" >}}). Öffne 41643/udp auf einem Gerät mit öffentlicher
Adresse, wie der Hinweis vorschlägt:

```console
hint: on a device with a public address: sudo ufw allow juist, or firewall-cmd --add-service=juist
```

Oder mach ein solches Gerät mit `juist grant vps relay` zum Relay. Siehe
[Relays]({{< relref "docs/relays" >}}).

Gibt es ein Relay, lautet die Warnung
`no tunnel traffic from nas, though it announces itself`, ohne Hinweis: nas
läuft und teilt mit, wo es erreichbar ist, und doch trägt weder ein direkter
Weg noch ein Relay seinen Verkehr.

### `no device reaches this relay`

Dieses Gerät ist ein Relay, aber kein anderes Gerät kommt bei ihm an.
Wahrscheinlich ist Port 41645 für TCP oder UDP geschlossen. Öffne ihn für
beide auf dem Relay und in jeder vorgeschalteten Firewall, etwa der deines
Hosting-Anbieters:

```sh {device="vps"}
sudo ufw allow juist-relay
```

Mit firewalld: `sudo firewall-cmd --permanent --add-service=juist-relay && sudo firewall-cmd --reload`.
Siehe [Relays]({{< relref "docs/relays" >}}).

### `log sync to nas fails in the tunnel`

Der Tunnel steht, aber der Log-Abgleich, der darin läuft (TCP 41644 auf
`juist0`), bekommt von nas keine Antwort, meist weil eine Firewall dort ihn
verwirft. Die Geräte verpassen dann Änderungen am Netz, auch das Entfernen
von Geräten. Läuft auf nas Linux, lass dort eingehenden Verkehr auf `juist0`
durch, wie der Hinweis vorschlägt:

```console
hint: where it runs Linux: sudo ufw allow in on juist0, or add juist0 to firewalld's trusted zone
```

Liegt es an firewalld auf diesem Gerät, meldet `juist health`
`firewalld blocks juist0` und nennt den passenden Befehl. Siehe
[Relays]({{< relref "docs/relays" >}}).

### `firewalld blocks udp/41643, which the router maps to this device`

Der Router hat für dieses Gerät per UPnP, NAT-PMP oder PCP einen Port
geöffnet, aber firewalld hier verwirft, was darauf ankommt, sodass die anderen
dieses Gerät trotzdem nicht direkt erreichen. Lass den Port durch, wie der
Hinweis vorschlägt:

```console
hint: sudo firewall-cmd --permanent --zone=public --add-service=juist && sudo firewall-cmd --reload
```

Kann juist die Ports der Zone nicht lesen, etwa ohne root unter der
Server-Policy von firewalld, sagt ein Hinweis `firewalld may block`; `juist
status` zählt ihn nicht mit, und `sudo juist health` sagt, ob firewalld den
Port sperrt.
Mit ufw `sudo ufw allow juist`; die Regeln von ufw kann juist nicht lesen,
deshalb warnt es dort nicht.

### `warning: log sync fails: nas runs a newer juist`

Auf nas läuft eine neuere Version von juist, deren Änderungen diese nicht
lesen kann. Bis du juist auf diesem Gerät aktualisierst, verpasst es
Änderungen am Netz.

### `warning: log sync to nas fails`

Der Tunnel steht und der Log-Abgleich erreicht nas, scheitert aber. Warum,
steht im Log von juistd.

### `no device may relay`

Das Netz hat mehr als zwei Geräte, aber keines davon darf Verkehr
weiterleiten. Geräte hinter strengen NATs brauchen ein Relay. Gib auf dem
Gerät eines Admins einem Gerät mit öffentlicher Adresse die Rolle:

```sh
juist grant vps relay
```

Siehe [Relays]({{< relref "docs/relays" >}}).

### `warning: no relay on 443/tcp`

Dieses Gerät sendet nur HTTPS und erreicht die anderen deshalb nur über ein
Relay, das einen öffentlichen Namen auf Port 443 bedient. Ein solches gibt es
nicht. Gib einem Relay einen öffentlichen Namen, indem du auf dem Relay
Folgendes ausführst:

```sh
sudo juist set --relay-name relay.example.org
```

Lässt das Netz mehr als HTTPS hinaus, genügt auch
`sudo juist set --https-only=false`. Siehe
[Nur HTTPS]({{< relref "docs/https-only" >}}). Hat ein Relay einen Namen und
die Warnung bleibt, gibt sich der Server unter diesem Namen nicht als dieses
Relay zu erkennen. Prüfe das DNS des Namens.

### `warning: juistd may bind ports below 1024, but no relay here uses 443`

juistd durfte Port 443 belegen, damit ein Relay seinen öffentlichen Namen
bedienen kann. Der Name ist weg, das Recht aber geblieben, etwa weil der Name
ohne root entfernt wurde und das Recht deshalb nicht entzogen werden konnte.
Entzieh es, wie der Hinweis sagt:

```sh
sudo /usr/lib/juist/relay.sh off
```

Auch `juist reset` entzieht es. Siehe [Relays]({{< relref "docs/relays" >}}).

### `Freshness  expired; vouchers only`

48 Stunden lang waren zu wenige
[Voucher]({{< relref "docs/how-it-works" >}}#freshness-and-vouchers)
erreichbar. Bis
wieder genug bestätigen, hält dieses Gerät nur Tunnel zu Vouchern, und sein
Zustand lautet `limited`. Bring einen Voucher wieder online. Damit es nicht
wieder passiert, mach nur Geräte zu Vouchern, die ständig laufen, und nimm
einen mehr, als du brauchst. Siehe [Geräte entfernen]({{< relref "docs/remove" >}}).

### `warning: freshness ends in 20h unless 2 vouchers vouch again`

Seit einem Tag haben weniger Voucher bestätigt als nötig. Ist die genannte
Zeit abgelaufen, wird dieses Gerät wie oben beschrieben `limited`. Bring vorher einen Voucher wieder
online.

### `warning: nas runs an older juist, unreachable until updated`

Das Netz wurde aktualisiert, und auf nas läuft noch eine Version von juist
von vor dem Upgrade. Bis du juist auf nas aktualisierst, erreicht nichts von
deinem Verkehr nas, und nichts von seinem dich. Sein Tunnel trägt nur die
Änderungen am Netz, damit nas dir dasselbe melden kann. `juist devices` zeigt
es als `outdated`. Hat nas gar keinen Tunnel zu diesem Gerät, weil seine
Version kein Gerät kennt, das nach dem Upgrade beigetreten ist, zeigt es
`no answer`.

### `warning: no pair key with nas yet, so only juist's own traffic passes`

Der Tunnel zu nas steht und der Log-Abgleich erreicht es, aber die beiden
Geräte haben ihren eigenen Paarschlüssel noch nicht fertig vereinbart. Bis
dahin trägt der Tunnel nur die Änderungen am Netz und nichts von deinem
Verkehr, und `juist devices` zeigt `no pair key`. Bleibt die Warnung bestehen,
sieh im Log von juistd auf beiden Geräten nach, etwa ob Speicherplatz oder
Dateirechte das Schreiben von `pairs.secret` verhindern oder nas noch keine
Ankündigung dieses Geräts empfangen hat.

### `warning: nas runs an older juist and applies no changes until updated`

Das Netz wurde aktualisiert, und auf nas läuft noch eine Version von juist
von vor dem Upgrade. nas bleibt erreichbar, übernimmt aber keine Änderung am
Netz, bis du juist auf nas aktualisierst, auch kein Entfernen. Auf nas warnt
`juist status`, dass bis zur Aktualisierung keine Änderungen übernommen
werden. Siehe [juist aktualisieren]({{< relref "docs/updating" >}}).

### `warning: this change builds on juistd's view of the log, …`

Du entfernst ein Gerät oder einen Admin-Schlüssel oder entziehst Befugnisse,
während juistds Sicht auf das Netz veraltet ist: Kein Voucher hat sie zuletzt
bestätigt. Eine Änderung, die Befugnisse entzieht, kann sich gegen
Änderungen durchsetzen, die inzwischen gemacht wurden und die dieses Gerät
nicht kennt, und sie rückgängig machen; unterliegt sie ihnen, nennt `juist
status` sie, damit ein Admin sie wiederholt. Kann die Änderung warten, bring das Gerät zuerst
wieder in Kontakt mit einem Voucher. Kann sie es nicht, etwa bei einem
gestohlenen Gerät, führe sie aus und wiederhole, was sie rückgängig macht.

### `warning: nas fell too far behind to reach this device`

nas war für mehr Änderungen offline, als dieses Gerät Schlüssel aufbewahrt.
nas kann den Stand von einem Gerät nachholen, das diese Schlüssel noch hat,
meist von einem, das ebenso lange offline war. Sonst nimm nas mit einer neuen
Einladung wieder ins Netz auf. Die Warnung nennt nur Geräte, die laufen. Ein
Gerät, das offline ist, erscheint stattdessen als offline.

### `warning: log: rollback alarm: the chain went back from epoch 4 to 3, …`

Zwei Admins haben das Netz gleichzeitig geändert, und die Änderungen, die
dieses Gerät zuerst übernommen hat, sind den anderen unterlegen. Die
Änderungen zu übernehmen, die sich durchgesetzt haben, brächte das
Gruppengeheimnis des Netzes auf ein älteres zurück. Das tut dieses Gerät nie,
denn ein entferntes Gerät kann es kennen. Darum bleiben alle Tunnel unten,
doch das Gerät empfängt weiter Änderungen, Entfernungen eingeschlossen. Ein
Admin wiederholt die verlorenen Änderungen oder führt
`juist rotate group-secret` aus. Sobald diese Änderung
das Gerät erreicht, verbindet es sich wieder.

### `warning: this device fell too far behind to catch up`

Das Gerät war offline, während sich das Netz änderte, und die anderen Geräte
haben den Teil des Logs verworfen, den es noch gebraucht hätte. Das tun sie,
sobald sie jedes Gerät darüber hinaus gesehen haben. Lade es neu ein: Ein
Admin ruft `juist invite` auf, und das Gerät tritt mit dem Link bei, den
das ausgibt. Seine Schlüssel und sein Name bleiben. Ein getippter Code kann
das Log des Geräts nicht ersetzen. Meldet der Beitritt, dass die
Kette dieses Log nicht fortsetzt, hat entweder nichts in dem Teil, den die
anderen verworfen haben, das Gruppengeheimnis gewechselt, und das Gerät kann
nicht erkennen, dass das Log der Einladung neuer ist. Oder dieser Teil hat
einen Admin-Schlüssel hinzugefügt, dessen Stimmen erhöht, ihn einer anderen
Person gegeben, einer Person erlaubt, mit weniger ihrer Schlüssel zu
signieren, oder das Quorum gesenkt, was das Gerät nicht von einem entfernten
Admin-Schlüssel unterscheiden kann, der zurückkehrt. Führe `juist reset` aus
und tritt dann bei. Ein Gerät, dessen Log unter einem Fork-Alarm steht,
übernimmt das Log keiner Einladung, bis die Admins den Fork auflösen;
`juist reset` und ein Beitritt fangen stattdessen von vorn an.

### `juistd: conn: the data plane closed itself: …; starting it anew`

Eine Zeile in juistds Log: Das Tunnelgerät unter juistd ist ausgefallen,
meist nachdem der Rechner hing, etwa weil der Speicher voll war. juistd
startet den Tunnel von selbst neu, höchstens alle 10 Sekunden; bis dahin
warnt `juist health` womöglich `data plane refused the device set`. Kommt
die Zeile immer wieder, finde heraus, was den Rechner hängen lässt.

### `removed`

Dieses Gerät gehört nicht mehr zum Netz. Willst du es weiter nutzen, tritt
mit einer neuen Einladung bei, oder fang von vorn an:

```sh
juist reset
```

Siehe [Geräte entfernen]({{< relref "docs/remove" >}}) und
[Einladungen]({{< relref "docs/invites" >}}).

### `no IPv4 on this host`

Dieses Gerät ist in zwei Netzen, deren IPv4-Bereiche sich überschneiden. Das
zweite funktioniert dann nur über IPv6. Verschieb eines der beiden in einen
anderen Bereich, zum Beispiel:

```sh
juist network renumber work 10.7.0.0/24
```

Siehe [Mehrere Netze]({{< relref "docs/networks" >}}).

### `Exit node  vps, internet refused: …`

Dieses Gerät leitet seinen Internetverkehr über den Exit-Node `vps`, kann ihn
aber gerade nicht nutzen, etwa weil `vps` nicht erreichbar ist. juist blockiert
den Verkehr dann, statt ihn direkt zu verschicken. Mach `vps` wieder
erreichbar, oder geh wieder direkt ins Internet:

```sh
juist exit off
```

Siehe [Exit-Nodes]({{< relref "docs/exit-nodes" >}}).

### `this device does not serve: IP forwarding is off …`

Dieses Gerät soll ein Exit-Node sein, aber der Rechner leitet keinen Verkehr
weiter. Führe dort noch einmal folgenden Befehl aus. Er richtet den Rechner
mit sudo ein:

```sh
juist exit serve
```

Siehe [Exit-Nodes]({{< relref "docs/exit-nodes" >}}).

### `DNS goes to …, outside the tunnel: systemd-resolved refused juistd …`

Du nutzt einen Exit-Node, aber systemd-resolved hat juistd nicht erlaubt,
DNS durch den Tunnel zu leiten. Die Anfragen gehen also direkt ins Internet.
Das juist-Paket bringt eine polkit-Regel mit, die juistd das erlaubt, sofern
polkit läuft. Installiere juist deshalb als Paket, und polkit, wo die Zeile
auf `polkit is not installed` endet, wie der Hinweis sagt. Siehe
[Installation]({{< relref "docs/install" >}}) und
[Namen]({{< relref "docs/names" >}}).
