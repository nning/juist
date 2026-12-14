---
title: juist aktualisieren
linkTitle: juist aktualisieren
description: Eine neue Version auf jedem Gerät installieren und das Netz auf ein neues Schema heben, sobald alle sie haben.
lead: Um juist zu aktualisieren, installierst du das Paket der neuen Version auf jedem Gerät. Manche Versionen bringen außerdem ein neues Format für das Log des Netzes mit. Darauf wechselt das Netz erst, wenn ein Admin juist log upgrade ausführt, nachdem jedes Gerät die neue Version hat.
---

## Eine neue Version installieren

Das neue Paket installierst du genauso wie das erste
([Installieren]({{< relref "docs/install" >}})). Schlüssel, Netze und
Einstellungen des Geräts bleiben erhalten.

Aus der
[Paketquelle]({{< relref "docs/install" >}}#from-the-package-repository)
installiert, aktualisiert sich juist mit dem System: `sudo apt update && sudo
apt upgrade` unter Debian und Ubuntu, `sudo dnf upgrade` unter Fedora und
`pkg upgrade` als root unter FreeBSD, gefolgt von den Neustarts unten. Ein
Paket aus einem Release installierst du erneut:

{{< step on="einem Gerät mit Debian oder Ubuntu" >}}
```sh
curl -LO https://github.com/nning/juist/releases/latest/download/juist_amd64.deb
sudo apt install ./juist_amd64.deb
```

Das Paket startet juistd neu, und `juist-ingress` und `juist-serve`, wo sie
laufen. Unter Fedora macht `sudo dnf install` mit dem neuen RPM dasselbe.
{{< /step >}}
{{< step on="einem Gerät mit FreeBSD" >}}
Installiere das Paket als root und starte den Daemon danach selbst neu, weil
pkg das nicht kann:

```sh
pkg add https://github.com/nning/juist/releases/latest/download/juist-freebsd15-amd64.pkg
service juistd restart
```

Das startet die Daemons aller Netze auf dem Gerät neu. Wo sie laufen,
startest du auch `juist_ingress` und `juist_serve` neu. Bis dahin laufen die
alten Daemons weiter.
{{< /step >}}

Geräte mit unterschiedlichen Versionen arbeiten weiter zusammen, solange das
Netz auf seinem Schema bleibt. Du kannst sie also eins nach dem anderen
aktualisieren. Werden Admin-Schlüssel entfernt, das Quorum angehoben oder
einem Admin Stimmen genommen, während gleichzeitig andere Änderungen
entstehen, oder folgen einer von zwei gleichzeitigen Änderungen zwei
Checkpoints, können zwei Versionen diese Änderungen unterschiedlich
auflösen. Lass Geräte deshalb nicht lange auf einer älteren Version. Ein
Admin-Gerät mit einer älteren Version zeigt eine auf Stimmen wartende
Änderung, die eine neuere weitergegeben hat, unter Umständen nicht an.
Aktualisiere die Geräte mit Admin-Schlüsseln deshalb zusammen, oder stimme
einer solchen Änderung mit ihrer Datei zu. Auf einem
Telefon installierst du die neue APK über die alte, oder F-Droid aktualisiert
sie ([Android]({{< relref "docs/android" >}}#die-app-installieren)).

## Das Schema

Jedes Gerät prüft jede Änderung im Log des Netzes, also müssen alle das
Format verstehen, in dem die Änderungen geschrieben sind. Dieses Format ist
das **Schema**, und es hat eine Nummer, etwa 26 oder 27. Jede Version von
juist beherrscht ein Schema und liest die älteren bis hinunter zu 25.

Eine neue Version ändert das Schema des Netzes nicht von selbst. Das Netz
bleibt bei seinem Schema, bis ein Admin es anhebt. Ein Gerät, das noch nicht
aktualisiert ist, arbeitet deshalb weiter.

Beherrscht die Version auf diesem Gerät ein neueres Schema als das Netz,

- zeigt die Zeile `Schema` von `juist status` das Schema des Netzes und in
  Klammern das dieser Version, etwa `26 (28)`;
- ergänzt `juist health` auf einem Gerät mit Admin-Schlüssel, sobald das
  juist jedes Geräts es beherrscht,
  `hint: every device supports schema 27: juist log upgrade`.

## Das Schema anheben

{{< step on="einem beliebigen Gerät" >}}
Prüfe, ob jedes Gerät die neue Version hat. Die Spalte `SCHEMA` von
`juist devices` zeigt das neueste Schema, das das juist jedes Geräts
beherrscht, gelb, wo es älter ist als das dieses Geräts:

```console
$ juist devices
NAME                  IPV4         REACHED  SCHEMA  ROLES
laptop (this device)  198.18.36.1  -        28      -
nas                   198.18.36.2  direct   28      voucher
phone                 198.18.36.4  relayed  26      -
```

Hier braucht das Telefon noch die neue App. Ein `-` statt einer Nummer
heißt, dass juistd von diesem Gerät noch nichts gehört hat: Es war seit dem
Beitritt aus, oder seine Mitgliedschaft ist abgelaufen.
{{< /step >}}
{{< step on="dem Gerät eines Admins" >}}
Hebe das Schema des Netzes an:

```console
$ juist log upgrade
warning: raising schema 26 to schema 27, which cannot be undone
continue? [y/N] y
upgraded to schema 27
```

Solange das juist eines Geräts das neue Schema nicht beherrscht oder juistd
von ihm nichts gehört hat, ändert `juist log upgrade` nichts und nennt es:

```console
$ juist log upgrade
juist: not every device supports schema 27: phone (26)
hint: update them, or raise it anyway: juist log upgrade --force
```

Mit `--force` hebt es das Schema trotzdem an, und die genannten Geräte stehen
still, bis sie aktualisiert sind. Welches Schema jedes Gerät beherrscht,
erfährt juist von juistd. Führe den Befehl deshalb auf einem Gerät des Netzes
aus, auf dem juistd läuft.

Wie jede Änderung braucht die Anhebung die Stimmen des Quorums; ist es
größer als eins, wartet sie auf die anderen Admins
([Mehrere Admins]({{< relref "docs/admins" >}})).
{{< /step >}}

## Schema 28: zwei Schritte

Ein Netz unter Schema 27 erreicht 28 mit zwei Läufen von `juist log upgrade`.
Der erste hebt es auf 27, danach kündigt jedes Gerät seine neuen Schlüssel
an. Der zweite stellt das Netz auf einmal auf sie um und ist keine gewöhnliche
Anhebung:

- Er wartet, bis jedes Gerät seine neuen Schlüssel angekündigt hat, und nennt
  die, auf die er wartet, wie es auch `juist health` auf einem Gerät mit
  Admin-Schlüssel tut. `--force` überspringt sie nicht: Bring sie online
  oder entferne sie.

  ```console
  $ juist log upgrade
  juist: not every device has announced its new keys: phone
  hint: bring them online, or remove them: juist remove DEVICE
  ```

- Er braucht die eigene Signatur jedes Admin-Schlüssels, nicht nur die
  Stimmen des Quorums. Bei mehreren Admin-Schlüsseln wartet er als
  `cut-over.rec` und nennt die Schlüssel, die noch signieren müssen, etwa
  `pending cut-over.rec: needs the key's own signature: bob`; jeder davon
  bestätigt ihn auf einem Gerät im Netz.
- Er läuft auf einem Mitglied, dessen juistd die neuen Schlüssel der Geräte
  kennt, mit einem Admin-Schlüssel dort. Liegen die Admin-Schlüssel auf
  einem Rechner, der nur signiert (`juist create --no-device`), stellt man
  für diesen Schritt einen davon auf einem Mitglied aus seiner
  [Backup-Zeile]({{< relref "docs/keys" >}}#admin-schlüssel-sichern) wieder her.

## Von selbst anheben

`juist log upgrade --when-ready` hebt das Schema ohne Rückfrage an, sobald
jedes Gerät es beherrscht, und tut und sagt bis dahin nichts; auf welche
Geräte es wartet, sagt `juist log upgrade`.

{{< step on="dem Gerät eines Admins" >}}
Lass es regelmäßig laufen, als der Benutzer, in dessen Keystore der
Admin-Schlüssel liegt, auf einem Gerät, das meist an ist. Die Linux-Pakete
bringen dafür einen Timer mit, der stündlich läuft; nenne das Netz, wie
`juist status` es nennt:

```console
$ systemctl --user enable --now juist-upgrade@home.timer
$ loginctl enable-linger      # wo niemand angemeldet bleibt
```

`journalctl --user -u juist-upgrade@home` zeigt, was er getan hat. Unter
FreeBSD oder ohne die Pakete tut die crontab des Benutzers (`crontab -e`)
dasselbe, mit dem Pfad, den `command -v juist` ausgibt, unter FreeBSD
`/usr/local/bin/juist`:

```
0 * * * * /usr/local/bin/juist log upgrade --when-ready home
```

Ist das Quorum größer als eins, reicht deine Stimme allein nicht:
`--when-ready` schlägt dann nichts vor und scheitert, und du führst
`juist log upgrade` selbst aus. Ebenso scheitert es beim Schritt auf Schema
28 mit mehr als einem Admin-Schlüssel, wie groß das Quorum auch ist:
`juist: raising schema 27 to schema 28 needs every admin key`.
{{< /step >}}

## Ein Gerät, das die Aktualisierung verpasst hat

Ein Gerät, dessen juist das neue Schema des Netzes nicht kennt, wendet keine
Änderungen mehr an, auch kein Entfernen, bis es aktualisiert ist. Die anderen
Geräte warnen in `juist health` davor:

```console
warning: nas runs an older juist and applies no changes until updated
```

Ein Gerät mit älterer Version kann auch ganz vom Verkehr abgeschnitten sein:
Die anderen schicken ihm nur noch die Änderungen am Netz. `juist devices`
zeigt es als `outdated`, und `juist health` meldet
`nas runs an older juist, unreachable until updated`.

In beiden Fällen installierst du auf dem Gerät die neue Version. Es holt das
Log dann von selbst nach. Die Android-App folgt dem Netz ebenso erst wieder,
wenn sie aktualisiert ist.

## Gut zu wissen

- juist liest Netze, deren Log auf Schema 25 oder später beginnt, wie
  juist 0.32 es schreibt; `juist log show 0` nennt das Schema, auf dem es
  beginnt. Ein Netz, dessen Log darunter beginnt, lässt sich nicht mehr
  lesen: Seine Admins legen es neu an, und seine Geräte treten dem neuen
  bei.
- `juist log` führt die Anhebung als `schema upgrade` und den Schritt auf
  Schema 28 als `move to the stronger keys`, jeweils mit den Admins, die sie
  bestätigt haben. Rückgängig machen lässt sich keins von beiden.
- Eine Einladung zwischen zwei Geräten, deren Versionen sich nicht verstehen,
  scheitert mit `the inviting device runs an incompatible version of juist`.
  Aktualisiere beide und lade dann erneut ein.
- `juist version` zeigt, welches Release auf diesem Gerät läuft, etwa
  `v0.23.0`; ein Build zwischen zwei Releases zeigt das nächste und seinen
  Commit, etwa `v0.23.1-0.20261024075157-M23`. „Über juist“ in der
  App zeigt dasselbe ohne `v`.
