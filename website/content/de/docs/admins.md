---
title: Mehrere Admins
linkTitle: Mehrere Admins
description: Admins und Admin-Schlüssel hinzufügen, festlegen, wie viele eine Änderung bestätigen müssen, und Änderungen bestätigen, die auf dich warten.
lead: Ein Admin ist eine Person, deren Schlüssel Änderungen am Netz bestätigt. Mit mehreren Admins legst du fest, wie viele zustimmen müssen, bevor ein Gerät beitritt, das Netz verlässt oder eine Rolle bekommt.
---

## Admins, Schlüssel und Quorum

Jede Änderung am Netz, etwa die Aufnahme eines Geräts oder eine Rolle, ist
ein Eintrag im
[Mitgliederlog]({{< relref "docs/how-it-works" >}}#the-membership-log). Sie
gilt, sobald genug Admins sie signiert haben.

Ein **Admin** ist eine Person. Ein **Admin-Schlüssel** ist das, womit sie
signiert. Er liegt als Datei wie `admins/alice@home.key` in ihrem Keystore
`~/.config/juist`. Ein Admin hat auf jedem Gerät, von dem aus er bestätigt,
einen eigenen Schlüssel. Kopiere nie einen Schlüssel auf ein anderes Gerät,
sondern leg dort einen neuen an.

Das **Quorum** ist die Zahl der Stimmen, die eine Änderung braucht. Jeder
Admin-Schlüssel hat eine Stimme, aber alle Schlüssel einer Person zählen
zusammen nur einmal. Angenommen, alice, bob und carol haben je eine Stimme,
und das Quorum ist 2. Dann reichen zwei beliebige, einer darf im Urlaub sein,
und allein kann niemand etwas ändern.

## Von zwei Laptops aus bestätigen

Deinen Admin-Namen findest du in der Ausgabe von `juist create` in der Zeile
`Admin`, und `juist admins` listet ihn auf. Es ist dein Login-Name, es sei
denn, du hast `--admin-name` angegeben. Verwende genau diesen Namen für den
Schlüssel des zweiten Laptops. Unter jedem anderen Namen würde der Schlüssel
zu einem zweiten Admin.

{{< step on="laptop2" as="deinem zweiten Laptop" >}}
Leg einen Schlüssel unter deinem Admin-Namen an:

```sh
juist admins new alice
```

Die Ausgabe enthält den Befehl, der den Schlüssel hinzufügt, mitsamt dem
Schlüssel. Der ist lang, weil er seinen Post-Quantum-Signaturschlüssel
mitträgt: Kopiere den Befehl ganz.
{{< /step >}}

{{< step on="laptop" as="deinem ersten Laptop" >}}
Führe den Befehl genau so aus, wie er ausgegeben wurde:

```sh
juist admins add alice nid:… --on laptop2
```

Die Ausgabe lautet `added a key of alice's; 2 keys, 1 signing`.
{{< /step >}}

`juist admins` zeigt dann, auf welchem Rechner welcher Schlüssel liegt. Wartet
eine Änderung auf Bestätigung, sagt sie, wo die Schlüssel liegen, die sie
bestätigen können.

## Ein Schlüssel pro Netz

Jedes Netz bekommt einen eigenen Admin-Schlüssel, etwa
`admins/alice@home.key`. Geht ein Schlüssel verloren oder wird er gestohlen,
ist nur ein Netz betroffen, und zwei Netze teilen sich nie einen
Schlüssel.

- Ein Schlüssel aus `juist admins new` wird unter dem ersten Netz abgelegt,
  in dessen Log er auftaucht, sobald `juist admins` ihn auflistet oder er
  dort eine Änderung unterschreibt. Mit `juist admins new home alice` legst
  du das Netz gleich fest.
- Soll ein neues Netz mit einem Schlüssel verwaltet werden, den du schon
  hast, gibst du ihn an: `juist create lab --admin-key alice@home`.
- `juist admins` listet die Schlüssel auf diesem Rechner auf und zu jedem die
  Netze, die er verwaltet.
- Auf einem Rechner, der zu keinem Netz gehört, legst du mit
  `juist approve --key alice@home FILE` fest, welcher Schlüssel signiert.

## Zwei Admins, keiner entscheidet allein

Angenommen, alice und bob haben je zwei Geräte, und jede Änderung soll die
Zustimmung von beiden brauchen.

{{< step on="dem Gerät eines Admins" >}}
Füge jeden von bobs Schlüsseln hinzu, einen pro Gerät. Bob legt sie mit
`juist admins new bob` an, das jeweils die passende Zeile ausgibt:

```sh
juist admins add bob nid:…
```

Bob hat jetzt zwei Schlüssel, die sich eine Stimme teilen.
{{< /step >}}

{{< step on="dem Gerät eines Admins" >}}
Mach drei Geräte, die ständig laufen, zu Vouchern, verlange, dass zwei von
ihnen den Stand des Netzes bestätigen, und für jede Änderung beide Admins:

```sh
juist grant nas voucher
juist grant vps voucher
juist grant pi voucher
juist admins vouchers 2
juist admins quorum 2
```

`juist admins` zeigt jetzt `Quorum  2 of 2 votes`.
{{< /step >}}

Mit `juist admins vouchers 2` kann ein Voucher, der über den Stand des Netzes
lügt, kein Gerät mehr ohne Hilfe täuschen; er bräuchte einen Komplizen.
Dafür müssen aber zwei Voucher online sein. Fällt einer aus, sorgt der
dritte dafür.

## Ein Admin, zwei Geräte pro Änderung

Auch als einziger Admin kannst du verlangen, dass jede Änderung von zwei
deiner Geräte bestätigt wird:

```sh
juist admins require alice 2
```

Halte dafür drei Schlüssel bereit. Mit genau zwei kann schon der Verlust
eines Geräts das Netz sperren.

## Wenn eine Änderung einen weiteren Admin braucht

Braucht eine Änderung die Stimme eines anderen Admins, wartet sie auf den
Voucher-Geräten des Netzes auf ihn. Das siehst du schon, wenn du die Änderung
anstößt:

```console {device="laptop"}
$ juist remove phone
remove phone (198.18.36.4  fd77:9359:d9fb:bcb6:5fc:cc5c:f45d:c475) from "home"? [y/N] y
pending remove-phone.rec: needs 1 more vote, from bob on nas; another admin runs, on a voucher or with the file:
  juist approve
  juist approve remove-phone.rec
```

Auf bobs Gerät weist `juist status` dann mit
`hint: 1 change waits for your vote: juist approve` darauf hin, und
`juist health` nennt die Änderung. Bob bestätigt sie dort:

```console {device="nas"}
$ juist approve
device removal, proposed by alice's key on laptop:
  removes the device phone (nid:A7Bu6lgr…)
approve? [y/N] y
signed as bob's key on nas
applied
```

`juist approve` fragt zu jeder Änderung nach, die auf deine Stimme wartet.
Was eine Änderung bewirkt, entnimmt es dem Eintrag und dem Log, nie dem
Dateinamen. Sobald eine Änderung genug Stimmen hat, gilt sie auf jedem Gerät.

Damit wartende Änderungen die Geräte eines Admins erreichen, führt jeder
Admin einmal `juist admins receive` aus. Wer ein Netz gegründet hat, hat das
bereits getan. `juist admins receive` ist selbst eine Änderung und wird wie
jede andere bestätigt.

Nur Voucher bekommen die Änderungen anderer Admins. Auf einem Gerät ohne die
Voucher-Rolle bestätigst du mit der Datei:

```console {device="desktop"}
$ juist approve
no change waits here for your vote
hint: this device is not a voucher, so other admins' changes do not reach it; use the file: juist approve FILE
```

## Änderungsdateien

Jede Änderung wird zusätzlich als Datei gespeichert, etwa
`remove-phone.rec`, in dem Verzeichnis, in dem du den Befehl aufgerufen hast.
Du kannst sie einem anderen Admin schicken, der auf einem Gerät im Netz
Folgendes aufruft:

```sh
juist approve remove-phone.rec
```

Der Befehl zeigt, was die Änderung bewirkt, fragt nach, signiert die Datei an
Ort und Stelle und wendet die Änderung an, sobald sie genug Stimmen hat.
`juist apply` macht dasselbe.

Auf einem Rechner in keinem Netz kann ein Admin nur Änderungen bestätigen,
die nicht beeinflussen, wer bestätigt oder Voucher ist, etwa die Aufnahme
eines Geräts, das kein Voucher wird, neue Tunnelschlüssel, Namen oder die
Zugriffsregeln. Ein Entfernen, eine Rolle, ein Admin-Schlüssel oder das
Quorum brauchen das Log, also bestätige sie auf einem Gerät im Netz.

## Gut zu wissen

- `juist admins` listet alle Admins mit ihren Stimmen und den Rechnern ihrer
  Schlüssel auf, dazu das Quorum und die Zahl der nötigen Voucher.
- `juist admins add NAME KEY --votes N` gibt einem Schlüssel mehr als eine
  Stimme; `juist create --admin-votes N` tut das für den ersten Schlüssel.
- `juist admins remove NAME|KEY` entzieht einem Schlüssel die Stimme. Das wird
  abgelehnt, wenn die übrigen Schlüssel das Quorum nicht mehr erreichen.
- Ein entfernter Schlüssel ändert von sich aus nichts mehr auf einem Gerät,
  das die Entfernung kennt. Konnte er aber allein Änderungen signieren
  (Quorum 1), kann sein Besitzer das Netz nach dem Entfernen noch eine Zeit
  lang anhalten: Jedes Gerät schlägt dann Alarm und baut seine Tunnel ab,
  und bei nur zwei Admin-Schlüsseln lässt sich das nicht mehr auflösen.
  Wiederhole unter einem solchen Alarm eine verlorene Entfernung erst, wenn
  `juist log` zeigt, dass die Kette von Schlüsseln signiert ist, denen du
  noch traust: Auf den Änderungen des entfernten Schlüssels übernimmt die
  Wiederholung sie. Ein Gerät, das seit vor der Entfernung aus war, können
  die eigenen Änderungen des entfernten Schlüssels übernehmen; es lehnt die
  Entfernung dann ab, ohne Alarm: Führe darauf `juist reset` aus und lade
  es neu ein. Ab Quorum 2 kann ein einzelner entfernter Schlüssel beides
  nicht. Siehe die verbleibende Schwäche 21 im
  [Bedrohungsmodell](https://github.com/nning/juist/blob/main/docs/02-threat-model.md).
- `juist admins quorum` warnt, wenn jede Änderung alle Admins braucht, denn
  dann sperrt der Verlust der Schlüssel eines Admins das Netz.
- Erhöhen zwei Admins gleichzeitig das Quorum, oder erhöht einer es, während
  ein anderer einen seiner Schlüssel entfernt, kann jedes Gerät mit einem
  Alarm zurückbleiben, den nichts auflöst. Sprecht das Erhöhen des Quorums
  vorher ab.
- Admin-Schlüssel verlassen ihren Rechner nur als Sicherungszeile
  ([Schlüssel]({{< relref "docs/keys" >}}#admin-schlüssel-sichern)). Dieser
  Rechner muss zu keinem Netz gehören: `juist create --no-device` legt ein
  Netz von einem Rechner aus an, der nur signiert.
- Führe Admin-Befehle als du selbst aus, ohne sudo: Die Schlüssel liegen in
  deinem Keystore.
- [Zugriffsregeln]({{< relref "docs/access" >}}) änderst du genauso.
  `juist approve policy.rec` zeigt die Änderung als Diff.

{{< note danger >}}
Gehen so viele Admin-Schlüssel verloren, dass keine Änderung mehr genug
Stimmen bekommt, ist das Netz für immer gesperrt. Das Break-glass-Geheimnis,
das `juist create` anzeigt, kann es dann nur noch beenden
([Das Netz beenden]({{< relref "docs/network-changes" >}}#das-netz-beenden)).
Sichere jeden Admin-Schlüssel, und setze mehr Admins ein, als das Quorum
braucht, jeden mit eigenen Geräten
([Schlüssel]({{< relref "docs/keys" >}}#admin-schlüssel-sichern)).
{{< /note >}}

## Fehlersuche

| Was du siehst | Was du tun kannst |
|---|---|
| `hint: for changes waiting for your vote to reach you: juist admins receive` | Führe einmal `juist admins receive` aus. |
| `juist health`: `hint: every device supports schema 27: juist log upgrade` | Führe `juist log upgrade` aus. |
| `juist: not every device supports schema 27: phone (26)` | Aktualisiere juist auf den genannten Geräten, dann führe den Befehl erneut aus ([Aktualisieren]({{< relref "docs/updating" >}})). |
| `juist: --admin "bob": key is from an older juist; …` | bob ruft `juist admins new bob` mit dieser Version noch einmal auf und schickt die neue Zeile. |
| `juist: key is from an older juist; …` | bob ruft `juist admins new bob` mit dieser Version auf und schickt den Befehl, den es ausgibt, vollständig. |
| `juist health`: `hint: not every device has announced its new keys: phone` | Bring die genannten Geräte online oder entferne sie, bevor du `juist log upgrade` ausführst. |
| `juist: not every device has announced its new keys: phone` | Bring die genannten Geräte online oder entferne sie, dann führe den Befehl erneut aus ([Aktualisieren]({{< relref "docs/updating" >}}#schema-28-zwei-schritte)). |
| `juist: raising schema 27 to schema 28 needs every admin key` | Führe `juist log upgrade` selbst aus; jeder Admin-Schlüssel bestätigt es. |
| `pending cut-over.rec: needs the key's own signature: bob` | bob bestätigt es auf einem Gerät im Netz; der Schritt auf Schema 28 braucht jeden Admin-Schlüssel. |
| `hint: bob cannot read it on a voucher yet; send them the file` | Schick bob die `.rec`-Datei, er ruft damit `juist approve FILE` auf. |
| `hint: this device is not a voucher, so other admins' changes do not reach it; …` | Kopiere die `.rec`-Datei hierher und führe `juist approve FILE` aus, oder bestätige auf einem Voucher, auf dem dein Admin-Schlüssel liegt. |
| `juist: no admin key of this network in …` | Führe den Befehl dort aus, wo der Schlüssel eines Admins liegt. |
| `juist: run as alice, without sudo: …` | Führe den Befehl noch einmal ohne sudo aus. |
| `….rec: outdated by a later change` | Wer die Änderung angestoßen hat, muss sie neu erstellen. |
