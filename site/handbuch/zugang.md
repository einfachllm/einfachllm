# Zugang und API-Key

## Woher der Schlüssel kommt

Schlüssel werden von Ihrer IT ausgegeben — entweder von Hand über die
Weboberfläche, oder Sie legen ihn selbst an, wenn Ihre Rolle das in der
Weboberfläche erlaubt. Melden Sie sich dafür unter
`https://llm.ihre-organisation.de/admin/app` an (Single Sign-On, Passwort oder
vorhandener Schlüssel) und erzeugen Sie sich unter **Schlüssel** einen eigenen
Schlüssel.

Ein Schlüssel sieht so aus:

```
ein_8fJ2kQ9mT4xR7vB1nL6pC3wY5hZ0sDgA2uEoIqKtXbC
```

Der Schlüssel beginnt immer mit `ein_`, gefolgt von 43 Zeichen aus Buchstaben,
Ziffern, `-` und `_` (insgesamt 47 Zeichen).

**Sie sehen ihn genau einmal.** Das Gateway speichert nur einen kryptografischen
Fingerabdruck davon, nicht den Schlüssel selbst. Wenn Sie ihn verlieren, kann
ihn niemand für Sie nachschlagen — er wird ersetzt.

## Sicher aufbewahren

Der Schlüssel ist ein Passwort. Er identifiziert Sie, er hängt an einem Budget,
und Anfragen damit werden Ihnen zugerechnet.

::: tip Halten Sie sich an drei Regeln
1. Legen Sie ihn in eine Umgebungsvariable oder einen Passwortmanager, nicht in
   den Quelltext.
2. Kein Einchecken in Git — auch nicht „nur kurz" in einem Branch.
3. Nicht in eine Browser-Anwendung einbauen, die Nutzer im Klartext auslesen
   können.
:::

Der übliche Weg in Ihrer Shell:

```bash
export EINFACHLLM_API_KEY="ein_…"
export EINFACHLLM_BASE_URL="https://llm.ihre-organisation.de/v1"
```

Für dauerhafte Nutzung tragen Sie beides in die `.env`-Datei Ihres Projekts ein
und nehmen die Datei in `.gitignore` auf.

## Wenn der Schlüssel kompromittiert ist

Melden Sie es sofort Ihrer IT — ein Schlüssel lässt sich im laufenden Betrieb
sperren oder rotieren, ohne dass das Gateway neu gestartet wird. Gesperrte
Schlüssel werden ab der nächsten Anfrage abgewiesen; im Mehrserver-Betrieb kann
es bis zur Schlüssel-Cache-Zeit dauern (Standard: 30 Sekunden).

Dasselbe gilt beim Ausscheiden aus dem Unternehmen: Wenn Ihre Organisation die
Nutzerverwaltung an das Identitätssystem angebunden hat, werden Ihre Schlüssel
beim Deaktivieren des Kontos automatisch mit gesperrt.

## Was der Schlüssel über Sie mitbringt

An einem Schlüssel hängen Einstellungen, die Ihre IT gesetzt hat und die Sie
nicht ändern können:

- **erlaubte Modelle** — eine Liste am Schlüssel; ist sie leer, schränkt der
  Schlüssel nichts ein (Ihr Team kann Modelle trotzdem begrenzen);
- **Budget** — eine Ausgabenobergrenze für Sie, Ihr Team und Ihre Organisation,
  je nach Einrichtung als Gesamtbetrag oder pro Zeitraum;
- **Anfragelimits** — Anfragen und Token pro Minute;
- **Regionsregel** — ob Anfragen die EU verlassen dürfen (am Schlüssel und an
  der Organisation).

Was davon für Sie gilt, sehen Sie in der Weboberfläche unter
[Kosten und Limits](./kosten-und-limits).
