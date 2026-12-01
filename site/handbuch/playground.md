# Im Browser testen

Sie müssen nichts programmieren, um ein Modell auszuprobieren. Das Gateway
bringt eine Weboberfläche mit, und darin einen Playground.

## Anmelden

Öffnen Sie

```
https://llm.ihre-organisation.de/admin/app
```

Je nach Einrichtung gibt es einen Knopf für Single Sign-On (Ihr gewohntes
Firmenkonto) und/oder den Reiter **Passwort** für Benutzername und Passwort,
die Ihre IT Ihnen eingerichtet hat; einen Passkey können Sie danach unter
**Sicherheit** hinterlegen. Der Reiter **Master-Key** ist für Betreiber. Ihr
`ein_…`-Schlüssel meldet Sie nicht an — er ist der Zugang für Ihre
Anwendungen und für den Playground.

![Anmeldemaske mit Benutzername und Passwort](/img/ui-login-de.png)

::: warning Als normaler Nutzer sehen Sie nicht alles
Die Navigation blendet Bereiche aus, für die Ihnen die Berechtigung fehlt —
Konfiguration, Nutzerverwaltung und Audit-Protokoll gehören der IT. Als Mitglied
ohne zusätzliche Rolle stehen in der Navigation sieben Punkte: **Mein
Verbrauch**, **Requests**, **Sessions**, **Modelle**, **Playground**,
**Übersicht** und **Schlüssel**. Ihre eigenen Anmeldedaten verwalten Sie unten
über **Sicherheit**.
:::

## Der Playground

Im Playground stellen Sie eine Anfrage zusammen, ohne Code:

1. Schlüssel einfügen und auf **Laden** klicken — die Modellauswahl füllt sich
   mit genau den Modellen, die Ihr Schlüssel nutzen darf.
2. Modell wählen. Mit **Weiteres Modell vergleichen** stellen Sie bis zu drei
   Modelle nebeneinander; jedes beantwortet denselben Prompt.
3. Nachricht schreiben und senden.

![Playground: zwei Modelle beantworten denselben Prompt, mit Messwerten](/img/ui-playground-de.png)

Unter **Einstellungen für …** hat jedes Modell eigene Werte für das, was Sie
sonst im Request-Body setzen würden: System-Prompt, `temperature`, `top_p`,
`max_tokens` (maximale Antwortlänge), Stop-Sequenzen, `reasoning_effort` und
den JSON-Modus. **Antwort streamen** schaltet zwischen Streaming und einer
Antwort am Stück um.

## Was der Playground Ihnen verrät

Zu jeder Antwort blendet er Messwerte ein, die im normalen SDK-Aufruf unsichtbar
bleiben:

| Anzeige | Bedeutung |
| --- | --- |
| Round-Trip-Latenz | Gesamtdauer der Anfrage |
| Zeit bis zum ersten Token | wie schnell ein Streaming-Ergebnis anfängt |
| Prompt- / Completion-Tokens | Verbrauch der Anfrage |
| Kosten (≈) | geschätzte Kosten dieser Anfrage — nur für direkt angefragte Modelle mit hinterlegten Preisen; bei Aliasen zeigt der Wert `—` |
| bedient von … | welches Ziel tatsächlich geantwortet hat |
| Anfrage-ID | die `X-Request-Id` für Rückfragen an die IT |

Damit ist der Playground mehr als eine Spielwiese: Er ist der schnellste Weg,
zwei Modelle bei derselben Aufgabe auf Kosten und Antwortzeit zu vergleichen,
bevor Sie eines in Ihre Anwendung einbauen.

## Vom Playground in den Code

Über **Code-Snippet** gibt der Playground die aktuelle Anfrage als fertigen
Aufruf aus — mit der Basis-URL des Gateways und Ihren Parametern. Der Schlüssel
steht darin als Platzhalter (`$EINFACHLLM_API_KEY` bzw.
`EINFACHLLM_API_KEY`); kopieren, Schlüssel einsetzen, fertig.

Der Schlüssel, den Sie eingeben, bleibt im Browser-Tab (`sessionStorage`) und
wird beim Schließen des Tabs und beim Abmelden gelöscht. Er wird nicht in Ihrem
Nutzerkonto gespeichert.
