# Kosten und Limits

Jede Anfrage kostet Geld und zählt gegen zwei unabhängige Grenzen: ein
**Budget** (Ausgabenobergrenze, insgesamt oder pro Zeitraum) und ein
**Rate-Limit** (Durchsatz pro Minute). Beides setzt Ihre IT; Sie können es
einsehen, aber nicht ändern.

## Die eigenen Ausgaben ansehen

Melden Sie sich unter `https://llm.ihre-organisation.de/admin/app` an und
öffnen Sie **Mein Verbrauch**. Sie sehen dort nur, was Ihnen zusteht: als
normaler Nutzer die eigenen Zahlen, als Team-Verantwortliche die des Teams. Die
Einschränkung passiert auf dem Server, nicht in der Anzeige.

![Verbrauchsansicht mit Kennzahlen und Budgets](/img/ui-usage-de.png)

Was dort steht:

- Ausgaben, Anfragezahl, Tokens und Durchschnittslatenz im gewählten Zeitraum,
- Verlauf über die Zeit,
- Aufschlüsselung nach Modell — hier sehen Sie am schnellsten, welches Modell
  den Löwenanteil frisst — sowie nach Session, wenn Ihre Anwendung die
  Session-Kopfzeile setzt,
- die für Sie geltenden Budgets mit Verbrauch und Obergrenze.

Für Weiterverrechnung lässt sich der Rohbestand als CSV oder JSONL
exportieren — im selben Umfang, den Sie auch sehen dürfen.

## Budgets

Budgets sind gestaffelt: Organisation, Team, Schlüssel und einzelne Person
können jeweils eine Obergrenze haben, teils zusätzlich pro Modell. Alle gelten
gleichzeitig — durch kommt nur, was in jede hineinpasst.

Ein direkt am Schlüssel, Team oder an der Organisation eingetragenes Budget ist
ein Gesamtbetrag; es wird nicht automatisch zurückgesetzt. Zusätzliche Budgets
pro Zeitraum (Tag, Woche, Monat) setzt Ihre IT über Richtlinien; dort wechselt
der Zeitraum von selbst.

Läuft ein Budget aus, antwortet das Gateway mit
**429 `insufficient_quota`**. Ein erneuter Versuch hilft in diesem Fall
**nicht** — der Betrag ist verbraucht, bis Ihre IT das Budget anhebt oder, bei
einem Zeitraum-Budget, der Zeitraum wechselt.

Bevor es so weit kommt, verschickt das Gateway Warnungen an die Verantwortlichen
— per Webhook (etwa Slack) oder E-Mail —, sobald eine konfigurierte Schwelle
erreicht ist. Ausgewertet werden die Gesamtbudgets von Schlüssel, Team und
Organisation; Budgets pro Zeitraum lösen keine Warnung aus. Wenn Sie unerwartet
gegen ein Budget laufen, weiß Ihre IT davon meist schon.

## Rate-Limits

Unabhängig vom Geld gibt es Durchsatzgrenzen: Anfragen pro Minute (RPM) und
Token pro Minute (TPM) — pro Schlüssel, pro Team und pro Teammitglied, teils
zusätzlich pro Modell.

Bei Überschreitung kommt **429 `rate_limit_exceeded`**. Die Limits sind pro
Minute definiert und füllen sich fortlaufend wieder auf; der Header
`Retry-After` nennt, wenn das Gateway ihn kennt, die Sekunden bis zum nächsten
sinnvollen Versuch.

::: tip Bauen Sie Backoff ein, nicht Wiederholung im Sekundentakt
Ein exponentielles Backoff (1 s, 2 s, 4 s, 8 s) mit etwas Zufallsstreuung
kommt schneller durch als eine harte Wiederholschleife — und belastet das
Gateway nicht zusätzlich.
:::

Die beiden 429-Fälle sehen im HTTP-Status gleich aus, meinen aber Gegenteiliges:

| Antwort | Ursache | Richtige Reaktion |
| --- | --- | --- |
| 429 `rate_limit_exceeded` | zu schnell | warten, erneut versuchen |
| 429 `insufficient_quota` | Budget leer | IT ansprechen, Wiederholung bringt nichts |

Unterscheiden Sie die beiden in Ihrer Fehlerbehandlung über das Feld
`error.type` — nicht über den Statuscode.

## Kosten senken

Die wirksamen Hebel, in der Reihenfolge ihres Effekts:

1. **Kleineres Modell für einfache Aufgaben.** Klassifikation, Extraktion und
   Formatierung brauchen selten das größte Modell.
2. **Kürzere Prompts.** Kontext, den Sie bei jeder Anfrage mitschicken, zahlen
   Sie bei jeder Anfrage.
3. **`max_tokens` setzen.** Verhindert Ausreißer nach oben.
4. **Aufschlüsselung nach Modell ansehen.** Meist stammt der größte Posten aus
   einem einzigen Aufrufpfad.

![Tabelle Nach Modell mit Anfragen, Tokens und Kosten](/img/ui-usage-models-de.png)
