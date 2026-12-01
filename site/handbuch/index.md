# Handbuch für Nutzer

Dieses Handbuch richtet sich an Sie, wenn Sie einfachllm **benutzen** — nicht
betreiben. Also: Sie haben von Ihrer IT einen API-Schlüssel bekommen und wollen
damit ein Sprachmodell ansprechen, aus eigenem Code, aus einem Tool oder direkt
im Browser.

Wer das Gateway aufsetzt, konfiguriert und Schlüssel ausgibt, findet die
Betriebsdokumentation unter [Reference](/en/reference/) (englisch).

## Was Sie brauchen

Drei Angaben, alle von Ihrer IT:

| Angabe | Beispiel | Wofür |
| --- | --- | --- |
| **Basis-URL** | `https://llm.ihre-organisation.de/v1` | Adresse des Gateways, endet auf `/v1` |
| **API-Schlüssel** | `ein_a1b2c3…` | Ihre Authentifizierung |
| **Modellname** | `mistral-large-eu` | Welches Modell Sie ansprechen |

Fehlt eine davon, kommen Sie nicht weiter — fragen Sie danach, bevor Sie
anfangen.

## Was einfachllm für Sie ist

Ein Ersatz für die OpenAI-API-Adresse. Ihre Anwendung spricht weiterhin das
OpenAI-Protokoll, mit denselben SDKs und denselben Parametern. Sie zeigt nur auf
eine andere URL.

```
  Ihre Anwendung ──▶ einfachllm ──▶ das Modell, das Ihre Organisation erlaubt
```

Was das Gateway dabei zusätzlich tut, ohne dass Sie etwas dafür programmieren:

- es prüft, ob Ihr Schlüssel gültig ist und welche Modelle er nutzen darf;
- es achtet auf Budgets und Anfragelimits;
- es sorgt dafür, dass Ihre Daten die erlaubte Region nicht verlassen;
- es zählt mit, was Ihre Anfragen kosten.

## Der schnellste Weg zum Ergebnis

1. [Zugang und API-Key](./zugang) — Schlüssel erhalten, sicher aufbewahren
2. [Erste Anfrage](./erste-anfrage) — ein Aufruf zum Kopieren
3. [Verfügbare Modelle](./modelle) — herausfinden, was Ihr Schlüssel darf
4. [Im Browser testen](./playground) — ohne Code ausprobieren

Wenn etwas nicht klappt, steht die Antwort meistens unter
[Fehlermeldungen](./fehlermeldungen).
