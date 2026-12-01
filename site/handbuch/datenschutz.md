# Datenschutz

Die häufigste Frage an ein LLM-Gateway lautet: *Was passiert mit dem, was ich
eintippe?* Diese Seite beantwortet sie so konkret, wie es ohne Kenntnis Ihrer
konkreten Installation geht.

## Was einfachllm standardmäßig protokolliert

Das Audit-Protokoll ist **inhaltsfrei**. Aufgezeichnet wird, *dass* etwas
passiert ist, nicht *was* darin stand:

- Zeitpunkt,
- handelnde Identität (Schlüssel-ID, Nutzer-ID),
- Ereignis (Anmeldung, Schlüssel erzeugt, Modell verweigert, Budget
  überschritten …),
- betroffenes Objekt (ein Modellname, eine Schlüssel-ID, ein Pfad).

**Nie enthalten:** Prompt- oder Antwortinhalte, Schlüssel im Klartext,
Passwörter, Tokens. Das ist keine Einstellung, sondern Bauweise — die Daten,
die das Protokoll überhaupt erreichen, enthalten keine Anfrage- oder
Antwortkörper.

Für die Kostenabrechnung werden zusätzlich Zahlen erfasst: Modell,
Token-Anzahl, Kosten, Zeitpunkt. Dazu kommen die Zuordnungs-Tags, die Sie selbst
in den `X-EinfachLLM-*`-Kopfzeilen setzen (End-User, Agent, Session). Auch das
ohne Inhalt.

## Die Ausnahme, die Sie kennen sollten

Es gibt genau eine Stelle, an der das Gateway Inhalte speichern kann: ein
gesondertes Inferenz-Protokoll für Organisationen, die dazu **rechtlich
verpflichtet** sind — etwa Betreiber von Hochrisiko-Systemen nach Anhang III
der EU-KI-Verordnung.

Dafür gilt:

- Es ist **standardmäßig aus**.
- Es wird **pro Team oder pro Schlüssel** eingeschaltet, nicht global.
- Ist es für Ihren Schlüssel oder Ihr Team eingeschaltet, werden Prompt und
  Antwort gespeichert — mit eigener, davon unabhängiger Aufbewahrungsfrist.

::: tip Eine Frage, die Sie stellen sollten
„Ist `audit_content` für meinen Schlüssel oder mein Team aktiv?" Ihre IT kann
das eindeutig beantworten. Wenn ja, behandeln Sie Ihre Prompts wie archivierte
Dokumente.
:::

## Wohin Ihre Daten fließen

Das Gateway leitet Ihre Anfrage an einen Modellanbieter weiter — an den, den
Ihre IT für das gewählte Modell hinterlegt hat. Das kann ein Server im eigenen
Rechenzentrum sein, ein europäischer Anbieter oder, wenn es erlaubt ist, ein
Anbieter außerhalb der EU.

Der entscheidende Punkt: Ist an Ihrem Schlüssel oder an Ihrer Organisation
`allow_non_eu: false` gesetzt, **kann** eine Anfrage kein Ziel außerhalb der EU
erreichen — beide müssen es erlauben. Statt einer stillen Weiterleitung bekommen
Sie [403 `region_blocked`](./fehlermeldungen). Die Regel wird im Gateway
erzwungen, nicht in der Anwendung — sie lässt sich weder mit einer Kopfzeile
noch mit einem Feld im Request umgehen.

Welches Ziel tatsächlich geantwortet hat, steht in den Antwortkopfzeilen
`X-EinfachLLM-Routed-Provider` und `X-EinfachLLM-Routed-Model`.

## Was das Gateway nicht tut

- **Keine Telemetrie.** Es meldet nichts an die Entwickler oder an einen
  Hersteller. Es gibt keinen Rückkanal.
- **Keine SaaS-Abhängigkeit.** Der Betrieb funktioniert im abgeschotteten Netz.
- **Kein Training mit Ihren Daten.** Das Gateway selbst trainiert nichts. Was
  der Anbieter hinter dem Modell mit den Daten macht, regelt dessen Vertrag —
  fragen Sie danach, wenn Sie ein Cloud-Modell nutzen.

## Was Sie selbst tun sollten

Ein Gateway ist keine Anonymisierung. Wenn Sie personenbezogene Daten in einen
Prompt schreiben, gehen sie an den Modellanbieter — regionsgeprüft, aber
vollständig. Manche Installationen haben dafür Schutzregeln aktiviert, die
etwa Personendaten erkennen und die Anfrage blockieren oder unkenntlich machen;
verlassen Sie sich nicht darauf, ohne es geprüft zu haben.

Fragen Sie im Zweifel Ihre IT, welche der folgenden Punkte für Ihren Zugang
gelten:

| Frage | Warum sie zählt |
| --- | --- |
| Ist `allow_non_eu` für mich abgeschaltet? | Entscheidet über die Datenregion |
| Ist Inhaltsprotokollierung aktiv? | Entscheidet, ob Prompts gespeichert werden |
| Welche Schutzregeln laufen auf meinen Anfragen? | Erklärt unerwartete Blockaden |
| Wie lange werden Verbrauchsdaten aufbewahrt? | Relevant für Auskunftsersuchen |
