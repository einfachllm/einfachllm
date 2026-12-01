# Fehlermeldungen

## Wie ein Fehler aussieht

Alle Fehler kommen im OpenAI-Format — Ihre bestehende Fehlerbehandlung
funktioniert also unverändert:

```json
{
  "error": {
    "message": "model 'gpt-4o' not allowed for this key",
    "type": "model_not_allowed",
    "request_id": "b1f0c9d2-…"
  }
}
```

Werten Sie **`type` aus, nicht den Statuscode**. Zwei Fehler mit demselben
Status können völlig unterschiedliche Reaktionen verlangen — am deutlichsten
bei 429.

Jede Antwort auf einen `/v1`-Aufruf trägt außerdem die Kopfzeile `X-Request-Id`. Nennen Sie diesen Wert,
wenn Sie ein Problem melden: Damit findet Ihre IT den Datensatz genau dieser
Anfrage.

## Die Tabelle

| Status / `type` | Was passiert ist | Was Sie tun |
| --- | --- | --- |
| 401 `authentication_error` | Schlüssel fehlt, ist falsch, gesperrt, abgelaufen oder sein Nutzer ist deaktiviert | Kopfzeile `Authorization: Bearer ein_…` prüfen; sonst neuen Schlüssel anfordern |
| 400 `invalid_request_error` | Der Request-Body passt nicht | Meldung lesen — meist ein fehlendes Pflichtfeld oder ein falscher Typ |
| 400 `content_policy_violation` | Eine Inhaltsregel Ihrer Organisation hat die Anfrage blockiert | Inhalt anpassen; bei Fehlalarm die IT ansprechen |
| 403 `model_not_allowed` | Das Modell ist für Ihren Schlüssel oder Ihr Team nicht freigegeben | Ein Modell aus [`GET /v1/models`](./modelle) verwenden |
| 403 `region_blocked` | Das Ziel läge außerhalb der EU, Ihre Regel verbietet das | Erwartetes Verhalten — ein EU- oder lokales Modell wählen |
| 403 `ip_not_allowed` | Die Quell-IP-Adresse Ihres Aufrufs steht nicht auf der IP-Liste des Schlüssels | Von einem freigegebenen Netz aus aufrufen; sonst die IT fragen |
| 403 `permission_error` | Ihre Rolle deckt diesen Aufruf nicht ab | Betrifft in der Regel Admin-Endpunkte, nicht `/v1/*` |
| 404 `model_not_found` | Den Modellnamen kennt das Gateway nicht | Schreibweise prüfen; sonst muss die IT das Modell konfigurieren |
| 429 `rate_limit_exceeded` | Anfragen oder Token pro Minute überschritten | Warten und wiederholen; `Retry-After` nennt die Sekunden |
| 429 `insufficient_quota` | Ein Budget ist aufgebraucht | Wiederholen hilft nicht — IT ansprechen |
| 4xx/5xx `upstream_error` | Der Anbieter hat die Anfrage abgelehnt (4xx) oder ist ausgefallen (5xx) | Bei 5xx oder Timeout mit Backoff wiederholen; bei 4xx die Meldung lesen — der Anbieter hat den Request verworfen |
| 503 `service_unavailable` | Eine Guardrail-Regel Ihrer Freigabe ist nicht (mehr) definiert — ein Konfigurationsfehler | IT informieren; Warten hilft nicht |

## Fehler richtig behandeln

Die drei Gruppen, die eine unterschiedliche Reaktion brauchen:

```python
from openai import APIStatusError

try:
    antwort = client.chat.completions.create(model="mistral-large-eu", messages=nachrichten)
except APIStatusError as fehler:
    typ = (fehler.body or {}).get("error", {}).get("type")

    if typ == "rate_limit_exceeded" or (typ == "upstream_error" and fehler.status_code >= 500):
        ...  # wiederholen, mit exponentiellem Backoff
    elif typ in {"insufficient_quota", "model_not_allowed", "region_blocked", "content_policy_violation"}:
        ...  # Wiederholung sinnlos: melden oder auf ein erlaubtes Modell ausweichen
    else:
        ...  # Fehler im eigenen Request: aufzeichnen und beheben
```

::: danger Wiederholen Sie niemals blind
Wiederholbar sind nur `rate_limit_exceeded` und ein `upstream_error` mit
5xx-Status. Eine Schleife über `insufficient_quota`, `model_not_allowed` oder
einen 4xx-`upstream_error` läuft dagegen endlos, weil sich ohne Zutun der IT
nichts ändert.
:::

## Häufige Fälle, die nicht in der Tabelle stehen

**Alles endet mit 404, obwohl der Schlüssel stimmt.** Prüfen Sie die Basis-URL:
Sie muss auf `/v1` enden. Zeigt sie nur auf `https://host`, ruft das SDK
`https://host/chat/completions` auf — diesen Pfad gibt es nicht.

**Die Antwort kommt, aber von einem anderen Modell als erwartet.** Sie haben
einen Alias angesprochen, und er hat an ein anderes Ziel geroutet — ein
Ausweichziel oder die Lastverteilung. Die Kopfzeilen
`X-EinfachLLM-Routed-Provider` und `X-EinfachLLM-Routed-Model` zeigen, welches.

**Streaming bricht mitten in der Antwort ab.** Meist ein Timeout auf dem Weg
(Proxy, Load Balancer). Nennen Sie Ihrer IT die `X-Request-Id`; damit findet sie
den Datensatz genau dieser Anfrage.
