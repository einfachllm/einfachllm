# Verfügbare Modelle

## Welche Modelle darf ich nutzen?

Fragen Sie das Gateway. Die Liste ist bereits auf Ihren Schlüssel gefiltert —
was Sie hier sehen, dürfen Sie auch aufrufen:

```bash
curl "$EINFACHLLM_BASE_URL/models" \
  -H "Authorization: Bearer $EINFACHLLM_API_KEY"
```

```json
{
  "object": "list",
  "data": [
    {
      "id": "mistral-large-eu",
      "object": "model",
      "created": 1763078400,
      "owned_by": "einfachllm",
      "kind": "model",
      "region": "eu"
    },
    {
      "id": "schnell",
      "object": "model",
      "created": 1763078400,
      "owned_by": "einfachllm",
      "kind": "alias",
      "region": "eu"
    }
  ]
}
```

`created` ist der Startzeitpunkt des Gateways in Sekunden seit 1970 — kein
Modell-Datum. Die Karte enthält außerdem, soweit das Gateway die Angaben kennt:
Region (`local`, `eu` oder `other`), Kontextfenster, maximale Ausgabelänge,
Fähigkeiten und Preise.

Dieselbe key-gefilterte Liste erscheint im [Playground](./playground), sobald
Sie dort Ihren Schlüssel laden. Die Seite **Modelle** in der Weboberfläche zeigt
dagegen den gesamten Katalog des Gateways — also auch Modelle, die Ihr Schlüssel
nicht aufrufen darf.

## Modelle und Aliase

In der Liste stehen zwei Arten von Namen nebeneinander, und der Unterschied ist
für Sie wichtig:

- **Ein Modell** (`kind: model`) zeigt auf genau ein Ziel bei genau einem
  Anbieter.
- **Ein Alias** (`kind: alias`) ist ein Name, hinter dem Ihre IT ein oder
  mehrere Ziele hinterlegt hat — etwa ein lokales Modell mit einem EU-Anbieter
  als Ausweichziel.

Für Ihren Code sieht beides gleich aus: ein Name im Feld `model`. Der
Unterschied zeigt sich im Betrieb — bei einem Alias kann eine Anfrage
automatisch auf ein anderes Ziel ausweichen, wenn das erste nicht antwortet.

::: tip Verwenden Sie Aliase, wenn es welche gibt
Namen wie `schnell`, `guenstig` oder `standard` sind bewusst so gewählt, dass
Ihre IT das dahinterliegende Modell wechseln kann, ohne dass Sie Ihren Code
anfassen müssen.
:::

## Welches Ziel hat tatsächlich geantwortet?

Bei erfolgreichen Anfragen tragen die Antwortkopfzeilen den echten Weg:

```
X-EinfachLLM-Routed-Provider: mistral-eu
X-EinfachLLM-Routed-Model: mistral-large-latest
```

Das ist reine Metainformation ohne Inhalt — nützlich, wenn Sie wissen wollen,
ob ein Ausweichziel eingesprungen ist.

## Ein Modell fehlt in der Liste

Dann gilt eine von zwei Erklärungen:

1. **Es ist für Ihren Schlüssel oder Ihr Team nicht freigegeben.** Ein Aufruf
   endet mit 403 `model_not_allowed`. Ihre IT kann die Freigabe erweitern.
2. **Es ist im Gateway gar nicht konfiguriert.** Ein Aufruf endet mit
   404 `model_not_found`. Hier muss ein Anbieter oder Modell in der
   Konfiguration ergänzt werden.

Wenn Sie ein Modell brauchen, das außerhalb der EU läuft, kann es sein, dass
Ihre Organisation das grundsätzlich untersagt hat — siehe
[Datenschutz](./datenschutz).
