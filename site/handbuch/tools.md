# Tools anbinden

## Die allgemeine Regel

Jedes Werkzeug, das eine **eigene OpenAI-Basis-URL** erlaubt und die
Chat-Completions-API nutzt, funktioniert mit einfachllm. Sie suchen in den
Einstellungen nach einem Feld mit einem dieser Namen:

> Base URL · API Base · `OPENAI_API_BASE` · `OPENAI_BASE_URL` · Custom Endpoint

und tragen dort ein:

```
https://llm.ihre-organisation.de/v1
```

Als API-Schlüssel kommt Ihr `ein_…`-Schlüssel hinein, als Modellname einer aus
[`GET /v1/models`](./modelle). Mehr ist nicht nötig — Streaming, Tool-Calls und
Systemprompts verhalten sich wie gewohnt.

Findet sich kein solches Feld, unterstützt das Werkzeug nur OpenAI direkt. Dann
hilft nur eine andere Integration oder ein Wechsel des Werkzeugs.

## Umgebungsvariablen

Viele Kommandozeilen-Werkzeuge lesen die OpenAI-Variablen. Manche erwarten
`OPENAI_BASE_URL`, andere `OPENAI_API_BASE` — setzen Sie die Variable, die Ihr
Werkzeug dokumentiert:

```bash
export OPENAI_BASE_URL="https://llm.ihre-organisation.de/v1"   # z. B. OpenAI-SDK, LangChain
export OPENAI_API_BASE="https://llm.ihre-organisation.de/v1"   # z. B. aider
export OPENAI_API_KEY="ein_…"
```

::: warning Prüfen Sie, was Sie damit umlenken
Diese Variablen gelten für **jedes** Werkzeug in dieser Shell. Wenn Sie
daneben noch direkt mit OpenAI arbeiten, setzen Sie sie lieber pro Projekt
(`.env`) als global im Profil.
:::

## LangChain (Python)

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    base_url="https://llm.ihre-organisation.de/v1",
    api_key="ein_…",
    model="mistral-large-eu",
)
```

Für Embeddings gilt dasselbe mit `OpenAIEmbeddings` und einem Embedding-Modell
aus Ihrer Liste.

## Editoren und Coding-Assistenten

Werkzeuge wie Continue, Cursor oder aider bringen alle eine Einstellung für
einen OpenAI-kompatiblen Endpunkt mit. Das Muster ist überall gleich — hier am
Beispiel einer Continue-Konfiguration:

```json
{
  "models": [
    {
      "title": "einfachllm",
      "provider": "openai",
      "apiBase": "https://llm.ihre-organisation.de/v1",
      "apiKey": "ein_…",
      "model": "mistral-large-eu"
    }
  ]
}
```

Bei aider genügen `OPENAI_API_BASE` und `OPENAI_API_KEY` plus
`--model openai/mistral-large-eu`.

## Chat-Oberflächen und Automatisierung

- **Open WebUI** und ähnliche Chat-Frontends: `OPENAI_API_BASE_URL` auf die
  Gateway-URL setzen, Schlüssel hinterlegen. Die Modellauswahl füllt sich dann
  aus `GET /v1/models`, zeigt also genau Ihre Freigaben.
- **n8n, Make, Zapier** und andere Automatisierungswerkzeuge: Nur wenn das
  Werkzeug beim OpenAI-Zugang eine abweichende Basis-URL zulässt, dort
  eintragen; sonst lässt es sich nicht anbinden.

## Was Sie beim Verteilen beachten sollten

Wenn Sie ein Werkzeug für ein ganzes Team einrichten, geben Sie **nicht Ihren
persönlichen Schlüssel weiter**. Er hängt an Ihrem Budget, und der Verbrauch
wird Ihnen zugerechnet. Lassen Sie sich stattdessen von Ihrer IT einen
Schlüssel für das Team oder den Dienst ausstellen — der lässt sich getrennt
begrenzen und im Ernstfall einzeln sperren.
