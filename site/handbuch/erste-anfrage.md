# Erste Anfrage

Ziel dieser Seite: eine Antwort vom Modell, in unter fünf Minuten. Ersetzen Sie
die Basis-URL und den Modellnamen durch die Werte, die Sie von Ihrer IT haben.

## Mit curl

```bash
curl "$EINFACHLLM_BASE_URL/chat/completions" \
  -H "Authorization: Bearer $EINFACHLLM_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "mistral-large-eu",
    "messages": [{"role": "user", "content": "Erklär mir Rate-Limiting in zwei Sätzen."}]
  }'
```

Kommt eine JSON-Antwort mit `choices[0].message.content`, funktioniert alles:
Schlüssel, Modell, Netzwerkweg.

## Mit dem OpenAI-SDK für Python

Sie brauchen kein eigenes SDK. Das offizielle OpenAI-Paket spricht mit
einfachllm, sobald Sie `base_url` setzen.

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url=os.environ["EINFACHLLM_BASE_URL"],  # https://…/v1
    api_key=os.environ["EINFACHLLM_API_KEY"],  # ein_…
)

antwort = client.chat.completions.create(
    model="mistral-large-eu",
    messages=[{"role": "user", "content": "Erklär mir Rate-Limiting in zwei Sätzen."}],
)
print(antwort.choices[0].message.content)
```

## Mit dem OpenAI-SDK für TypeScript

```ts
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: process.env.EINFACHLLM_BASE_URL,   // https://…/v1
  apiKey: process.env.EINFACHLLM_API_KEY,     // ein_…
});

const antwort = await client.chat.completions.create({
  model: "mistral-large-eu",
  messages: [{ role: "user", content: "Erklär mir Rate-Limiting in zwei Sätzen." }],
});
console.log(antwort.choices[0].message.content);
```

## Streaming

Streaming funktioniert unverändert — das Gateway reicht die Teilantworten
durch, ohne sie zwischenzuspeichern:

```python
strom = client.chat.completions.create(
    model="mistral-large-eu",
    messages=[{"role": "user", "content": "Zähl von 1 bis 20."}],
    stream=True,
)
for stueck in strom:
    print(stueck.choices[0].delta.content or "", end="", flush=True)
```

## Was das Gateway sonst noch versteht

Neben `/chat/completions` stehen diese Endpunkte bereit:

| Endpunkt | Wofür |
| --- | --- |
| `POST /v1/chat/completions` | Chat, Tool-Calls, Streaming |
| `POST /v1/responses` | die neuere Responses-API |
| `POST /v1/embeddings` | Vektoren für Suche und RAG |
| `POST /v1/rerank` | Trefferlisten neu sortieren |
| `GET /v1/models` | [welche Modelle Ihr Schlüssel darf](./modelle) |

Neue Parameter der OpenAI-API werden an OpenAI-kompatible Ziele unverändert
durchgereicht — Sie sind nicht darauf angewiesen, dass das Gateway sie kennt.
Bei Zielen mit eigenem Protokoll (etwa Anthropic oder Bedrock) wird die Anfrage
übersetzt; dort kann ein Parameter entfallen.

## Anfragen zuordnen (optional)

Wenn Ihre Anwendung für mehrere Endnutzer oder Agenten arbeitet, können Sie das
mitschicken. Die Angaben tauchen in der Kostenauswertung auf und beeinflussen
die Authentifizierung nicht:

```bash
-H "X-EinfachLLM-End-User: kundennummer-4711" \
-H "X-EinfachLLM-Agent: rechnungs-bot" \
-H "X-EinfachLLM-Session: sitzung-abc"
```

`X-EinfachLLM-End-User` und `X-EinfachLLM-Agent` sind reine Zuordnungs-Tags.
`X-EinfachLLM-Session` kann das Routing beeinflussen: Hat Ihre IT für ein Modell
Session-Affinität eingeschaltet, bleiben Anfragen derselben Session beim selben
Ziel. Die Namen sind die Standardwerte — Ihre IT kann sie umbenennen.

## Wenn etwas schiefgeht

Jede Antwort auf einen `/v1`-Aufruf — auch jede Fehlermeldung — trägt einen Kopfzeileneintrag
`X-Request-Id`. Notieren Sie ihn, wenn Sie ein Problem melden; damit findet Ihre
IT den Datensatz genau dieser Anfrage wieder.

```bash
curl -i "$EINFACHLLM_BASE_URL/models" -H "Authorization: Bearer $EINFACHLLM_API_KEY" | head -20
```

Die Bedeutung der Fehlercodes steht unter [Fehlermeldungen](./fehlermeldungen).
