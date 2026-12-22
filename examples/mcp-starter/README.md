# MCP starter (example upstream)

A minimal [MCP](https://modelcontextprotocol.io) server for trying einfachllm's
`/mcp` gateway end to end. It is **an example, not part of einfachllm**: no
authentication, no persistence, no hardening. Run it next to a local gateway,
not in production.

One file (`server.mjs`), Node built-ins only, MCP revision `2025-06-18` over
Streamable HTTP. It exposes:

| Kind | Name | Notes |
| --- | --- | --- |
| tool | `echo` | returns `text` unchanged |
| tool | `add` | adds `a` and `b` |
| tool | `web_search` | DuckDuckGo HTML search (title, URL, snippet); no API key, needs outbound HTTPS |
| resource | `starter://readme` | how the example is wired |
| prompt | `summarize` | one `text` argument |

The gateway prefixes everything with the server id you register, so with the id
`starter` they appear as `starter__echo`, `starter__add` and
`starter__web_search`, and prompt `starter__summarize`. The resource URI is
prefixed the same way, i.e. `starter://readme` is listed and read as
`starter__starter://readme`.

## 1. Start it in the gateway's compose project

From the repository root, add the file to the same `-f` set that starts your
gateway, so the service lands on the project network and the gateway can
resolve `mcp-starter`:

```bash
docker compose -f docker-compose.yml -f examples/mcp-starter/compose.yaml up -d
```

With the full local set (`start-compose-stack.sh`) add this file to the list there, or
spell the chain out with one more `-f examples/mcp-starter/compose.yaml`.

If the gateway runs outside that project (native binary, another compose
project), start the example alone and attach it to the gateway's network:

```bash
docker compose -f examples/mcp-starter/compose.yaml up -d --build
docker network connect <gateway-network> <mcp-starter-container>
```

## 2. Register it

In the admin UI: **MCP servers → Add server**

| Field | Value |
| --- | --- |
| id | `starter` |
| region | `local` |
| base URL | `http://mcp-starter:9000/mcp` |
| auth | none |

The form proposes that new tools wait for approval. Approve `echo`, `add` and
`web_search` on the server's **Tools** tab, or set new tools to be allowed;
until then they are not listed and calls are refused. A server added through the API
allows new tools by default.

Or through the API, then publish:

```bash
curl -X POST localhost:8000/admin/api/config/items/mcp_servers \
  -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY" -H 'content-type: application/json' \
  -d '{"entry":{"id":"starter","region":"local","base_url":"http://mcp-starter:9000/mcp"}}'

curl -X POST localhost:8000/admin/reload -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY"
```

Saving on the MCP servers page already publishes; the explicit reload is for
the API path.

## 3. Call it through the gateway

Any application key can use it (no MCP-scoping configured):

```bash
KEY=ein_...            # an einfachllm application key, not the master key
GW=http://localhost:8000

# the tool list now carries starter__echo and starter__add
curl -s "$GW/mcp" -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

curl -s "$GW/mcp" -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"starter__echo","arguments":{"text":"hello"}}}'
# {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"hello"}]}}

curl -s "$GW/mcp" -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"starter__web_search","arguments":{"query":"model context protocol","max_results":3}}}'
# {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"1. …\n   https://…\n   …"}]}}

curl -s "$GW/mcp" -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"starter__starter://readme"}}'
```

The gateway sends the upstream `initialize` handshake itself; this server is
stateless and issues no `Mcp-Session-Id`.

## 4. Clean up

Remove the server on the MCP servers page (or `DELETE
/admin/api/config/items/mcp_servers/starter` followed by `POST /admin/reload`),
then stop the container:

```bash
docker compose -f docker-compose.yml -f examples/mcp-starter/compose.yaml rm -sf mcp-starter
```

## Notes

- The gateway does not start this server and does not depend on it. It is a
  scratch upstream for local testing.
- `web_search` scrapes DuckDuckGo's no-JS HTML endpoint: no key, but also no
  contract. It needs outbound HTTPS, is rate-limited, and breaks if the markup
  changes. Use a real search MCP server (with an API key) for anything beyond
  local testing.
- `GET /mcp` on this server answers `405`: it offers no server-initiated
  notification stream, which the gateway treats as the spec-legal "not
  offered".
- To exercise upstream auth, register the server with an `api_key`; this
  example does not check one.
