# mcp-remote-oauth
> A remote MCP server over Streamable HTTP, protected by OAuth 2.1 the way the 2026-07-28 MCP spec asks: PKCE, Client ID Metadata Documents, RFC 9728 discovery, RFC 9207 `iss` and per-user scopes.

[![CI](https://github.com/folfer/mcp-remote-oauth/actions/workflows/ci.yml/badge.svg)](https://github.com/folfer/mcp-remote-oauth/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![TypeScript](https://img.shields.io/badge/TypeScript-3178C6)

## What this demonstrates

- A **remote MCP server** (Streamable HTTP, protocol 2026-07-28) built with the v2 TypeScript SDK (`@modelcontextprotocol/server` 2.5) and served from plain `node:http`.
- **OAuth 2.1 resource server** using the SDK helpers: `requireBearerAuth` with audience binding (RFC 8707), **Protected Resource Metadata** (RFC 9728) and per-tool `scopeChallenge`s that answer `403 insufficient_scope`.
- A **minimal authorization server** (~200 lines) for the demo: authorization code + **PKCE S256**, public clients identified by **Client ID Metadata Documents** (CIMD, the replacement for Dynamic Client Registration), and the **`iss` authorization response parameter** (RFC 9207) against mix-up attacks.
- **Per-user scopes**: `alice` may get `notes:read notes:write`, `bob` only `notes:read`, whatever the client asks for.
- An **end-to-end test** where the official SDK client discovers the server, runs the browser leg, exchanges the code and calls tools over real HTTP.

## Architecture

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client (SDK)
    participant B as Browser (user)
    participant S as This service<br/>(resource server + demo authorization server)
    participant M as Client metadata host<br/>(https://client.example.com/oauth/client.json)

    C->>S: POST /mcp (no token)
    S-->>C: 401 WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp"
    C->>S: GET /.well-known/oauth-protected-resource/mcp (RFC 9728)
    S-->>C: resource, authorization_servers, scopes_supported
    C->>S: GET /.well-known/oauth-authorization-server (RFC 8414)
    S-->>C: endpoints, S256, client_id_metadata_document_supported, authorization_response_iss_parameter_supported
    C->>B: open /authorize?client_id=<CIMD URL>&code_challenge=...&resource=.../mcp&state=...
    B->>S: GET /authorize
    S->>M: GET client metadata document (https, no redirects, max 5 KB)
    M-->>S: client_name, redirect_uris
    S-->>B: login page showing the client name and requested scopes
    B->>S: POST /authorize (user + password)
    Note over S: grant = requested scopes ∩ scopes allowed for this user
    S-->>B: 302 redirect_uri?code&state&iss
    B->>C: callback (client checks state, SDK checks iss)
    C->>S: POST /token (code + code_verifier + resource)
    S-->>C: access_token (1 h, bound to .../mcp), scope
    C->>S: POST /mcp (Bearer token) tools/call
    S-->>C: result, or 403 insufficient_scope for a missing scope
```

Tools exposed at `/mcp`:

| Tool | Scope | What it does |
| --- | --- | --- |
| `whoami` | any valid token | signed-in user, client id and granted scopes |
| `list_notes` | `notes:read` | the user's own notes, newest first |
| `add_note` | `notes:write` | adds a note to the user's notebook |

## Quick start

```bash
pnpm install
pnpm test                                   # e2e OAuth flow over real HTTP on 127.0.0.1

cp .env.example .env                        # set DEMO_PASSWORD (12+ chars)
DEMO_PASSWORD=change-me-please pnpm start   # http://localhost:3000/mcp
```

With Docker:

```bash
docker build -t mcp-remote-oauth .
docker run --rm -p 3000:3000 -e DEMO_PASSWORD=change-me-please mcp-remote-oauth
curl -s http://localhost:3000/.well-known/oauth-protected-resource/mcp
```

Connecting a client: point any MCP host that supports OAuth with Client ID Metadata Documents at `http://localhost:3000/mcp`. The host must publish its metadata document on an HTTPS URL (that URL is its `client_id`); this server does not support Dynamic Client Registration, which the 2026-07-28 spec deprecates.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | Port the HTTP server listens on |
| `PUBLIC_URL` | `http://localhost:$PORT` | Public base URL. Becomes the OAuth `issuer` and the resource `$PUBLIC_URL/mcp`. Must be `https` outside localhost. Requests for any other `Host` get `403`. |
| `DEMO_PASSWORD` | — (required) | Password shared by the demo users `alice` and `bob`, at least 12 characters |

## How it works

- **`src/app.ts`**: one web-standard `fetch(request)` handler that routes well-known metadata (`oauthMetadataResponse` from the SDK), `/authorize`, `/token`, `/healthz` and `/mcp`. On `/mcp`, `requireBearerAuth` verifies the token and its audience, then `createMcpHandler(...).fetch(request, { authInfo })` serves MCP. Host-header validation guards against DNS rebinding.
- **`src/auth-server.ts`**: the demo authorization server. It resolves the client from its CIMD URL (checks `client_id` matches the URL and the `redirect_uri` is listed), renders a login page with escaped client-controlled text, issues single-use 60 s codes bound to client, redirect URI, PKCE challenge, scopes and resource, and exchanges them for opaque 1 h tokens. `verifyAccessToken` is the resource-server half used by the SDK middleware.
- **`src/notes.ts`**: the `McpServer` factory. Tools read the user from `ctx.http.authInfo.extra.userId`; `scopeChallenge: requireScopes('notes:write')` makes the SDK answer `403 insufficient_scope` (with `WWW-Authenticate`) before the handler runs.
- **`src/index.ts`**: `node:http` + `toNodeHandler` from `@modelcontextprotocol/node`.
- **`test/e2e.test.ts`**: starts the server on a random port and drives the SDK `Client` with an `OAuthClientProvider` (CIMD URL as `client_id`). The test plays the browser: it fetches the login page, posts the form and hands the redirect to `transport.finishAuth()`. The CIMD host is a stub `fetch` because the test has no TLS; everything else is real HTTP.

## Results

Measured on 2026-12-17 (macOS, Node 24.13, `@modelcontextprotocol/server` 2.5.0, `@modelcontextprotocol/client` 2.5.0):

| Check | Result |
| --- | --- |
| `pnpm test` (real HTTP on 127.0.0.1) | 13/13 passing, ~0.4 s |
| Negotiated protocol | `2026-07-28` |
| alice: full flow, `whoami`, `add_note`, `list_notes` | pass; token scope `notes:read notes:write` |
| bob: full flow, `list_notes` | pass; token scope `notes:read`, does not see alice's notes |
| bob: `add_note` | refused with `InsufficientScopeError` (`requiredScope: notes:write`), nothing written |
| Tampered `iss` in the callback | `IssuerMismatchError` |
| Wrong PKCE verifier, code replay, unregistered `redirect_uri`, unknown CIMD, wrong password, foreign `resource`, HTML injection in `state` | all refused (see the hardening tests) |
| Mutation check: removing `requireScopes('notes:write')` or the per-user scope filter | the matching tests fail, as they should |

Manual check of the compiled server (`node dist/index.js`): `/healthz` answers `ok`, the RFC 9728 document is served, `/mcp` without a token returns `401` with `resource_metadata`, a foreign `Host` gets `403`, and the process refuses to start without `DEMO_PASSWORD`.

The Docker image builds locally (185 MB, runs as the non-root `node` user), and `/healthz` plus the RFC 9728 metadata document answer correctly from the container; the CI workflow builds it on every push.

## Deploy notes

- **Any container platform** works (Fly.io, Render, Railway, Google Cloud Run, a VM with Caddy/Nginx). Terminate TLS at the platform or proxy and set `PUBLIC_URL=https://your-domain` so the issuer, the resource URL and the Host check match what clients see.
- **Run one replica.** Codes, tokens and notes live in memory; a second replica would not know the first one's tokens, and a restart signs everybody out. For more, move them to Redis/Postgres or, better, replace the demo authorization server with a real identity provider.
- `/healthz` is answered before the Host check so platform probes on internal hostnames work. The image runs as the unprivileged `node` user.

## Security notes

- **The authorization server is a demo.** One shared password, no account lockout or rate limiting, no CSRF token on the login form, no refresh tokens or revocation. In production keep only the resource-server half and use an IdP that supports CIMD and RFC 9207.
- **CIMD fetching is an SSRF surface.** The server only fetches `https` URLs with a path, refuses redirects, caps size at 5 KB and times out after 5 s, but it does **not** block private IP ranges or cache documents. Add both before exposing it.
- **Tokens are audience-bound**: the authorization server refuses a `resource` other than `$PUBLIC_URL/mcp`, and `requireBearerAuth({ expectedResource })` rejects tokens for any other resource, so a token stolen from another server is useless here (and vice versa).
- **Least privilege by user, not by client**: a client can ask for `notes:write`, but `bob` never gets it; a request for scopes the user cannot have is answered with `access_denied`.
- Errors before the redirect URI is validated are rendered as a page, never redirected (no open redirect). Client-controlled text is HTML-escaped and the page sends a restrictive CSP and `X-Frame-Options: DENY`.

## Where this breaks

- Clients that only know Dynamic Client Registration (no CIMD) cannot connect.
- In-memory state: single process only, lost on restart.
- Access tokens last one hour and there is no refresh token, so long sessions need a new browser round trip.
- The step-up flow (client re-authorizing to get `notes:write`) is not exercised: the test uses `onInsufficientScope: 'throw'`. With the SDK default the client would re-open the browser, and bob would still be granted `notes:read` only.

## Project structure

```
src/
  index.ts         node:http entry point
  app.ts           routing: metadata, OAuth endpoints, bearer gate, MCP handler
  auth-server.ts   demo authorization server (PKCE, CIMD, iss) + token verifier
  notes.ts         McpServer with the notes tools and scope challenges
test/
  e2e.test.ts      SDK client completes the OAuth flow over HTTP; hardening tests
Dockerfile         multi-stage build, runs as non-root
```

## 🇧🇷 Resumo em português

Servidor MCP remoto (Streamable HTTP, protocolo 2026-07-28) protegido por OAuth 2.1 do jeito que a especificação atual do MCP pede: descoberta via Protected Resource Metadata (RFC 9728), authorization code com PKCE, clientes identificados por Client ID Metadata Document (CIMD, que substitui o registro dinâmico), parâmetro `iss` na resposta de autorização (RFC 9207) e tokens presos ao recurso (RFC 8707). O serviço é um bloco de notas: `notes:read` lista, `notes:write` cria, e os escopos são por usuário (a `alice` pode escrever, o `bob` só ler).

Para rodar: `pnpm install && pnpm test` executa o fluxo OAuth completo com o cliente oficial do SDK em HTTP real. Para subir: `DEMO_PASSWORD=... pnpm start` ou `docker build` + `docker run` (veja acima). O servidor de autorização embutido é só para demonstração; em produção use um provedor de identidade de verdade e mantenha só a parte de resource server.

O projeto demonstra segurança aplicada a agentes de IA: autenticação de clientes MCP remotos, menor privilégio por usuário, defesa contra mix-up, open redirect e SSRF, e testes que provam que um token sem `notes:write` é recusado.

## License

[MIT](LICENSE) © 2026 Victor Calazans
