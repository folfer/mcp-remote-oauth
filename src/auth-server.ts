// Minimal OAuth 2.1 authorization server for the demo: authorization code + PKCE (S256),
// public clients identified by Client ID Metadata Documents, RFC 9207 `iss` in the
// authorization response, RFC 8707 resource binding. Opaque tokens kept in memory.
//
// ponytail: single-process, in-memory codes/tokens and no refresh tokens. In production,
// put a real identity provider here (Keycloak, Auth0, Entra ID, ...) and keep only the
// resource-server half (see app.ts).
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { AuthInfo, OAuthMetadata } from '@modelcontextprotocol/server';
import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';

export const SCOPES = ['notes:read', 'notes:write'] as const;

/** Demo users and the scopes each one may be granted. */
export const USERS: Record<string, readonly string[]> = {
  alice: ['notes:read', 'notes:write'],
  bob: ['notes:read'],
};

const CODE_TTL_S = 60;
const TOKEN_TTL_S = 3600;
const CIMD_MAX_BYTES = 5 * 1024;

export type AuthServerOptions = {
  issuer: URL; // also the base URL of the endpoints
  resource: URL; // the MCP endpoint tokens are minted for
  demoPassword: string;
  /** Used to download client metadata documents. Injected in tests (no TLS there). */
  fetchClientMetadata?: typeof fetch;
};

type ClientMetadata = { client_id: string; client_name?: string; redirect_uris: string[] };
type AuthRequest = {
  client: ClientMetadata;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  scopes: string[];
  resource: string;
};
type Grant = { userId: string; clientId: string; scopes: string[]; resource: string; expiresAt: number };

const now = () => Math.floor(Date.now() / 1000);
const randomToken = () => randomBytes(32).toString('base64url');
const sha256 = (s: string) => createHash('sha256').update(s).digest('base64url');
const sameString = (a: string, b: string) => {
  const [x, y] = [Buffer.from(a), Buffer.from(b)];
  return x.length === y.length && timingSafeEqual(x, y);
};
const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const sameResource = (a: string, b: string) => a.replace(/\/$/, '') === b.replace(/\/$/, '');

class AuthorizeError extends Error {}

export function createAuthServer(opts: AuthServerOptions) {
  const issuer = opts.issuer.href.replace(/\/$/, '');
  const fetchClientMetadata = opts.fetchClientMetadata ?? fetch;
  const codes = new Map<string, Grant & { codeChallenge: string; redirectUri: string }>();
  const tokens = new Map<string, Grant>();

  const metadata: OAuthMetadata = {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    scopes_supported: [...SCOPES],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
  };

  /** CIMD: the client_id is an HTTPS URL whose JSON document describes the client. */
  async function resolveClient(clientId: string): Promise<ClientMetadata> {
    let url: URL;
    try {
      url = new URL(clientId);
    } catch {
      throw new AuthorizeError('client_id must be a Client ID Metadata Document URL');
    }
    if (url.protocol !== 'https:' || url.pathname === '/') throw new AuthorizeError('client_id must be an https URL with a path');
    // ponytail: no SSRF guard against private IP ranges and no caching; add both before exposing this publicly.
    const res = await fetchClientMetadata(url, { redirect: 'error', signal: AbortSignal.timeout(5000) }).catch(() => null);
    if (!res?.ok) throw new AuthorizeError('could not fetch the client metadata document');
    const text = await res.text();
    if (text.length > CIMD_MAX_BYTES) throw new AuthorizeError('client metadata document is too large');
    let doc: Partial<ClientMetadata>;
    try {
      doc = JSON.parse(text);
    } catch {
      throw new AuthorizeError('client metadata document is not JSON');
    }
    if (doc.client_id !== clientId) throw new AuthorizeError('client metadata document client_id does not match its URL');
    if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) throw new AuthorizeError('client metadata document has no redirect_uris');
    return doc as ClientMetadata;
  }

  /** Validates an authorization request. Errors before the redirect URI is trusted are shown, never redirected. */
  async function parseAuthRequest(p: URLSearchParams): Promise<AuthRequest | { redirectError: string; to: string; state: string | null }> {
    const client = await resolveClient(p.get('client_id') ?? '');
    const redirectUri = p.get('redirect_uri') ?? '';
    if (!client.redirect_uris.includes(redirectUri)) throw new AuthorizeError('redirect_uri is not registered for this client');
    const state = p.get('state');
    const fail = (error: string) => ({ redirectError: error, to: redirectUri, state });

    if (p.get('response_type') !== 'code') return fail('unsupported_response_type');
    const codeChallenge = p.get('code_challenge') ?? '';
    if (p.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return fail('invalid_request');
    const resource = p.get('resource') ?? opts.resource.href;
    if (!sameResource(resource, opts.resource.href)) return fail('invalid_target');
    const scopes = (p.get('scope') ?? SCOPES.join(' ')).split(' ').filter(Boolean);
    if (scopes.some((s) => !(SCOPES as readonly string[]).includes(s))) return fail('invalid_scope');
    return { client, redirectUri, state, codeChallenge, scopes, resource };
  }

  function redirect(to: string, params: Record<string, string | null>): Response {
    const url = new URL(to);
    for (const [k, v] of Object.entries(params)) if (v !== null) url.searchParams.set(k, v);
    url.searchParams.set('iss', issuer); // RFC 9207: lets the client detect mix-up attacks
    return new Response(null, { status: 302, headers: { location: url.href, 'cache-control': 'no-store' } });
  }

  const page = (status: number, body: string) =>
    new Response(`<!doctype html><meta charset="utf-8"><title>Sign in</title><body style="font-family:system-ui;max-width:28rem;margin:3rem auto">${body}</body>`, {
      status,
      headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'" },
    });

  function loginPage(p: URLSearchParams, req: AuthRequest, error?: string): Response {
    const hidden = [...p].filter(([k]) => k !== 'username' && k !== 'password')
      .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`).join('');
    return page(error ? 401 : 200, `
      <h1>Sign in</h1>
      <p><strong>${escapeHtml(req.client.client_name ?? req.client.client_id)}</strong> wants access to your notes with: <code>${escapeHtml(req.scopes.join(' '))}</code></p>
      ${error ? `<p style="color:#b00">${escapeHtml(error)}</p>` : ''}
      <form method="post" action="/authorize">${hidden}
        <p><label>User <input name="username" autocomplete="username" required></label></p>
        <p><label>Password <input name="password" type="password" autocomplete="current-password" required></label></p>
        <button>Allow</button>
      </form>
      <p><small>Demo users: alice (notes:read, notes:write), bob (notes:read).</small></p>`);
  }

  async function authorize(request: Request): Promise<Response> {
    const isPost = request.method === 'POST';
    const p = isPost ? new URLSearchParams(await request.text()) : new URL(request.url).searchParams;
    let req: Awaited<ReturnType<typeof parseAuthRequest>>;
    try {
      req = await parseAuthRequest(p);
    } catch (err) {
      if (err instanceof AuthorizeError) return page(400, `<h1>Invalid request</h1><p>${escapeHtml(err.message)}</p>`);
      throw err;
    }
    if ('redirectError' in req) return redirect(req.to, { error: req.redirectError, state: req.state });
    if (!isPost) return loginPage(p, req);

    const userId = p.get('username') ?? '';
    const allowed = Object.hasOwn(USERS, userId) ? USERS[userId] : undefined;
    if (!allowed || !sameString(p.get('password') ?? '', opts.demoPassword)) return loginPage(p, req, 'Wrong user or password.');

    // Per-user scopes: grant only what this user may have, even if the client asked for more.
    const scopes = req.scopes.filter((s) => allowed.includes(s));
    if (scopes.length === 0) return redirect(req.redirectUri, { error: 'access_denied', state: req.state });

    const code = randomToken();
    codes.set(code, {
      userId, clientId: req.client.client_id, scopes, resource: req.resource,
      codeChallenge: req.codeChallenge, redirectUri: req.redirectUri, expiresAt: now() + CODE_TTL_S,
    });
    return redirect(req.redirectUri, { code, state: req.state });
  }

  async function token(request: Request): Promise<Response> {
    const fail = (error: string, description: string, status = 400) =>
      Response.json({ error, error_description: description }, { status, headers: { 'cache-control': 'no-store' } });
    if (request.method !== 'POST') return fail('invalid_request', 'use POST', 405);
    const p = new URLSearchParams(await request.text());
    if (p.get('grant_type') !== 'authorization_code') return fail('unsupported_grant_type', 'only authorization_code is supported');

    const code = p.get('code') ?? '';
    const grant = codes.get(code);
    codes.delete(code); // single use, even when the exchange fails
    if (!grant || grant.expiresAt < now()) return fail('invalid_grant', 'unknown or expired code');
    if (grant.clientId !== p.get('client_id') || grant.redirectUri !== p.get('redirect_uri')) return fail('invalid_grant', 'client or redirect_uri mismatch');
    if (!sameString(sha256(p.get('code_verifier') ?? ''), grant.codeChallenge)) return fail('invalid_grant', 'PKCE verification failed');
    const resource = p.get('resource');
    if (resource && !sameResource(resource, grant.resource)) return fail('invalid_target', 'resource mismatch');

    const accessToken = randomToken();
    tokens.set(accessToken, { ...grant, expiresAt: now() + TOKEN_TTL_S });
    return Response.json(
      { access_token: accessToken, token_type: 'Bearer', expires_in: TOKEN_TTL_S, scope: grant.scopes.join(' ') },
      { headers: { 'cache-control': 'no-store' } },
    );
  }

  /** Resource-server side: the SDK's bearer middleware calls this for every MCP request. */
  async function verifyAccessToken(accessToken: string): Promise<AuthInfo> {
    const grant = tokens.get(accessToken);
    if (!grant || grant.expiresAt < now()) throw new OAuthError(OAuthErrorCode.InvalidToken, 'unknown or expired token');
    return {
      token: accessToken,
      clientId: grant.clientId,
      scopes: grant.scopes,
      expiresAt: grant.expiresAt,
      resource: new URL(grant.resource),
      extra: { userId: grant.userId },
    };
  }

  return { metadata, authorize, token, verifier: { verifyAccessToken } };
}
