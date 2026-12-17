import { createHash, randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  Client,
  InsufficientScopeError,
  IssuerMismatchError,
  StreamableHTTPClientTransport,
  UnauthorizedError,
  type OAuthClientInformationMixed,
  type OAuthClientProvider,
  type OAuthDiscoveryState,
  type OAuthTokens,
  type StreamableHTTPClientTransportOptions,
} from '@modelcontextprotocol/client';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';

const PASSWORD = 'correct-horse-battery-staple';
const CLIENT_ID = 'https://client.example.com/oauth/client.json';
const REDIRECT_URI = 'http://127.0.0.1:8976/callback'; // never served: the test reads the Location header instead
const clientMetadata = {
  client_name: 'E2E Test Client',
  redirect_uris: [REDIRECT_URI],
  grant_types: ['authorization_code'],
  response_types: ['code'],
  token_endpoint_auth_method: 'none',
};

// Stand-in for the client's HTTPS host serving its Client ID Metadata Document (CIMD).
const fetchClientMetadata: typeof fetch = async (url) =>
  String(url) === CLIENT_ID ? Response.json({ client_id: CLIENT_ID, ...clientMetadata }) : new Response('not found', { status: 404 });

let server: Server;
let base: URL;
let mcpUrl: URL;
let app: ReturnType<typeof createApp>;

beforeAll(async () => {
  server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  app = createApp({ publicUrl: base, demoPassword: PASSWORD, fetchClientMetadata });
  mcpUrl = app.mcpUrl;
  server.on('request', toNodeHandler(app));
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  await app.close();
});

/** In-memory OAuth client state, as a desktop MCP host would keep it (minus the keychain). */
class TestProvider implements OAuthClientProvider {
  readonly clientMetadataUrl = CLIENT_ID;
  readonly redirectUrl = REDIRECT_URI;
  readonly clientMetadata = clientMetadata;
  authUrl?: URL;
  lastState?: string;
  private info?: OAuthClientInformationMixed;
  private saved?: OAuthTokens;
  private verifier?: string;
  private discovery?: OAuthDiscoveryState;

  clientInformation() { return this.info; }
  saveClientInformation(info: OAuthClientInformationMixed) { this.info = info; }
  tokens() { return this.saved; }
  saveTokens(tokens: OAuthTokens) { this.saved = tokens; }
  state() { return (this.lastState = randomUUID()); }
  saveDiscoveryState(state: OAuthDiscoveryState) { this.discovery = state; }
  discoveryState() { return this.discovery; }
  redirectToAuthorization(url: URL) { this.authUrl = url; }
  saveCodeVerifier(v: string) { this.verifier = v; }
  codeVerifier() {
    if (!this.verifier) throw new Error('no code verifier');
    return this.verifier;
  }
}

const newClient = () => new Client({ name: 'e2e', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });

/** Plays the user's browser: submits the login form and returns the redirect back to the client. */
async function submitLogin(authUrl: URL, username: string, password = PASSWORD) {
  const form = new URLSearchParams(authUrl.searchParams);
  form.set('username', username);
  form.set('password', password);
  return fetch(new URL('/authorize', base), { method: 'POST', body: form, redirect: 'manual' });
}

/** Full authorization-code + PKCE flow driven by the SDK client, then a connected client. */
async function signIn(username: string, transportOptions: StreamableHTTPClientTransportOptions = {}) {
  const provider = new TestProvider();
  const client = newClient();
  await expect(client.connect(new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider }))).rejects.toBeInstanceOf(UnauthorizedError);

  const authUrl = provider.authUrl!;
  expect(authUrl.origin + authUrl.pathname).toBe(new URL('/authorize', base).href);
  expect(authUrl.searchParams.get('client_id')).toBe(CLIENT_ID); // CIMD URL, no dynamic registration
  expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');

  const loginPage = await fetch(authUrl);
  expect(loginPage.status).toBe(200);
  expect(await loginPage.text()).toContain('E2E Test Client'); // name read from the metadata document

  const res = await submitLogin(authUrl, username);
  expect(res.status).toBe(302);
  const callback = new URL(res.headers.get('location')!);
  expect(callback.searchParams.get('state')).toBe(provider.lastState);
  expect(callback.searchParams.get('iss')).toBe(base.href.replace(/\/$/, ''));

  await new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider }).finishAuth(callback.searchParams);
  await client.connect(new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider, ...transportOptions }));
  return { client, provider };
}

const call = async (client: Client, name: string, args: Record<string, unknown> = {}) =>
  (await client.callTool({ name, arguments: args })).structuredContent as any;

describe('discovery', () => {
  it('serves RFC 9728 protected resource metadata', async () => {
    const prm = await (await fetch(new URL('/.well-known/oauth-protected-resource/mcp', base))).json();
    expect(prm.resource).toBe(mcpUrl.href);
    expect(prm.authorization_servers).toEqual([base.href.replace(/\/$/, '')]);
    expect(prm.scopes_supported).toEqual(['notes:read', 'notes:write']);
  });

  it('advertises CIMD, PKCE S256 and the iss response parameter', async () => {
    const meta = await (await fetch(new URL('/.well-known/oauth-authorization-server', base))).json();
    expect(meta).toMatchObject({
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
    });
    expect(meta.registration_endpoint).toBeUndefined();
  });

  it('answers 401 with a resource_metadata challenge when no token is sent', async () => {
    const res = await fetch(mcpUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('/.well-known/oauth-protected-resource/mcp');
  });
});

describe('end-to-end OAuth flow with the SDK client', () => {
  it('alice (read + write) signs in and uses every tool', async () => {
    const { client, provider } = await signIn('alice');
    expect(client.getNegotiatedProtocolVersion()).toBe('2026-07-28');
    expect(provider.tokens()?.scope).toBe('notes:read notes:write');

    expect(await call(client, 'whoami')).toEqual({ user: 'alice', clientId: CLIENT_ID, scopes: ['notes:read', 'notes:write'] });
    const note = await call(client, 'add_note', { title: 'Buy coffee', body: 'Two bags' });
    expect(note).toMatchObject({ title: 'Buy coffee', body: 'Two bags' });
    expect((await call(client, 'list_notes')).notes).toEqual([note]);
    await client.close();
  });

  it('bob (read only) is granted notes:read only and is refused add_note', async () => {
    // The client asks for every scope the server supports; the authorization server grants per user.
    const { client, provider } = await signIn('bob', { onInsufficientScope: 'throw' });
    expect(provider.tokens()?.scope).toBe('notes:read');
    expect(await call(client, 'whoami')).toMatchObject({ user: 'bob', scopes: ['notes:read'] });
    expect((await call(client, 'list_notes')).notes).toEqual([]); // alice's notes are not visible

    const refused = client.callTool({ name: 'add_note', arguments: { title: 'Hack' } });
    await expect(refused).rejects.toBeInstanceOf(InsufficientScopeError);
    await expect(refused).rejects.toMatchObject({ requiredScope: 'notes:write' });
    expect(app.store.get('bob')).toBeUndefined();
    await client.close();
  });

  it('rejects an authorization response whose iss does not match (RFC 9207 mix-up defense)', async () => {
    const provider = new TestProvider();
    await expect(newClient().connect(new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider }))).rejects.toBeInstanceOf(UnauthorizedError);
    const callback = new URL((await submitLogin(provider.authUrl!, 'alice')).headers.get('location')!);
    callback.searchParams.set('iss', 'https://evil.example.com');
    await expect(new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider }).finishAuth(callback.searchParams)).rejects.toBeInstanceOf(IssuerMismatchError);
  });
});

describe('authorization server hardening', () => {
  const verifier = 'v'.repeat(64);
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const authorizeParams = (overrides: Record<string, string> = {}) =>
    new URLSearchParams({
      response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: challenge,
      code_challenge_method: 'S256', state: 's1', scope: 'notes:read', resource: mcpUrl.href, ...overrides,
    });
  const authorize = (params: URLSearchParams, username = 'alice', password = PASSWORD) =>
    fetch(new URL('/authorize', base), { method: 'POST', body: new URLSearchParams([...params, ['username', username], ['password', password]]), redirect: 'manual' });
  const exchange = (code: string, codeVerifier: string) =>
    fetch(new URL('/token', base), {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: codeVerifier, client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, resource: mcpUrl.href }),
    });
  const codeFrom = (res: Response) => new URL(res.headers.get('location')!).searchParams.get('code')!;

  it('requires the PKCE verifier and burns the code after one use', async () => {
    const code = codeFrom(await authorize(authorizeParams()));
    const wrong = await exchange(code, 'x'.repeat(64));
    expect(wrong.status).toBe(400);
    expect((await wrong.json()).error).toBe('invalid_grant');
    expect((await exchange(code, verifier)).status).toBe(400); // already consumed by the failed attempt

    const fresh = codeFrom(await authorize(authorizeParams()));
    const ok = await exchange(fresh, verifier);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({ token_type: 'Bearer', scope: 'notes:read' });
    expect((await exchange(fresh, verifier)).status).toBe(400); // replay
  });

  it('never redirects to an unregistered redirect_uri', async () => {
    const res = await authorize(authorizeParams({ redirect_uri: 'https://evil.example.com/cb' }));
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('rejects a client whose metadata document is missing', async () => {
    const res = await authorize(authorizeParams({ client_id: 'https://client.example.com/other.json' }));
    expect(res.status).toBe(400);
  });

  it('rejects wrong passwords without redirecting', async () => {
    const res = await authorize(authorizeParams(), 'alice', 'wrong-password-123');
    expect(res.status).toBe(401);
    expect(res.headers.get('location')).toBeNull();
  });

  it('denies bob a write-only request instead of widening his grant', async () => {
    const res = await authorize(authorizeParams({ scope: 'notes:write' }), 'bob');
    expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBe('access_denied');
  });

  it('refuses tokens for another resource (RFC 8707)', async () => {
    const res = await authorize(authorizeParams({ resource: 'https://other.example.com/mcp' }));
    expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBe('invalid_target');
  });

  it('escapes client-controlled text on the login page', async () => {
    const page = await fetch(new URL(`/authorize?${authorizeParams({ state: '"><script>alert(1)</script>' })}`, base));
    const html = await page.text();
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;');
  });
});
