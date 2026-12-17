import {
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  hostHeaderValidationResponse,
  oauthMetadataResponse,
  requireBearerAuth,
} from '@modelcontextprotocol/server';
import { SCOPES, createAuthServer, type AuthServerOptions } from './auth-server.js';
import { createNotesServer, type NotesStore } from './notes.js';

export type AppOptions = {
  publicUrl: URL; // where clients reach this service, e.g. https://notes.example.com
  demoPassword: string;
  fetchClientMetadata?: AuthServerOptions['fetchClientMetadata'];
};

/**
 * One web-standard fetch handler with two roles on the same origin:
 *  - authorization server: /.well-known/oauth-authorization-server, /authorize, /token
 *  - resource server: /.well-known/oauth-protected-resource/mcp and the MCP endpoint /mcp
 */
export function createApp({ publicUrl, demoPassword, fetchClientMetadata }: AppOptions) {
  const mcpUrl = new URL('/mcp', publicUrl);
  const as = createAuthServer({ issuer: publicUrl, resource: mcpUrl, demoPassword, fetchClientMetadata });

  const store: NotesStore = new Map();
  const mcp = createMcpHandler(() => createNotesServer(store));
  const requireToken = requireBearerAuth({
    verifier: as.verifier,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(mcpUrl),
    expectedResource: mcpUrl, // RFC 8707: refuse tokens minted for another resource
  });
  const metadataOptions = { oauthMetadata: as.metadata, resourceServerUrl: mcpUrl, scopesSupported: [...SCOPES], resourceName: 'Notes MCP server' };

  async function fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === '/healthz') return new Response('ok'); // before the Host check: platforms probe via internal hostnames

    // DNS-rebinding guard: only answer for our own public hostname.
    const badHost = hostHeaderValidationResponse(request, [publicUrl.hostname]);
    if (badHost) return badHost;

    const metadata = oauthMetadataResponse(request, metadataOptions);
    if (metadata) return metadata;

    if (pathname === '/authorize') return as.authorize(request);
    if (pathname === '/token') return as.token(request);
    if (pathname === '/mcp') {
      const auth = await requireToken(request);
      if (auth instanceof Response) return auth; // 401 with WWW-Authenticate: Bearer resource_metadata=...
      return mcp.fetch(request, { authInfo: auth });
    }
    return new Response('Not found', { status: 404 });
  }

  return { fetch, close: () => mcp.close(), mcpUrl, store };
}
