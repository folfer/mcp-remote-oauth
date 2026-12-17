import { randomUUID } from 'node:crypto';
import { McpServer, requireScopes } from '@modelcontextprotocol/server';
import type { ServerContext } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

type Note = { id: string; title: string; body: string; createdAt: string };

// ponytail: in-memory, one process. Swap for a database keyed by user id to run more than one replica.
export type NotesStore = Map<string, Note[]>;

const NoteSchema = z.object({ id: z.string(), title: z.string(), body: z.string(), createdAt: z.string() });

/** The bearer middleware already verified the token; the user id travels in AuthInfo.extra. */
function userOf(ctx: ServerContext): string {
  const userId = ctx.http?.authInfo?.extra?.userId;
  if (typeof userId !== 'string') throw new Error('No authenticated user on this request');
  return userId;
}

const json = <T extends Record<string, unknown>>(data: T) => ({
  content: [{ type: 'text' as const, text: JSON.stringify(data) }],
  structuredContent: data,
});

export function createNotesServer(store: NotesStore): McpServer {
  const server = new McpServer({ name: 'notes', version: '0.1.0' });

  server.registerTool(
    'whoami',
    {
      description: 'Returns the signed-in user and the OAuth scopes granted to this client.',
      outputSchema: z.object({ user: z.string(), clientId: z.string(), scopes: z.array(z.string()) }),
      annotations: { readOnlyHint: true },
    },
    async (ctx) => {
      const auth = ctx.http!.authInfo!;
      return json({ user: userOf(ctx), clientId: auth.clientId, scopes: auth.scopes });
    },
  );

  server.registerTool(
    'list_notes',
    {
      description: "Lists the signed-in user's notes, newest first. Requires the notes:read scope.",
      outputSchema: z.object({ notes: z.array(NoteSchema) }),
      annotations: { readOnlyHint: true },
      scopeChallenge: requireScopes('notes:read'),
    },
    async (ctx) => json({ notes: [...(store.get(userOf(ctx)) ?? [])].reverse() }),
  );

  server.registerTool(
    'add_note',
    {
      description: "Adds a note to the signed-in user's notebook. Requires the notes:write scope.",
      inputSchema: z.object({
        title: z.string().min(1).max(200),
        body: z.string().max(10_000).default(''),
      }),
      outputSchema: NoteSchema,
      annotations: { readOnlyHint: false, destructiveHint: false },
      scopeChallenge: requireScopes('notes:write'),
    },
    async ({ title, body }, ctx) => {
      const note = { id: randomUUID(), title, body, createdAt: new Date().toISOString() };
      const user = userOf(ctx);
      store.set(user, [...(store.get(user) ?? []), note]);
      return json(note);
    },
  );

  return server;
}
