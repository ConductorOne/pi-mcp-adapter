/**
 * Build the per-server XAA provider configuration from a ServerEntry. The
 * system-AS client credentials reuse the existing OAuthConfig carrier
 * (clientId + clientSecret/clientSecretEnv) and the optional ID-JAG scope.
 */

import type { ServerEntry } from "./types.ts";
import { resolveSecret } from "./utils.ts";
import type { McpXaaConfig } from "./mcp-xaa-provider.ts";

export function buildXaaProviderConfig(definition: ServerEntry): McpXaaConfig {
  const oauth = definition.oauth ? definition.oauth : undefined;
  const clientId = oauth?.clientId;
  if (!clientId) {
    throw new Error(
      'XAA server requires oauth.clientId (the agent\'s client id at the system authorization server).',
    );
  }
  return {
    client: {
      clientId,
      clientSecret: resolveSecret(oauth?.clientSecret, oauth?.clientSecretEnv),
    },
    scope: oauth?.scope,
    overrides: definition.xaa,
  };
}
