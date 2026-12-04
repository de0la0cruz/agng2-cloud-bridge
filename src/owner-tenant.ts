import type { DatabaseHandle } from "@agng/db";

export function normalizeOwnerEmail(value: string): string {
  const email = value.trim().toLocaleLowerCase("en-US");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email) || email.length > 320) {
    throw new Error("--email must be a valid address.");
  }
  return email;
}

export async function resolveActiveOwnerTenantId(
  database: DatabaseHandle,
  normalizedEmail: string,
): Promise<string> {
  const memberships = await database.client<{ tenant_id: string }[]>`
    SELECT workspace_members.tenant_id
    FROM workspace_members
    INNER JOIN users ON users.id = workspace_members.user_id
    INNER JOIN workspaces ON workspaces.id = workspace_members.tenant_id
    WHERE workspace_members.role = 'owner'
      AND lower(users.email) = ${normalizedEmail}
      AND users.disabled_at IS NULL
      AND workspaces.deleted_at IS NULL
    ORDER BY workspace_members.tenant_id
    LIMIT 2
  `;
  return requireUniqueOwnerTenantId(memberships);
}

export function requireUniqueOwnerTenantId(memberships: readonly { tenant_id: string }[]): string {
  if (memberships.length !== 1) {
    throw new Error(
      "The normalized email must resolve to exactly one active local workspace owner.",
    );
  }
  return memberships[0]!.tenant_id;
}

export function formatOwnerTenantOutput(tenantId: string): string {
  return `${tenantId}\n`;
}
