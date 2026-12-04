import { parseArgs } from "node:util";

import { createDatabase, databaseUrlFromEnvironment } from "@agng/db";

import {
  formatOwnerTenantOutput,
  normalizeOwnerEmail,
  resolveActiveOwnerTenantId,
} from "./owner-tenant.js";

function ownerEmailFromArguments(args: readonly string[]): string {
  const { values } = parseArgs({
    args,
    options: { email: { type: "string" } },
    strict: true,
    allowPositionals: false,
  });
  if (!values.email) throw new Error("--email is required.");
  return normalizeOwnerEmail(values.email);
}

async function main(): Promise<void> {
  const email = ownerEmailFromArguments(process.argv.slice(2));
  const database = createDatabase(databaseUrlFromEnvironment(), {
    applicationName: "agng-cloud-bridge-owner-tenant",
    maxConnections: 1,
  });
  try {
    process.stdout.write(
      formatOwnerTenantOutput(await resolveActiveOwnerTenantId(database, email)),
    );
  } finally {
    await database.close();
  }
}

await main().catch((error: unknown) => {
  process.stderr.write(
    `${error instanceof Error ? error.message : "Owner tenant resolution failed safely."}\n`,
  );
  process.exitCode = 1;
});
