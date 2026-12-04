import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline/promises";

import {
  DeviceKeyCeremonyAuthorizationReceiptSchema,
  DeviceKeyCeremonyChallengeSchema,
  DeviceKeyCeremonyConfirmationSchema,
  DeviceKeyCeremonyPreProofResolutionResultSchema,
  DeviceKeyCeremonyRecoveryResultSchema,
  OwnerControlCommandSchema,
  canonicalizeJson,
  type JsonValue,
  type DeviceRepairAuthorityRequest,
} from "@agng/cloud-contracts";
import { createDatabase, databaseUrlFromEnvironment } from "@agng/db";
import { AGNG_APPLICATION_BUILD_ID } from "@agng/shared";

import { parseCloudBridgeConfig } from "./config.js";
import {
  assertDeviceKeyAuthorizationMatchesLocalMetadata,
  assertDeviceRepairAuthorizationMatchesRequest,
  createDeviceRepairAuthorityRequest,
} from "./device-repair-authority.js";
import {
  assertDeviceKeyReconciliationAllowsNewCeremony,
  executeDeviceKeyCeremony,
  reconcileDeviceKeyCeremony,
  type DeviceKeyCeremonyCloudBoundary,
} from "./device-key-workflow.js";
import { createDatabaseLocalPairingPreflightStore } from "./local-pairing-preflight.js";
import { acquireProcessLock, type ProcessLock } from "./process-lock.js";

const CLIPBOARD_WRITE = "/usr/bin/pbcopy";
const CLIPBOARD_READ = "/usr/bin/pbpaste";

/**
 * Interactive macOS ceremony transport. Only the opaque local command ID is sent to cloud
 * authorization. Authorization receipts, enrollment, challenge, proof, and confirmation move
 * through the clipboard; no private key or secret is accepted through argv or printed.
 */
async function main(): Promise<void> {
  if (process.platform !== "darwin")
    throw new Error("Device-key ceremonies require macOS Keychain.");
  const config = parseCloudBridgeConfig();
  if (config.enabled) {
    throw new Error(
      "Set CLOUD_BRIDGE_ENABLED=false and stop the supervised bridge before a device-key ceremony.",
    );
  }
  if (!config.ownerTenantId) {
    throw new Error("CLOUD_BRIDGE_OWNER_TENANT_ID is required for a device-key ceremony.");
  }
  const localDisplayIdentity = process.env.CLOUD_BRIDGE_LOCAL_DISPLAY_IDENTITY?.trim();
  if (!localDisplayIdentity) {
    throw new Error(
      "CLOUD_BRIDGE_LOCAL_DISPLAY_IDENTITY must exactly match the controlled station_pairer email.",
    );
  }
  const database = createDatabase(databaseUrlFromEnvironment(), {
    applicationName: "agng-cloud-bridge-device-key-ceremony",
    maxConnections: 1,
  });
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  let lock: ProcessLock | undefined;
  let interactiveCloud: InteractiveDeviceKeyCeremonyCloudBoundary | undefined;
  try {
    lock = await acquireProcessLock(config.lockFile);
    const ownerUserIds = await createDatabaseLocalPairingPreflightStore(
      database,
    ).listActiveOwnerUserIds(config.ownerTenantId);
    if (ownerUserIds.length !== 1) {
      throw new Error("A device-key ceremony requires exactly one active local workspace owner.");
    }
    const ownerUserId = ownerUserIds[0]!;
    interactiveCloud = clipboardBoundary(prompt);
    const cloud = interactiveCloud;
    const reconciliation = await reconcileDeviceKeyCeremony({
      db: database.db,
      ownerTenantId: config.ownerTenantId,
      keychainService: config.keychainService,
      cloud,
    });
    assertDeviceKeyReconciliationAllowsNewCeremony(reconciliation);

    const mode = (
      await prompt.question(
        "Enter rotate for an owner-command rotation or re-pair for admin break-glass recovery: ",
      )
    ).trim();
    if (mode !== "rotate" && mode !== "re-pair") {
      throw new Error("Choose exactly rotate or re-pair.");
    }

    let repairRequest: DeviceRepairAuthorityRequest | undefined;
    if (mode === "rotate") {
      const commands = await database.db.query.cloudAdminCommands.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, config.ownerTenantId!),
            operators.eq(table.commandKind, "begin_device_rotation"),
            operators.eq(table.status, "acknowledged"),
          ),
        orderBy: (table, operators) => [operators.desc(table.updatedAt)],
        limit: 1,
      });
      const command = commands[0];
      if (!command) {
        throw new Error("No acknowledged local device-rotation command is available.");
      }
      await writeClipboard(
        canonicalizeJson({
          commandId: command.id,
          identitiesMatch: true,
        }),
      );
      process.stdout.write(
        "The opaque command-ID authorization request is on the clipboard. Paste it into the controlled cloud ceremony page.\n",
      );
    } else {
      const devices = await database.db.query.cloudBridgeDevices.findMany({
        where: (table, operators) =>
          config.deviceId
            ? operators.and(
                operators.eq(table.tenantId, config.ownerTenantId!),
                operators.eq(table.deviceId, config.deviceId),
              )
            : operators.eq(table.tenantId, config.ownerTenantId!),
        orderBy: (table, operators) => [operators.desc(table.updatedAt)],
        limit: 2,
      });
      if (devices.length !== 1) {
        throw new Error(
          "Re-pair requires one exact local device; set CLOUD_BRIDGE_DEVICE_ID when more than one exists.",
        );
      }
      const repairDevice = devices[0]!;
      repairRequest = createDeviceRepairAuthorityRequest({
        deviceId: repairDevice.deviceId,
        deviceRowVersion: repairDevice.rowVersion,
        keyVersion: repairDevice.keyVersion,
      });
      await writeClipboard(canonicalizeJson(repairRequest));
      process.stdout.write(
        "The exact non-secret repair-authority request is on the clipboard. Paste it into the controlled cloud ceremony page (or the restricted provider-admin repair routine), stage it once, then authorize the surfaced command ID.\n",
      );
    }

    await prompt.question("Copy the cloud authorization receipt and press Return: ");
    const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
      JSON.parse(await readClipboard()) as unknown,
    );
    if (
      (mode === "rotate" && authorization.ceremonyKind !== "rotate") ||
      (mode === "re-pair" && authorization.ceremonyKind !== "re_pair")
    ) {
      throw new Error("The cloud authorization receipt is for a different ceremony kind.");
    }

    const commandRow = await database.db.query.cloudAdminCommands.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, config.ownerTenantId!),
          operators.eq(table.id, authorization.commandId),
        ),
    });
    if (authorization.ceremonyKind === "rotate") {
      if (!commandRow || commandRow.status !== "acknowledged") {
        throw new Error("The receipt does not identify an acknowledged local owner command.");
      }
      const command = OwnerControlCommandSchema.parse(commandRow.commandPayload);
      if (
        command.commandKind !== "begin_device_rotation" ||
        command.commandId !== authorization.commandId ||
        command.commandSha256 !== authorization.commandSha256 ||
        command.ceremonyId !== authorization.ceremonyId ||
        command.targetDeviceId !== authorization.deviceId ||
        command.expectedRowVersion !== authorization.expectedDeviceRowVersion ||
        command.expectedKeyVersion !== authorization.currentKeyVersion ||
        command.ownerConfirmationSha256 !== authorization.ownerConfirmationSha256 ||
        command.reasonCode !== authorization.reasonCode
      ) {
        throw new Error("The cloud authorization receipt conflicts with its local owner command.");
      }
    } else if (commandRow) {
      throw new Error("Break-glass re-pair authority must not impersonate a local signed command.");
    } else {
      if (!repairRequest) throw new Error("The local repair-authority request is missing.");
      assertDeviceRepairAuthorizationMatchesRequest(authorization, repairRequest);
    }

    const device = await database.db.query.cloudBridgeDevices.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, config.ownerTenantId!),
          operators.eq(table.deviceId, authorization.deviceId),
        ),
    });
    if (!device) throw new Error("The cloud authorization receipt has no local device metadata.");
    assertDeviceKeyAuthorizationMatchesLocalMetadata(authorization, device);

    const confirmation = await executeDeviceKeyCeremony({
      db: database.db,
      ownerTenantId: config.ownerTenantId,
      actorUserId: ownerUserId,
      ownerCommandId: authorization.commandId,
      authorizationReceipt: authorization,
      buildIdentity: AGNG_APPLICATION_BUILD_ID,
      localDisplayIdentity,
      keychainService: config.keychainService,
      cloud,
    });
    await writeClipboard("AGNG device-key ceremony completed; sensitive ceremony data cleared.");
    process.stdout.write(
      `Device ${confirmation.deviceId} now uses key version ${confirmation.activeKeyVersion}. Restart the bridge to refresh its session.\n`,
    );
  } catch (error) {
    if (interactiveCloud?.sensitiveClipboardWasExposed()) {
      try {
        await writeClipboard(
          "AGNG device-key ceremony paused; sensitive clipboard data cleared and durable recovery state retained.",
        );
      } catch (cleanupError) {
        throw new AggregateError(
          [error, cleanupError],
          "The device-key ceremony failed and sensitive clipboard cleanup is required.",
        );
      }
    }
    throw error;
  } finally {
    prompt.close();
    try {
      await database.close();
    } finally {
      await lock?.release();
    }
  }
}

type InteractiveDeviceKeyCeremonyCloudBoundary = DeviceKeyCeremonyCloudBoundary & {
  sensitiveClipboardWasExposed(): boolean;
};

function clipboardBoundary(
  prompt: ReturnType<typeof createInterface>,
): InteractiveDeviceKeyCeremonyCloudBoundary {
  let sensitiveClipboardExposed = false;
  return {
    async issueChallenge(enrollment) {
      // Set the guard before pbcopy: the child may accept bytes before reporting a transport error.
      sensitiveClipboardExposed = true;
      await writeClipboard(canonicalizeJson({ enrollment, identitiesMatch: true } as JsonValue));
      await prompt.question(
        "Paste the enrollment into the cloud challenge step, copy its response, and press Return: ",
      );
      return DeviceKeyCeremonyChallengeSchema.parse(JSON.parse(await readClipboard()) as unknown);
    },
    async activate({ challenge, proof }) {
      // The proof contains the one-time code and signature. Durable recovery needs only its digest.
      sensitiveClipboardExposed = true;
      await writeClipboard(canonicalizeJson({ challenge, proof, identitiesMatch: true }));
      await prompt.question(
        "Paste the proof into the cloud confirmation step, copy its response, and press Return: ",
      );
      return DeviceKeyCeremonyConfirmationSchema.parse(
        JSON.parse(await readClipboard()) as unknown,
      );
    },
    async queryConfirmation(query) {
      await writeClipboard(canonicalizeJson({ query: { ...query }, identitiesMatch: true }));
      await prompt.question(
        "Activation response was lost. Paste this exact recovery query into the cloud ceremony page, copy its typed recovery result, and press Return: ",
      );
      return DeviceKeyCeremonyRecoveryResultSchema.parse(
        JSON.parse(await readClipboard()) as unknown,
      );
    },
    async resolvePreProof(query) {
      await writeClipboard(canonicalizeJson({ query: { ...query }, identitiesMatch: true }));
      await prompt.question(
        "Challenge response was lost. Paste this exact pre-proof resolution query into the cloud ceremony page, copy its terminal result, and press Return: ",
      );
      return DeviceKeyCeremonyPreProofResolutionResultSchema.parse(
        JSON.parse(await readClipboard()) as unknown,
      );
    },
    sensitiveClipboardWasExposed() {
      return sensitiveClipboardExposed;
    },
  };
}

async function writeClipboard(value: string): Promise<void> {
  const child = spawn(CLIPBOARD_WRITE, [], { stdio: ["pipe", "ignore", "ignore"] });
  if (!child.stdin) throw new Error("The macOS clipboard was unavailable.");
  child.stdin.end(value, "utf8");
  await requireSuccess(child);
}

async function readClipboard(): Promise<string> {
  const child = spawn(CLIPBOARD_READ, [], { stdio: ["ignore", "pipe", "ignore"] });
  let value = "";
  child.stdout?.setEncoding("utf8");
  child.stdout?.on("data", (chunk: string) => {
    if (value.length + chunk.length > 262_144) child.kill("SIGTERM");
    else value += chunk;
  });
  await requireSuccess(child);
  if (!value.trim()) throw new Error("The clipboard did not contain ceremony JSON.");
  return value;
}

async function requireSuccess(child: ReturnType<typeof spawn>): Promise<void> {
  const [code, signal] = (await once(child, "exit")) as [number | null, NodeJS.Signals | null];
  if (code !== 0 || signal !== null) throw new Error("A local ceremony helper failed.");
}

await main().catch((error: unknown) => {
  process.stderr.write(
    `${error instanceof Error ? error.message : "Device-key ceremony failed safely."}\n`,
  );
  process.exitCode = 1;
});
