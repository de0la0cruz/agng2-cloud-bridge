import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline/promises";

import {
  PairingChallengeSchema,
  PairingConfirmationResultSchema,
  InitialPairingResolutionResultSchema,
  LocalInitialPairingNotExposedReceiptSchema,
  canonicalizeJson,
  sha256Hex,
} from "@agng/cloud-contracts";
import {
  buildCloudExtensionSettingsPredicate,
  buildCloudPairingCeremonyPredicate,
  cloudBridgeDevices,
  cloudExtensionSettings,
  cloudPairingCeremonies,
  createDatabase,
  databaseUrlFromEnvironment,
  type Database,
  users,
  workspaceMembers,
  workspaces,
} from "@agng/db";
import { AGNG_APPLICATION_BUILD_ID } from "@agng/shared";
import { eq, inArray } from "drizzle-orm";

import { parseCloudBridgeConfig } from "./config.js";
import {
  assertExactFailClosedPairingState,
  buildInitialPairingResolutionQuery,
  createDatabaseLocalPairingPreflightStore,
  ensureInitialLocalPairingSettings,
  ensureNoLocalBridgeDevice,
  isExactSensitiveInitialPairingClipboardPayload,
  parseRecoverablePairingConfirmation,
  parseExactInitialPairingResolution,
  reconcileInitialPairingRecovery,
  requireActiveLocalPairingOwner,
} from "./local-pairing-preflight.js";
import {
  beginLocalPairing,
  cancelLocalPairingKey,
  commitLocalPairingKey,
  provePairingChallenge,
  stageLocalPairingKey,
  validatePairingConfirmation,
} from "./pairing.js";
import { acquireProcessLock, type ProcessLock } from "./process-lock.js";

const CLIPBOARD_WRITE = "/usr/bin/pbcopy";
const CLIPBOARD_READ = "/usr/bin/pbpaste";

/**
 * One-process ceremony: the one-time code exists only in memory and the macOS clipboard. Nothing
 * secret is printed, accepted on argv, or persisted in PostgreSQL.
 */
async function main(): Promise<void> {
  if (process.platform !== "darwin") throw new Error("Bridge pairing requires macOS Keychain.");
  const config = parseCloudBridgeConfig();
  if (config.enabled) {
    throw new Error(
      "Initial pairing requires CLOUD_BRIDGE_ENABLED=false so no bridge runtime can use pairing state.",
    );
  }
  if (!config.ownerTenantId) {
    throw new Error("CLOUD_BRIDGE_OWNER_TENANT_ID is required for pairing.");
  }
  const localDisplayIdentity = process.env.CLOUD_BRIDGE_LOCAL_DISPLAY_IDENTITY?.trim();
  if (!localDisplayIdentity) {
    throw new Error(
      "CLOUD_BRIDGE_LOCAL_DISPLAY_IDENTITY must exactly match the controlled station_pairer email.",
    );
  }
  const databaseUrl = databaseUrlFromEnvironment();
  const processLock = await acquireProcessLock(config.lockFile);
  const { database, prompt } = await openPairingResources(databaseUrl, processLock);
  let enrollmentId: string | undefined;
  let cloudConfirmed = false;
  let cloudReceiptPersisted = false;
  let pairingRecoveryRequired = false;
  let enrollmentExposed = false;
  let proofExposed = false;
  let exactRelatedClipboardSha256: string | undefined;
  let pairingFailure: Error | undefined;
  pairingAttempt: try {
    const preflightStore = createDatabaseLocalPairingPreflightStore(database);
    const ownerUserId = await requireActiveLocalPairingOwner(preflightStore, config.ownerTenantId);
    const persistedRecovery = await findPersistedPairingRecovery(database.db, config.ownerTenantId);
    if (persistedRecovery === "ambiguous") {
      pairingRecoveryRequired = true;
      throw new Error(
        "Multiple persisted initial-pairing recoveries require owner reconciliation; no Keychain item or clipboard receipt was changed.",
      );
    }
    if (
      persistedRecovery &&
      ["paired", "local_staged", "consumed"].includes(persistedRecovery.status)
    ) {
      enrollmentId = persistedRecovery.enrollmentId;
      cloudConfirmed = true;
      cloudReceiptPersisted = true;
      await recoverPersistedPairing({
        db: database.db,
        ownerTenantId: config.ownerTenantId,
        ownerUserId,
        keychainService: config.keychainService,
        ceremony: persistedRecovery,
      });
      process.stdout.write("The persisted cloud pairing receipt was reconciled locally.\n");
      break pairingAttempt;
    }
    const clipboardRecovery = await inspectClipboardPairingRecovery({
      ceremony: persistedRecovery,
      keyVersion: config.keyVersion,
    });
    if (clipboardRecovery.kind === "receipt_available") {
      enrollmentId = clipboardRecovery.enrollmentId;
      cloudConfirmed = true;
      await persistCloudPairingReceipt({
        db: database.db,
        ownerTenantId: config.ownerTenantId,
        enrollmentId,
        confirmation: clipboardRecovery.confirmation,
      });
      cloudReceiptPersisted = true;
      const recoveredCeremony = await findPersistedPairingRecovery(
        database.db,
        config.ownerTenantId,
      );
      if (!recoveredCeremony || recoveredCeremony === "ambiguous") {
        throw new Error("The recovered cloud pairing receipt was not durable.");
      }
      await recoverPersistedPairing({
        db: database.db,
        ownerTenantId: config.ownerTenantId,
        ownerUserId,
        keychainService: config.keychainService,
        ceremony: recoveredCeremony,
      });
      await replaceClipboardIfExact(
        clipboardRecovery.clipboardSha256,
        "AGNG pairing recovery completed; sensitive pairing data cleared.",
      );
      process.stdout.write("The clipboard pairing receipt was recovered and reconciled locally.\n");
      break pairingAttempt;
    }
    if (clipboardRecovery.kind === "terminal_unconsumed") {
      await reconcileTerminalInitialPairingCancellation({
        db: database.db,
        ownerTenantId: config.ownerTenantId,
        keychainService: config.keychainService,
        ceremony: clipboardRecovery.ceremony,
        result: clipboardRecovery.result,
      });
      await replaceClipboardIfExact(
        clipboardRecovery.clipboardSha256,
        "AGNG pairing cancellation reconciled; temporary key removed.",
      );
      process.stdout.write(
        "The exact cloud cancellation receipt was reconciled locally. A new enrollment may now begin.\n",
      );
    }
    if (clipboardRecovery.kind === "unresolved" || clipboardRecovery.kind === "ambiguous") {
      pairingRecoveryRequired = true;
      if (clipboardRecovery.kind === "unresolved" && clipboardRecovery.sensitiveClipboardSha256) {
        await replaceClipboardIfExact(
          clipboardRecovery.sensitiveClipboardSha256,
          "AGNG sensitive pairing payload cleared; authoritative recovery is required.",
        );
      }
      if (clipboardRecovery.kind === "unresolved") {
        process.stdout.write(
          `Non-secret exact recovery request (copy this into the cloud Pair station recovery panel):\n${canonicalizeJson(clipboardRecovery.query)}\n`,
        );
      }
      throw new Error(
        clipboardRecovery.kind === "ambiguous"
          ? "More than one unresolved local pairing challenge exists; do not create a new enrollment. Reconcile the exact controlled cloud ceremony before retrying."
          : "An unresolved initial pairing exists. Copy the non-secret exact request printed above into the cloud Pair station recovery panel, inspect or explicitly cancel it, copy the authoritative result, and rerun this command.",
      );
    }
    if (clipboardRecovery.kind === "pending") {
      pairingRecoveryRequired = true;
      process.stdout.write(
        `Non-secret exact cancellation request (copy this into the cloud Pair station recovery panel):\n${canonicalizeJson({ ...clipboardRecovery.query, action: "cancel" })}\n`,
      );
      throw new Error(
        "The cloud reports this exact initial pairing as pending. No local key was deleted. Copy the non-secret exact request printed above and explicitly cancel it in the controlled cloud panel if activation should not continue.",
      );
    }
    await ensureNoLocalBridgeDevice(preflightStore, config.ownerTenantId);
    await ensureInitialLocalPairingSettings(preflightStore, config.ownerTenantId, ownerUserId);
    const ceremony = await beginLocalPairing({
      service: config.keychainService,
      buildIdentity: AGNG_APPLICATION_BUILD_ID,
      localDisplayIdentity,
      keyVersion: config.keyVersion,
    });
    enrollmentId = ceremony.enrollment.enrollmentId;
    await database.db.insert(cloudPairingCeremonies).values({
      tenantId: config.ownerTenantId,
      enrollmentId,
      actorUserId: ownerUserId,
      enrollmentCodeSha256: ceremony.enrollmentCodeSha256,
      publicKeyFingerprint: ceremony.publicKeyFingerprint,
      protocolVersion: ceremony.enrollment.protocolVersion,
      buildIdentity: ceremony.enrollment.buildIdentity,
      status: "pending",
      expiresAt: new Date(ceremony.enrollment.expiresAt),
      deviceId: ceremony.enrollment.deviceId,
    });

    // Clipboard delivery may succeed before pbcopy reports an error. From this boundary the cloud
    // may create the exact session, so only an authoritative cloud cancellation may delete the key.
    enrollmentExposed = true;
    const serializedEnrollment = canonicalizeJson(ceremony.enrollment);
    exactRelatedClipboardSha256 = sha256Hex(serializedEnrollment);
    await writeClipboard(serializedEnrollment);
    process.stdout.write(
      `Enrollment ${enrollmentId} for device ${ceremony.enrollment.deviceId} is on the clipboard.\n` +
        "Paste it only into the narrow cloud Pair station page; the one-time code is not displayed here.\n",
    );
    await prompt.question(
      "After the cloud page shows a fresh challenge, copy it and press Return: ",
    );
    const challenge = PairingChallengeSchema.parse(JSON.parse(await readClipboard()) as unknown);
    await database.db
      .update(cloudPairingCeremonies)
      .set({ status: "challenge_verified", attemptCount: 1, updatedAt: new Date() })
      .where(buildCloudPairingCeremonyPredicate(config.ownerTenantId, enrollmentId));
    const proof = await provePairingChallenge({
      challenge,
      enrollmentId,
      deviceId: ceremony.enrollment.deviceId,
      oneTimeCode: ceremony.enrollment.oneTimeCode,
      service: config.keychainService,
    });
    // Once the proof leaves process memory, cloud activation is an ambiguous external outcome
    // until the redacted confirmation is validated and durably recorded. Preserve the only key
    // and ceremony even if pbcopy accepted bytes before reporting an error, or confirmation
    // transport/validation subsequently fails.
    proofExposed = true;
    const serializedProof = canonicalizeJson(proof);
    exactRelatedClipboardSha256 = sha256Hex(serializedProof);
    await writeClipboard(serializedProof);
    process.stdout.write(
      "The signed proof is on the clipboard. Paste it into the same cloud ceremony. No private key left this Mac.\n",
    );
    await prompt.question(
      "After cloud verification succeeds, copy the pairing confirmation JSON and press Return: ",
    );
    const rawConfirmation = await readClipboard();
    const confirmation = validatePairingConfirmation({
      confirmation: JSON.parse(rawConfirmation) as unknown,
      enrollment: ceremony.enrollment,
    });
    exactRelatedClipboardSha256 = sha256Hex(rawConfirmation);
    // Validation means the cloud has already activated this public key. From this point onward the
    // temporary private key is recovery-critical and must never be cancelled as an aborted pair.
    cloudConfirmed = true;
    await persistCloudPairingReceipt({
      db: database.db,
      ownerTenantId: config.ownerTenantId,
      enrollmentId,
      confirmation,
    });
    cloudReceiptPersisted = true;
    await reconcileInitialPairingRecovery("paired", {
      stageKey: () =>
        stageLocalPairingKey({
          enrollmentId: enrollmentId!,
          deviceId: confirmation.deviceId,
          service: config.keychainService,
          expectedPublicKeySha256: confirmation.publicKeySha256,
        }),
      markLocalStaged: () =>
        markLocalPairingStaged({
          db: database.db,
          ownerTenantId: config.ownerTenantId!,
          enrollmentId: enrollmentId!,
          ownerUserId,
          confirmation,
        }),
      commitMetadata: () =>
        completeLocalPairing({
          db: database.db,
          ownerTenantId: config.ownerTenantId!,
          enrollmentId: enrollmentId!,
          ownerUserId,
          protocolVersion: ceremony.enrollment.protocolVersion,
          buildIdentity: ceremony.enrollment.buildIdentity,
          confirmation,
        }),
      verifyConsumedMetadata: async () => undefined,
      cleanupTemporaryKey: async () => {
        await commitLocalPairingKey({
          enrollmentId: enrollmentId!,
          deviceId: confirmation.deviceId,
          service: config.keychainService,
          expectedPublicKeySha256: confirmation.publicKeySha256,
        });
        await markLocalPairingCleanupCompleted({
          db: database.db,
          ownerTenantId: config.ownerTenantId!,
          enrollmentId: enrollmentId!,
          expectedStatus: "consumed",
        });
      },
    });
    await replaceClipboardIfExact(
      exactRelatedClipboardSha256,
      "AGNG pairing completed; sensitive pairing data cleared.",
    );
    process.stdout.write(
      `Pairing is recorded locally for device ${confirmation.deviceId}. The bridge remains disabled.\n`,
    );
  } catch (error) {
    try {
      let cleanupError: unknown;
      let clipboardCleanupError: unknown;
      if (enrollmentId && config.ownerTenantId) {
        if (!enrollmentExposed && !proofExposed && !cloudConfirmed && !pairingRecoveryRequired) {
          await reconcileLocallyUnexposedInitialPairing({
            db: database.db,
            ownerTenantId: config.ownerTenantId,
            enrollmentId,
            keychainService: config.keychainService,
          }).catch((failure: unknown) => {
            cleanupError = failure;
          });
        }
      }
      let clipboardCleanupMarker: string | undefined;
      if (proofExposed && !cloudConfirmed) {
        clipboardCleanupMarker =
          "AGNG pairing activation outcome is unresolved; re-copy the redacted cloud confirmation before retrying.";
      } else if (enrollmentExposed && !proofExposed && !cloudConfirmed) {
        clipboardCleanupMarker =
          "AGNG pairing enrollment outcome is unresolved; sensitive enrollment data cleared and authoritative recovery is required.";
      } else if (
        (!enrollmentExposed && !proofExposed && !cloudConfirmed && !pairingRecoveryRequired) ||
        cloudReceiptPersisted
      ) {
        clipboardCleanupMarker = cloudConfirmed
          ? "AGNG pairing is cloud-confirmed and pending local recovery; clipboard pairing data cleared."
          : cleanupError
            ? "AGNG pairing aborted; temporary Keychain cleanup is required."
            : "AGNG pairing aborted; sensitive pairing data cleared.";
      }
      if (clipboardCleanupMarker && exactRelatedClipboardSha256) {
        await replaceClipboardIfExact(exactRelatedClipboardSha256, clipboardCleanupMarker).catch(
          (failure: unknown) => {
            clipboardCleanupError = failure;
          },
        );
      }
      if (cleanupError || clipboardCleanupError) {
        throw new AggregateError(
          [
            error,
            ...[cleanupError, clipboardCleanupError].filter((failure) => failure !== undefined),
          ],
          clipboardCleanupError
            ? "Pairing failed and sensitive clipboard cleanup is required."
            : "Pairing failed and temporary Keychain cleanup is required.",
        );
      }
      if (cloudConfirmed && !cloudReceiptPersisted) {
        throw new Error(
          "Cloud pairing was confirmed but its local receipt was not persisted. Keep the exact confirmation JSON on the clipboard and rerun this command after restoring PostgreSQL; do not delete the temporary Keychain key or start another pairing.",
          { cause: error },
        );
      }
      if (proofExposed && !cloudConfirmed) {
        throw new Error(
          "The pairing proof was exposed to the cloud ceremony, so activation outcome is unresolved. Do not delete the temporary Keychain key or start another pairing; re-copy the exact redacted confirmation from the existing controlled cloud ceremony and rerun this command.",
          { cause: error },
        );
      }
      if (enrollmentExposed && !cloudConfirmed) {
        throw new Error(
          "The enrollment may have reached the cloud. Do not delete its temporary Keychain key or start another pairing; rerun this command to obtain the exact authoritative recovery/cancellation request.",
          { cause: error },
        );
      }
      throw error;
    } catch (handledFailure) {
      pairingFailure = normalizePairingFailure(handledFailure);
    }
  }

  let cleanupFailure: Error | undefined;
  try {
    await closePairingResources({ database, prompt, processLock });
  } catch (failure) {
    cleanupFailure = normalizePairingFailure(failure);
  }
  if (pairingFailure !== undefined && cleanupFailure !== undefined) {
    throw new AggregateError(
      [pairingFailure, cleanupFailure],
      "Pairing failed and process resources also failed to close.",
    );
  }
  if (pairingFailure !== undefined) {
    throw pairingFailure;
  }
  if (cleanupFailure !== undefined) {
    throw cleanupFailure;
  }
}

function normalizePairingFailure(failure: unknown): Error {
  return failure instanceof Error
    ? failure
    : new Error("Pairing failed safely with a non-Error cause.", { cause: failure });
}

async function openPairingResources(
  databaseUrl: string,
  processLock: ProcessLock,
): Promise<{
  database: ReturnType<typeof createDatabase>;
  prompt: ReturnType<typeof createInterface>;
}> {
  let database: ReturnType<typeof createDatabase> | undefined;
  try {
    database = createDatabase(databaseUrl, {
      applicationName: "agng-cloud-bridge-pairing",
      maxConnections: 1,
    });
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    return { database, prompt };
  } catch (error) {
    const failures: unknown[] = [error];
    if (database) await database.close().catch((failure: unknown) => failures.push(failure));
    await processLock.release().catch((failure: unknown) => failures.push(failure));
    if (failures.length > 1) {
      throw new AggregateError(failures, "Pairing resource setup and cleanup failed.");
    }
    throw error;
  }
}

async function closePairingResources(input: {
  database: ReturnType<typeof createDatabase>;
  prompt: ReturnType<typeof createInterface>;
  processLock: ProcessLock;
}): Promise<void> {
  const failures: unknown[] = [];
  try {
    input.prompt.close();
  } catch (error) {
    failures.push(error);
  }
  await input.database.close().catch((error: unknown) => failures.push(error));
  await input.processLock.release().catch((error: unknown) => failures.push(error));
  if (failures.length === 1) throw failures[0];
  if (failures.length > 1) {
    throw new AggregateError(failures, "Pairing resource cleanup failed.");
  }
}

type ClipboardPairingRecoveryInspection =
  | { kind: "none" | "ambiguous" }
  | {
      kind: "unresolved";
      query: ReturnType<typeof buildInitialPairingResolutionQuery>;
      sensitiveClipboardSha256?: string;
    }
  | {
      kind: "pending";
      query: ReturnType<typeof buildInitialPairingResolutionQuery>;
    }
  | {
      kind: "terminal_unconsumed";
      ceremony: InitialPairingCeremonyRow;
      clipboardSha256: string;
      result: Extract<
        ReturnType<(typeof InitialPairingResolutionResultSchema)["parse"]>,
        { outcome: "terminal_unconsumed" }
      >;
    }
  | {
      kind: "receipt_available";
      enrollmentId: string;
      confirmation: ReturnType<(typeof PairingConfirmationResultSchema)["parse"]>;
      clipboardSha256: string;
    };

/**
 * A validated cloud response can outlive a local receipt write. The controlled cloud page keeps
 * only the redacted confirmation, so a restart may recover that receipt from the clipboard using
 * durable public ceremony fields. It never needs or reconstructs the one-time code.
 */
async function inspectClipboardPairingRecovery(input: {
  ceremony: InitialPairingCeremonyRow | undefined;
  keyVersion: number;
  now?: Date;
}): Promise<ClipboardPairingRecoveryInspection> {
  if (!input.ceremony) return { kind: "none" };
  const ceremony = input.ceremony;
  const query = initialPairingResolutionQuery(ceremony);

  let rawReceipt: unknown;
  let rawClipboard: string;
  try {
    rawClipboard = await readClipboard();
    rawReceipt = JSON.parse(rawClipboard) as unknown;
  } catch {
    return { kind: "unresolved", query };
  }
  const clipboardSha256 = sha256Hex(rawClipboard);
  const confirmation = parseRecoverablePairingConfirmation({
    rawReceipt,
    deviceId: ceremony.deviceId,
    keyVersion: input.keyVersion,
    publicKeySha256: ceremony.publicKeyFingerprint,
    enrollmentExpiresAt: ceremony.expiresAt,
    ...(input.now ? { now: input.now } : {}),
  });
  if (confirmation) {
    return {
      kind: "receipt_available",
      enrollmentId: ceremony.enrollmentId,
      confirmation,
      clipboardSha256,
    };
  }
  const resolution = parseExactInitialPairingResolution(rawReceipt, {
    enrollmentId: ceremony.enrollmentId,
    deviceId: ceremony.deviceId,
    keyVersion: input.keyVersion,
    publicKeySha256: ceremony.publicKeyFingerprint,
  });
  if (!resolution) {
    return {
      kind: "unresolved",
      query,
      ...(isExactSensitiveInitialPairingClipboardPayload(rawReceipt, {
        enrollmentId: ceremony.enrollmentId,
        deviceId: ceremony.deviceId,
        keyVersion: input.keyVersion,
        publicKeySha256: ceremony.publicKeyFingerprint,
        enrollmentCodeSha256: ceremony.enrollmentCodeSha256,
        protocolVersion: ceremony.protocolVersion,
        buildIdentity: ceremony.buildIdentity,
        expiresAt: ceremony.expiresAt,
      })
        ? { sensitiveClipboardSha256: clipboardSha256 }
        : {}),
    };
  }
  if (resolution.outcome === "pending") return { kind: "pending", query };
  if (resolution.outcome === "terminal_unconsumed") {
    return {
      kind: "terminal_unconsumed",
      ceremony,
      result: resolution,
      clipboardSha256,
    };
  }
  const recoveredConfirmation = parseRecoverablePairingConfirmation({
    rawReceipt: resolution.confirmation,
    deviceId: ceremony.deviceId,
    keyVersion: input.keyVersion,
    publicKeySha256: ceremony.publicKeyFingerprint,
    enrollmentExpiresAt: ceremony.expiresAt,
    ...(input.now ? { now: input.now } : {}),
  });
  return recoveredConfirmation
    ? {
        kind: "receipt_available",
        enrollmentId: ceremony.enrollmentId,
        confirmation: recoveredConfirmation,
        clipboardSha256,
      }
    : { kind: "unresolved", query };
}

function initialPairingResolutionQuery(ceremony: InitialPairingCeremonyRow) {
  return buildInitialPairingResolutionQuery({
    enrollmentId: ceremony.enrollmentId,
    deviceId: ceremony.deviceId,
    keyVersion: 1,
    publicKeySha256: ceremony.publicKeyFingerprint,
  });
}

async function reconcileTerminalInitialPairingCancellation(input: {
  db: Database;
  ownerTenantId: string;
  keychainService: string;
  ceremony: InitialPairingCeremonyRow;
  result: Extract<
    ReturnType<(typeof InitialPairingResolutionResultSchema)["parse"]>,
    { outcome: "terminal_unconsumed" }
  >;
}): Promise<void> {
  const result = InitialPairingResolutionResultSchema.parse(input.result);
  if (result.outcome !== "terminal_unconsumed") {
    throw new Error("Initial pairing cancellation requires a terminal-unconsumed cloud receipt.");
  }
  if (
    !parseExactInitialPairingResolution(result, {
      enrollmentId: input.ceremony.enrollmentId,
      deviceId: input.ceremony.deviceId,
      keyVersion: 1,
      publicKeySha256: input.ceremony.publicKeyFingerprint,
    })
  ) {
    throw new Error("The terminal cloud receipt does not match the exact local enrollment.");
  }
  const receiptSha256 = sha256Hex(canonicalizeJson(result));
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.ceremony.enrollmentId))
      .limit(1)
      .for("update");
    if (
      !ceremony ||
      ceremony.ceremonyKind !== "pair" ||
      ceremony.deviceId !== result.deviceId ||
      ceremony.publicKeyFingerprint !== result.publicKeySha256 ||
      ceremony.confirmationReceipt !== null ||
      ceremony.consumedAt !== null
    ) {
      throw new Error("The local enrollment is not terminally cancellable.");
    }
    if (ceremony.localCleanupCompletedAt) {
      if (ceremony.terminalResolutionReceiptSha256 !== receiptSha256) {
        throw new Error("The persisted terminal pairing resolution conflicts with this receipt.");
      }
      return;
    }
    await cancelLocalPairingKey({
      enrollmentId: input.ceremony.enrollmentId,
      service: input.keychainService,
    });
    const at = new Date();
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "cancelled",
        terminalResolutionReceipt: result,
        terminalResolutionReceiptSha256: receiptSha256,
        localCleanupCompletedAt: at,
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.ceremony.enrollmentId));
  });
}

async function reconcileLocallyUnexposedInitialPairing(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  keychainService: string;
}): Promise<void> {
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (
      ceremony &&
      (ceremony.ceremonyKind !== "pair" ||
        ceremony.status !== "pending" ||
        !ceremony.deviceId ||
        ceremony.confirmationReceipt !== null ||
        ceremony.consumedAt !== null ||
        ceremony.localCleanupCompletedAt !== null ||
        ceremony.terminalResolutionReceipt !== null)
    ) {
      throw new Error("The locally unexposed enrollment no longer matches its pending state.");
    }
    // The caller invokes this helper only while its in-memory boundary flag is still false. Keep
    // the row lock across Keychain deletion so no stale or concurrently activated row can lose the
    // only temporary private key.
    await cancelLocalPairingKey({
      enrollmentId: ceremony?.enrollmentId ?? input.enrollmentId,
      service: input.keychainService,
    });
    // The key may have been created immediately before a failed local insert. There is then no
    // durable row to terminalize, but the still-unexposed exact enrollment key is safe to remove.
    if (!ceremony) return;
    const at = new Date();
    const receipt = LocalInitialPairingNotExposedReceiptSchema.parse({
      receiptVersion: "agng-local-initial-pairing-not-exposed-v1",
      outcome: "terminal_unconsumed",
      authority: "local_process_not_exposed",
      enrollmentId: ceremony.enrollmentId,
      deviceId: ceremony.deviceId,
      keyVersion: 1,
      publicKeySha256: ceremony.publicKeyFingerprint,
      cancelledAt: at.toISOString(),
    });
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "cancelled",
        terminalResolutionReceipt: receipt,
        terminalResolutionReceiptSha256: sha256Hex(canonicalizeJson(receipt)),
        localCleanupCompletedAt: at,
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

async function markLocalPairingCleanupCompleted(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  expectedStatus: "consumed";
}): Promise<void> {
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.ceremonyKind !== "pair" || ceremony.status !== input.expectedStatus) {
      throw new Error("The local pairing cleanup marker does not match the exact ceremony state.");
    }
    if (input.expectedStatus === "consumed" && !ceremony.confirmationReceiptSha256) {
      throw new Error("Consumed pairing cleanup requires its durable cloud receipt.");
    }
    if (ceremony.localCleanupCompletedAt) return;
    const at = new Date();
    await transaction
      .update(cloudPairingCeremonies)
      .set({ localCleanupCompletedAt: at, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

async function persistCloudPairingReceipt(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  confirmation: ReturnType<(typeof PairingConfirmationResultSchema)["parse"]>;
}): Promise<void> {
  const receipt = PairingConfirmationResultSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(receipt));
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.ceremonyKind !== "pair") {
      throw new Error("The local pairing ceremony is missing.");
    }
    if (ceremony.confirmationReceiptSha256) {
      if (
        ceremony.confirmationReceiptSha256 !== receiptSha256 ||
        ceremony.deviceId !== receipt.deviceId
      ) {
        throw new Error("The persisted cloud pairing receipt conflicts with this response.");
      }
      return;
    }
    if (ceremony.status !== "challenge_verified") {
      throw new Error("The local pairing ceremony is not awaiting confirmation.");
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "paired",
        confirmationReceipt: receipt,
        confirmationReceiptSha256: receiptSha256,
        cloudActivatedAt: new Date(receipt.pairedAt),
        consumedAt: new Date(receipt.pairedAt),
        deviceId: receipt.deviceId,
        updatedAt: new Date(),
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

async function markLocalPairingStaged(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  ownerUserId: string;
  confirmation: ReturnType<(typeof PairingConfirmationResultSchema)["parse"]>;
}): Promise<void> {
  const confirmation = PairingConfirmationResultSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    assertInitialPairingReceipt(ceremony, {
      ownerUserId: input.ownerUserId,
      confirmation,
      receiptSha256,
    });
    if (ceremony.status === "consumed" || ceremony.status === "local_staged") return;
    if (ceremony.status !== "paired") {
      throw new Error("The cloud-confirmed initial pairing cannot be staged locally.");
    }
    const at = new Date();
    await transaction
      .update(cloudPairingCeremonies)
      .set({ status: "local_staged", localStagedAt: at, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

async function completeLocalPairing(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  ownerUserId: string;
  protocolVersion: string;
  buildIdentity: string;
  confirmation: ReturnType<(typeof PairingConfirmationResultSchema)["parse"]>;
}): Promise<void> {
  const confirmation = PairingConfirmationResultSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    assertInitialPairingReceipt(ceremony, {
      ownerUserId: input.ownerUserId,
      confirmation,
      receiptSha256,
    });
    if (ceremony.status === "consumed") {
      const devices = await transaction.query.cloudBridgeDevices.findMany({
        where: (table, operators) => operators.eq(table.tenantId, input.ownerTenantId),
        limit: 2,
      });
      assertConsumedInitialPairingMetadata({
        ceremony,
        device: devices.length === 1 ? devices[0] : undefined,
        confirmation,
      });
      return;
    }
    if (ceremony.status !== "local_staged" || !ceremony.localStagedAt) {
      throw new Error("The confirmed initial pairing key has not been staged locally.");
    }

    const [workspace] = await transaction
      .select({ id: workspaces.id, deletedAt: workspaces.deletedAt })
      .from(workspaces)
      .where(eq(workspaces.id, input.ownerTenantId))
      .limit(1)
      .for("update");
    const tenantMemberships = await transaction
      .select({ userId: workspaceMembers.userId, role: workspaceMembers.role })
      .from(workspaceMembers)
      .where(eq(workspaceMembers.tenantId, input.ownerTenantId))
      .for("update");
    const memberUsers =
      tenantMemberships.length === 0
        ? []
        : await transaction
            .select({ id: users.id, disabledAt: users.disabledAt })
            .from(users)
            .where(
              inArray(
                users.id,
                tenantMemberships.map((membership) => membership.userId),
              ),
            )
            .for("update");
    const activeOwnerUserIds = tenantMemberships
      .filter((membership) => membership.role === "owner")
      .filter(
        (membership) =>
          memberUsers.find((user) => user.id === membership.userId)?.disabledAt === null,
      )
      .map((membership) => membership.userId);
    if (
      !workspace ||
      workspace.deletedAt !== null ||
      activeOwnerUserIds.length !== 1 ||
      activeOwnerUserIds[0] !== input.ownerUserId
    ) {
      throw new Error("Initial pairing completion requires exactly one active workspace owner.");
    }

    // The workspace, every membership/user participating in the active-owner calculation, the
    // settings row, and the tenant device set form the final concurrency fence before mutation.
    // A concurrent owner/control/device change either commits first and fails exact revalidation,
    // or waits until this fail-closed completion transaction commits.
    const [settings] = await transaction
      .select()
      .from(cloudExtensionSettings)
      .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId))
      .limit(1)
      .for("update");
    if (!settings) throw new Error("Local Cloud Control settings are missing.");
    assertExactFailClosedPairingState(settings, input.ownerUserId);

    const existingDevices = await transaction
      .select({ deviceId: cloudBridgeDevices.deviceId })
      .from(cloudBridgeDevices)
      .where(eq(cloudBridgeDevices.tenantId, input.ownerTenantId))
      .limit(1)
      .for("update");
    if (existingDevices.length !== 0) {
      throw new Error("Initial pairing requires a tenant with no existing local bridge device.");
    }
    await transaction.insert(cloudBridgeDevices).values({
      tenantId: input.ownerTenantId,
      deviceId: confirmation.deviceId,
      keyVersion: confirmation.keyVersion,
      publicKeyFingerprint: confirmation.publicKeySha256,
      protocolVersion: input.protocolVersion,
      buildIdentity: input.buildIdentity,
      status: "offline",
      pairedAt: new Date(confirmation.pairedAt),
      rowVersion: 0,
    });
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "consumed",
        consumedAt: new Date(confirmation.pairedAt),
        deviceId: confirmation.deviceId,
        updatedAt: new Date(),
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
    await transaction
      .update(cloudExtensionSettings)
      .set({
        bridgeEnabled: false,
        bridgeStatus: "offline",
        stationStatus: "offline",
        rowVersion: settings.rowVersion + 1,
        updatedByUserId: input.ownerUserId,
        updatedAt: new Date(),
      })
      .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId));
  });
}

type InitialPairingCeremonyRow = typeof cloudPairingCeremonies.$inferSelect;
type InitialPairingDeviceRow = typeof cloudBridgeDevices.$inferSelect;

function assertInitialPairingReceipt(
  ceremony: InitialPairingCeremonyRow | undefined,
  input: {
    ownerUserId: string;
    confirmation: ReturnType<(typeof PairingConfirmationResultSchema)["parse"]>;
    receiptSha256: string;
  },
): asserts ceremony is InitialPairingCeremonyRow {
  if (
    !ceremony ||
    ceremony.ceremonyKind !== "pair" ||
    ceremony.actorUserId !== input.ownerUserId ||
    ceremony.confirmationReceiptSha256 !== input.receiptSha256 ||
    ceremony.deviceId !== input.confirmation.deviceId ||
    ceremony.publicKeyFingerprint !== input.confirmation.publicKeySha256 ||
    ceremony.confirmedDeviceRowVersion !== null
  ) {
    throw new Error("The durable initial-pairing receipt is missing or inconsistent.");
  }
}

function assertConsumedInitialPairingMetadata(input: {
  ceremony: InitialPairingCeremonyRow;
  device: InitialPairingDeviceRow | undefined;
  confirmation: ReturnType<(typeof PairingConfirmationResultSchema)["parse"]>;
}): void {
  const pairedAt = new Date(input.confirmation.pairedAt);
  if (
    !input.device ||
    input.device.deviceId !== input.confirmation.deviceId ||
    input.device.keyVersion !== input.confirmation.keyVersion ||
    input.device.publicKeyFingerprint !== input.confirmation.publicKeySha256 ||
    input.device.rowVersion < 0 ||
    input.device.pairedAt?.getTime() !== pairedAt.getTime() ||
    input.ceremony.cloudActivatedAt?.getTime() !== pairedAt.getTime() ||
    input.ceremony.consumedAt?.getTime() !== pairedAt.getTime() ||
    !input.ceremony.localStagedAt
  ) {
    throw new Error("The consumed initial-pairing device metadata is inconsistent.");
  }
}

async function findPersistedPairingRecovery(
  db: Database,
  ownerTenantId: string,
): Promise<InitialPairingCeremonyRow | "ambiguous" | undefined> {
  const ceremonies = await db.query.cloudPairingCeremonies.findMany({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, ownerTenantId),
        operators.eq(table.ceremonyKind, "pair"),
        operators.isNull(table.localCleanupCompletedAt),
      ),
    orderBy: (table, operators) => [operators.desc(table.updatedAt)],
    limit: 2,
  });
  if (ceremonies.length > 1) return "ambiguous";
  return ceremonies[0];
}

async function recoverPersistedPairing(input: {
  db: Database;
  ownerTenantId: string;
  ownerUserId: string;
  keychainService: string;
  ceremony: InitialPairingCeremonyRow;
}): Promise<void> {
  const ceremony = input.ceremony;
  if (!ceremony.confirmationReceipt) {
    throw new Error("The persisted initial-pairing recovery receipt is missing.");
  }
  const confirmation = PairingConfirmationResultSchema.parse(ceremony.confirmationReceipt);
  await reconcileInitialPairingRecovery(ceremony.status as "paired" | "local_staged" | "consumed", {
    stageKey: () =>
      stageLocalPairingKey({
        enrollmentId: ceremony.enrollmentId,
        deviceId: confirmation.deviceId,
        service: input.keychainService,
        expectedPublicKeySha256: confirmation.publicKeySha256,
      }),
    markLocalStaged: () =>
      markLocalPairingStaged({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        enrollmentId: ceremony.enrollmentId,
        ownerUserId: input.ownerUserId,
        confirmation,
      }),
    commitMetadata: () =>
      completeLocalPairing({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        enrollmentId: ceremony.enrollmentId,
        ownerUserId: input.ownerUserId,
        protocolVersion: ceremony.protocolVersion,
        buildIdentity: ceremony.buildIdentity,
        confirmation,
      }),
    verifyConsumedMetadata: () =>
      completeLocalPairing({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        enrollmentId: ceremony.enrollmentId,
        ownerUserId: input.ownerUserId,
        protocolVersion: ceremony.protocolVersion,
        buildIdentity: ceremony.buildIdentity,
        confirmation,
      }),
    cleanupTemporaryKey: async () => {
      await commitLocalPairingKey({
        enrollmentId: ceremony.enrollmentId,
        deviceId: confirmation.deviceId,
        service: input.keychainService,
        expectedPublicKeySha256: confirmation.publicKeySha256,
      });
      await markLocalPairingCleanupCompleted({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        enrollmentId: ceremony.enrollmentId,
        expectedStatus: "consumed",
      });
    },
  });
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
    if (value.length + chunk.length > 131_072) child.kill("SIGTERM");
    else value += chunk;
  });
  await requireSuccess(child);
  if (!value.trim()) throw new Error("The clipboard did not contain pairing JSON.");
  return value;
}

async function replaceClipboardIfExact(
  expectedSha256: string | undefined,
  safeMarker: string,
): Promise<boolean> {
  if (!expectedSha256) return false;
  const current = await readClipboard();
  if (sha256Hex(current) !== expectedSha256) return false;
  await writeClipboard(safeMarker);
  return true;
}

async function requireSuccess(child: ReturnType<typeof spawn>): Promise<void> {
  const [code, signal] = (await once(child, "exit")) as [number | null, NodeJS.Signals | null];
  if (code !== 0 || signal !== null) throw new Error("A local pairing helper failed.");
}

await main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : "Pairing failed safely."}\n`);
  process.exitCode = 1;
});
