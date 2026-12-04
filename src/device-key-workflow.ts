import {
  DeviceKeyCeremonyConfirmationQuerySchema,
  DeviceKeyCeremonyConfirmationSchema,
  DeviceKeyCeremonyPreProofResolutionQuerySchema,
  parseDeviceKeyCeremonyPreProofResolutionResult,
  parseDeviceKeyCeremonyRecoveryResultForQuery,
  type DeviceKeyCeremonyChallenge,
  type DeviceKeyCeremonyConfirmation,
  type DeviceKeyCeremonyConfirmationQuery,
  type DeviceKeyCeremonyEnrollment,
  type DeviceKeyCeremonyProof,
  type DeviceKeyCeremonyPreProofResolutionQuery,
  type DeviceKeyCeremonyPreProofResolutionResult,
  type DeviceKeyCeremonyRecoveryResult,
  type DeviceKeyCeremonyAuthorizationReceipt,
} from "@agng/cloud-contracts";
import type { Database } from "@agng/db";

import {
  commitCloudActivatedDeviceKeyMetadata,
  markCloudActivatedDeviceKeyStaged,
  markConsumedDeviceKeyCleanupCompleted,
  markDeviceKeyCeremonyChallengeRequestExposed,
  markPreProofTerminalDeviceKeyCleanupCompleted,
  markTerminalDeviceKeyCleanupCompleted,
  markUnsubmittedDeviceKeyCleanupCompleted,
  persistCloudActivatedDeviceKeyReceipt,
  persistDeviceKeyCeremonyChallenge,
  persistDeviceKeyCeremonyProofDigest,
  persistDeviceKeyCeremonyPreflight,
  recoverLatestCloudActivatedDeviceKey,
} from "./device-key-activation-store.js";
import {
  beginLocalDeviceKeyCeremony,
  cancelUnconfirmedDeviceKeyCeremony,
  commitLocalDeviceKeyActivation,
  proveDeviceKeyCeremonyChallenge,
  stageLocalDeviceKeyActivation,
  validateDeviceKeyCeremonyConfirmation,
} from "./device-key-ceremony.js";
import type { KeychainOptions } from "./keychain.js";

/**
 * Transport boundary for the narrow cloud ceremony. The production adapter is deliberately kept
 * separate from the lifecycle so no route is invented before the versioned cloud contract exists.
 */
export interface DeviceKeyCeremonyCloudBoundary {
  issueChallenge(enrollment: DeviceKeyCeremonyEnrollment): Promise<DeviceKeyCeremonyChallenge>;
  activate(input: {
    enrollment: DeviceKeyCeremonyEnrollment;
    challenge: DeviceKeyCeremonyChallenge;
    proof: DeviceKeyCeremonyProof;
  }): Promise<DeviceKeyCeremonyConfirmation>;
  queryConfirmation(
    query: DeviceKeyCeremonyConfirmationQuery,
  ): Promise<DeviceKeyCeremonyRecoveryResult>;
  resolvePreProof(
    query: DeviceKeyCeremonyPreProofResolutionQuery,
  ): Promise<DeviceKeyCeremonyPreProofResolutionResult>;
}

export interface ExecuteDeviceKeyCeremonyInput {
  db: Database;
  ownerTenantId: string;
  actorUserId: string;
  ownerCommandId: string;
  authorizationReceipt: DeviceKeyCeremonyAuthorizationReceipt;
  buildIdentity: string;
  localDisplayIdentity: string;
  keychainService: string;
  cloud: DeviceKeyCeremonyCloudBoundary;
  keychain?: KeychainOptions;
}

export type DeviceKeyCeremonyReconciliationOutcome =
  | "none"
  | "pending_unconfirmed"
  | "authoritative_terminal_reconciled"
  | "cloud_confirmation_recovered"
  | "local_recovery_completed";

/**
 * Executes the full local half in strict order: staged key → durable preflight → cloud challenge
 * → durable challenge → proof → activation/query reconciliation → durable cloud receipt → live key
 * → local metadata → recovery-item cleanup.
 */
export async function executeDeviceKeyCeremony(
  input: ExecuteDeviceKeyCeremonyInput,
): Promise<DeviceKeyCeremonyConfirmation> {
  const ceremony = await beginLocalDeviceKeyCeremony({
    service: input.keychainService,
    authorizationReceipt: input.authorizationReceipt,
    buildIdentity: input.buildIdentity,
    localDisplayIdentity: input.localDisplayIdentity,
    ...(input.keychain ? { keychain: input.keychain } : {}),
  });
  try {
    await persistDeviceKeyCeremonyPreflight({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      actorUserId: input.actorUserId,
      ownerCommandId: input.ownerCommandId,
      authorizationReceipt: input.authorizationReceipt,
      enrollment: ceremony.enrollment,
      oneTimeCodeSha256: ceremony.oneTimeCodeSha256,
    });
  } catch (error) {
    try {
      // A lost transaction response is ambiguous: the preflight row may have committed. Require
      // the durable row lock and exact local-cancellation receipt before deleting staged secrets.
      await markUnsubmittedDeviceKeyCleanupCompleted({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        enrollmentId: ceremony.enrollment.ceremonyId,
        cleanupRecoveryItems: async () =>
          cancelUnconfirmedDeviceKeyCeremony({
            ceremonyId: ceremony.enrollment.ceremonyId,
            service: input.keychainService,
            ...(input.keychain ? { keychain: input.keychain } : {}),
          }),
      });
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        "The device-key preflight failed and temporary Keychain cleanup is required.",
      );
    }
    throw error;
  }

  let challengeRequestExposed = false;
  let proofSubmitted = false;
  try {
    // Arm before the transaction call: a commit followed by a lost database response is still
    // exposure evidence and must retain the staged key.
    challengeRequestExposed = true;
    await markDeviceKeyCeremonyChallengeRequestExposed({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollment.ceremonyId,
    });
    const challenge = await input.cloud.issueChallenge(ceremony.enrollment);
    await persistDeviceKeyCeremonyChallenge({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollment.ceremonyId,
      challenge,
    });
    const proof = await proveDeviceKeyCeremonyChallenge({
      enrollment: ceremony.enrollment,
      challenge,
      service: input.keychainService,
      ...(input.keychain ? { keychain: input.keychain } : {}),
    });
    const { proofSha256 } = await persistDeviceKeyCeremonyProofDigest({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollment.ceremonyId,
      proof,
    });
    proofSubmitted = true;
    const query = confirmationQuery(
      ceremony.enrollment,
      challenge,
      input.authorizationReceipt,
      proofSha256,
    );
    let confirmationInput: DeviceKeyCeremonyConfirmation;
    try {
      confirmationInput = await input.cloud.activate({
        enrollment: ceremony.enrollment,
        challenge,
        proof,
      });
    } catch (activationError) {
      // The cloud consume routine is idempotent for the exact same proof. Replay first while the
      // one-time proof remains only in this process; never persist it merely to make retries easy.
      try {
        confirmationInput = await input.cloud.activate({
          enrollment: ceremony.enrollment,
          challenge,
          proof,
        });
      } catch {
        const recovery = parseDeviceKeyCeremonyRecoveryResultForQuery({
          query,
          result: await input.cloud.queryConfirmation(query),
        });
        if (recovery.status === "pending") throw activationError;
        if (recovery.status === "terminal_unconsumed") {
          await completeAuthoritativeTerminalDeviceKeyRecovery({
            db: input.db,
            ownerTenantId: input.ownerTenantId,
            enrollmentId: ceremony.enrollment.ceremonyId,
            query,
            result: recovery,
            keychainService: input.keychainService,
            ...(input.keychain ? { keychain: input.keychain } : {}),
          });
          throw new Error(
            `The cloud authoritatively terminalized this unconsumed device-key ceremony as ${recovery.terminalStatus}.`,
            { cause: activationError },
          );
        }
        confirmationInput = recovery.confirmation;
      }
    }
    const confirmation = validateDeviceKeyCeremonyConfirmation({
      confirmation: confirmationInput,
      enrollment: ceremony.enrollment,
      authorizationReceipt: input.authorizationReceipt,
    });
    await finalizeCloudActivatedDeviceKey({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollment.ceremonyId,
      confirmation,
      keychainService: input.keychainService,
      ...(input.keychain ? { keychain: input.keychain } : {}),
    });
    return confirmation;
  } catch (error) {
    if (!proofSubmitted && !challengeRequestExposed) {
      const cleanupErrors: unknown[] = [];
      try {
        await markUnsubmittedDeviceKeyCleanupCompleted({
          db: input.db,
          ownerTenantId: input.ownerTenantId,
          enrollmentId: ceremony.enrollment.ceremonyId,
          cleanupRecoveryItems: async () =>
            cancelUnconfirmedDeviceKeyCeremony({
              ceremonyId: ceremony.enrollment.ceremonyId,
              service: input.keychainService,
              ...(input.keychain ? { keychain: input.keychain } : {}),
            }),
        });
      } catch (cleanupError) {
        cleanupErrors.push(cleanupError);
      }
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          [error, ...cleanupErrors],
          "The device-key ceremony failed and local cleanup is required.",
        );
      }
    }
    throw error;
  }
}

/**
 * Runs before a new ceremony. It first finishes any receipt already persisted locally, then
 * enumerates every unresolved row so a newer pre-proof attempt cannot hide an older proof-bound
 * operation that may have activated before its response was lost.
 */
export async function reconcileDeviceKeyCeremony(input: {
  db: Database;
  ownerTenantId: string;
  keychainService: string;
  cloud: DeviceKeyCeremonyCloudBoundary;
  keychain?: KeychainOptions;
}): Promise<DeviceKeyCeremonyReconciliationOutcome> {
  const candidates = await input.db.query.cloudPairingCeremonies.findMany({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, input.ownerTenantId),
        operators.inArray(table.ceremonyKind, ["rotate", "re_pair"]),
        operators.isNull(table.localCleanupCompletedAt),
      ),
    orderBy: (table, operators) => [operators.desc(table.updatedAt)],
  });
  if (candidates.length > 1) {
    throw new Error(
      "Multiple unfinished device-key ceremonies are ambiguous; reconcile them individually before a new ceremony may begin.",
    );
  }
  const ceremony = candidates[0];
  if (!ceremony) return "none";

  if (["cloud_activated", "local_staged", "consumed"].includes(ceremony.status)) {
    const local = await recoverLatestCloudActivatedDeviceKey({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      keychainService: input.keychainService,
      ...(input.keychain ? { keychain: input.keychain } : {}),
    });
    if (local === "none") {
      throw new Error("The unfinished cloud-active device-key ceremony is incomplete.");
    }
    return "local_recovery_completed";
  }

  if (ceremony.proofSha256 === null) {
    const challengeMayBeExposed =
      ceremony.attemptCount !== 0 ||
      ceremony.challengeId !== null ||
      ceremony.challengeSha256 !== null ||
      ceremony.challengeExpiresAt !== null;
    if (challengeMayBeExposed) {
      const query = DeviceKeyCeremonyPreProofResolutionQuerySchema.safeParse({
        queryVersion: "agng-device-key-pre-proof-resolution-query-v1",
        protocolVersion: ceremony.protocolVersion,
        ceremonyId: ceremony.enrollmentId,
        operationId: ceremony.operationId,
        authorizationId: ceremony.authorizationId,
        authorizationReceiptSha256: ceremony.authorizationReceiptSha256,
        commandId: ceremony.ownerCommandId,
        commandSha256: ceremony.ownerCommandSha256,
        ceremonyKind: ceremony.ceremonyKind,
        deviceId: ceremony.deviceId,
        currentKeyVersion: ceremony.currentKeyVersion,
        nextKeyVersion: ceremony.nextKeyVersion,
        priorPublicKeySha256: ceremony.priorPublicKeyFingerprint,
        newPublicKeySha256: ceremony.publicKeyFingerprint,
        ownerConfirmationSha256: ceremony.ownerConfirmationSha256,
        expectedDeviceRowVersion: ceremony.expectedDeviceRowVersion,
        enrollmentCodeSha256: ceremony.enrollmentCodeSha256,
      });
      if (!query.success) {
        throw new Error(
          "The challenge-exposed device-key ceremony lacks an exact authoritative cancellation selector.",
        );
      }
      const result = parseDeviceKeyCeremonyPreProofResolutionResult({
        query: query.data,
        result: await input.cloud.resolvePreProof(query.data),
      });
      await markPreProofTerminalDeviceKeyCleanupCompleted({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        enrollmentId: ceremony.enrollmentId,
        query: query.data,
        result,
        cleanupRecoveryItems: async () =>
          cancelUnconfirmedDeviceKeyCeremony({
            ceremonyId: ceremony.enrollmentId,
            service: input.keychainService,
            ...(input.keychain ? { keychain: input.keychain } : {}),
          }),
      });
      return "authoritative_terminal_reconciled";
    }
    await markUnsubmittedDeviceKeyCleanupCompleted({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollmentId,
      cleanupRecoveryItems: async () =>
        cancelUnconfirmedDeviceKeyCeremony({
          ceremonyId: ceremony.enrollmentId,
          service: input.keychainService,
          ...(input.keychain ? { keychain: input.keychain } : {}),
        }),
    });
    return "local_recovery_completed";
  }

  const query = DeviceKeyCeremonyConfirmationQuerySchema.safeParse({
    queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
    protocolVersion: ceremony.protocolVersion,
    ceremonyId: ceremony.enrollmentId,
    operationId: ceremony.operationId,
    authorizationId: ceremony.authorizationId,
    authorizationReceiptSha256: ceremony.authorizationReceiptSha256,
    commandId: ceremony.ownerCommandId,
    commandSha256: ceremony.ownerCommandSha256,
    ceremonyKind: ceremony.ceremonyKind as "rotate" | "re_pair",
    deviceId: ceremony.deviceId,
    currentKeyVersion: ceremony.currentKeyVersion,
    nextKeyVersion: ceremony.nextKeyVersion,
    priorPublicKeySha256: ceremony.priorPublicKeyFingerprint,
    newPublicKeySha256: ceremony.publicKeyFingerprint,
    ownerConfirmationSha256: ceremony.ownerConfirmationSha256,
    expectedDeviceRowVersion: ceremony.expectedDeviceRowVersion,
    challengeId: ceremony.challengeId,
    challengeSha256: ceremony.challengeSha256,
    proofSha256: ceremony.proofSha256,
  });
  if (!query.success) {
    throw new Error(
      "The unresolved proof-bound device-key ceremony is incomplete; authoritative terminal or expiry reconciliation is required before a new ceremony may begin.",
    );
  }
  const recovery = parseDeviceKeyCeremonyRecoveryResultForQuery({
    query: query.data,
    result: await input.cloud.queryConfirmation(query.data),
  });
  if (recovery.status === "pending") return "pending_unconfirmed";
  if (recovery.status === "terminal_unconsumed") {
    await completeAuthoritativeTerminalDeviceKeyRecovery({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollmentId,
      query: query.data,
      result: recovery,
      keychainService: input.keychainService,
      ...(input.keychain ? { keychain: input.keychain } : {}),
    });
    return "authoritative_terminal_reconciled";
  }
  await finalizeCloudActivatedDeviceKey({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: ceremony.enrollmentId,
    confirmation: DeviceKeyCeremonyConfirmationSchema.parse(recovery.confirmation),
    keychainService: input.keychainService,
    ...(input.keychain ? { keychain: input.keychain } : {}),
  });
  return "cloud_confirmation_recovered";
}

/** Refuses to cross the local ceremony boundary while the cloud outcome remains unknown. */
export function assertDeviceKeyReconciliationAllowsNewCeremony(
  outcome: DeviceKeyCeremonyReconciliationOutcome,
): void {
  if (outcome !== "pending_unconfirmed") return;
  throw new Error(
    "A challenge-exposed or proof-bound device-key ceremony remains unresolved. Its temporary key was intentionally retained; no new ceremony may begin until authoritative confirmation or terminal handling completes.",
  );
}

function confirmationQuery(
  enrollment: DeviceKeyCeremonyEnrollment,
  challenge: DeviceKeyCeremonyChallenge,
  authorizationReceipt: DeviceKeyCeremonyAuthorizationReceipt,
  proofSha256: string,
): DeviceKeyCeremonyConfirmationQuery {
  return DeviceKeyCeremonyConfirmationQuerySchema.parse({
    queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
    protocolVersion: enrollment.protocolVersion,
    ceremonyId: enrollment.ceremonyId,
    operationId: enrollment.operationId,
    authorizationId: enrollment.authorizationId,
    authorizationReceiptSha256: enrollment.authorizationReceiptSha256,
    commandId: authorizationReceipt.commandId,
    commandSha256: authorizationReceipt.commandSha256,
    ceremonyKind: enrollment.ceremonyKind,
    deviceId: enrollment.deviceId,
    currentKeyVersion: enrollment.currentKeyVersion,
    nextKeyVersion: enrollment.nextKeyVersion,
    priorPublicKeySha256: enrollment.priorPublicKeySha256,
    newPublicKeySha256: enrollment.newPublicKeySha256,
    ownerConfirmationSha256: enrollment.ownerConfirmationSha256,
    expectedDeviceRowVersion: authorizationReceipt.expectedDeviceRowVersion,
    challengeId: challenge.challengeId,
    challengeSha256: challenge.challengeSha256,
    proofSha256,
  });
}

export async function finalizeCloudActivatedDeviceKey(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  confirmation: DeviceKeyCeremonyConfirmation;
  keychainService: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  await persistCloudActivatedDeviceKeyReceipt({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: input.enrollmentId,
    confirmation: input.confirmation,
  });
  await stageLocalDeviceKeyActivation({
    confirmation: input.confirmation,
    service: input.keychainService,
    ...(input.keychain ? { keychain: input.keychain } : {}),
  });
  await markCloudActivatedDeviceKeyStaged({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: input.enrollmentId,
    confirmation: input.confirmation,
  });
  await commitCloudActivatedDeviceKeyMetadata({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: input.enrollmentId,
    confirmation: input.confirmation,
  });
  await markConsumedDeviceKeyCleanupCompleted({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: input.enrollmentId,
    confirmation: input.confirmation,
    cleanupRecoveryItems: async () =>
      commitLocalDeviceKeyActivation({
        confirmation: input.confirmation,
        service: input.keychainService,
        ...(input.keychain ? { keychain: input.keychain } : {}),
      }),
  });
}

async function completeAuthoritativeTerminalDeviceKeyRecovery(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  query: DeviceKeyCeremonyConfirmationQuery;
  result: Extract<DeviceKeyCeremonyRecoveryResult, { status: "terminal_unconsumed" }>;
  keychainService: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  await markTerminalDeviceKeyCleanupCompleted({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: input.enrollmentId,
    query: input.query,
    result: input.result,
    cleanupRecoveryItems: async () =>
      cancelUnconfirmedDeviceKeyCeremony({
        ceremonyId: input.enrollmentId,
        service: input.keychainService,
        ...(input.keychain ? { keychain: input.keychain } : {}),
      }),
  });
}
