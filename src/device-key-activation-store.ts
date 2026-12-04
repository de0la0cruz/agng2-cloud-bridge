import {
  DeviceKeyCeremonyChallengeSchema,
  DeviceKeyCeremonyConfirmationSchema,
  DeviceKeyCeremonyEnrollmentSchema,
  DeviceKeyCeremonyLocalCancellationReceiptSchema,
  DeviceKeyCeremonyPreProofResolutionQuerySchema,
  DeviceKeyCeremonyPreProofResolutionResultSchema,
  DeviceKeyCeremonyProofSchema,
  DeviceKeyCeremonyConfirmationQuerySchema,
  DeviceKeyCeremonyRecoveryResultSchema,
  DeviceKeyCeremonyAuthorizationReceiptSchema,
  canonicalizeJson,
  parseDeviceKeyCeremonyRecoveryResultForQuery,
  parseDeviceKeyCeremonyPreProofResolutionResult,
  sha256Hex,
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
import {
  buildCloudBridgeDevicePredicate,
  buildCloudPairingCeremonyPredicate,
  cloudBridgeDevices,
  cloudPairingCeremonies,
  type Database,
} from "@agng/db";

import {
  commitLocalDeviceKeyActivation,
  recoverCloudActivatedDeviceKey,
} from "./device-key-ceremony.js";
import type { KeychainOptions } from "./keychain.js";

/**
 * Durably records the staged Keychain account's deterministic ceremony identity before any cloud
 * proof/confirmation request. The raw one-time code is excluded; only its SHA-256 is stored.
 */
export async function persistDeviceKeyCeremonyPreflight(input: {
  db: Database;
  ownerTenantId: string;
  actorUserId: string;
  ownerCommandId: string;
  authorizationReceipt: DeviceKeyCeremonyAuthorizationReceipt;
  enrollment: DeviceKeyCeremonyEnrollment;
  oneTimeCodeSha256: string;
  at?: Date;
}): Promise<{ idempotent: boolean }> {
  const enrollment = DeviceKeyCeremonyEnrollmentSchema.parse(input.enrollment);
  const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
    input.authorizationReceipt,
  );
  assertAuthorizationMatchesEnrollment(authorization, enrollment, input.ownerCommandId);
  if (!/^[a-f0-9]{64}$/u.test(input.oneTimeCodeSha256)) {
    throw new Error("The device-key ceremony code digest is invalid.");
  }
  const at = input.at ?? new Date();
  return input.db.transaction(async (transaction) => {
    const existing = await transaction.query.cloudPairingCeremonies.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, input.ownerTenantId),
          operators.eq(table.enrollmentId, enrollment.ceremonyId),
        ),
    });
    if (existing) {
      assertCeremonyEnrollment(existing, enrollment, authorization, input);
      return { idempotent: true };
    }
    const [created] = await transaction
      .insert(cloudPairingCeremonies)
      .values({
        tenantId: input.ownerTenantId,
        enrollmentId: enrollment.ceremonyId,
        ceremonyKind: enrollment.ceremonyKind,
        operationId: enrollment.operationId,
        authorizationId: authorization.authorizationId,
        authorizationReceipt: authorization,
        authorizationReceiptSha256: authorization.receiptSha256,
        expectedDeviceRowVersion: authorization.expectedDeviceRowVersion,
        authorizationRowVersion: authorization.authorizationRowVersion,
        actorUserId: input.actorUserId,
        ownerCommandId: input.ownerCommandId,
        ownerCommandSha256: enrollment.ownerCommandSha256,
        ownerConfirmationSha256: enrollment.ownerConfirmationSha256,
        enrollmentCodeSha256: input.oneTimeCodeSha256,
        publicKeyFingerprint: enrollment.newPublicKeySha256,
        priorPublicKeyFingerprint: enrollment.priorPublicKeySha256,
        currentKeyVersion: enrollment.currentKeyVersion,
        nextKeyVersion: enrollment.nextKeyVersion,
        protocolVersion: enrollment.protocolVersion,
        buildIdentity: enrollment.buildIdentity,
        status: "pending",
        expiresAt: new Date(enrollment.expiresAt),
        deviceId: enrollment.deviceId,
        createdAt: at,
        updatedAt: at,
      })
      .onConflictDoNothing()
      .returning();
    if (created) return { idempotent: false };
    const raced = await transaction.query.cloudPairingCeremonies.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, input.ownerTenantId),
          operators.eq(table.enrollmentId, enrollment.ceremonyId),
        ),
    });
    if (!raced) throw new Error("The device-key preflight could not be persisted.");
    assertCeremonyEnrollment(raced, enrollment, authorization, input);
    return { idempotent: true };
  });
}

/**
 * Durably arms the challenge transport boundary before any cloud request. `attemptCount > 0` is
 * therefore exposure evidence even if the process loses the challenge response.
 */
export async function markDeviceKeyCeremonyChallengeRequestExposed(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  at?: Date;
}): Promise<void> {
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.ceremonyKind === "pair" || ceremony.status !== "pending") {
      throw new Error("The device-key challenge request cannot cross this local state.");
    }
    if (
      ceremony.challengeId !== null ||
      ceremony.proofSha256 !== null ||
      ceremony.confirmationReceipt !== null ||
      ceremony.cloudActivatedAt !== null
    ) {
      throw new Error("The device-key challenge request exposure state is inconsistent.");
    }
    if (ceremony.attemptCount > 0) return;
    if (ceremony.maximumAttempts < 1) {
      throw new Error("The device-key challenge request has no remaining attempt.");
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({ attemptCount: 1, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

/**
 * Binds the exact issued cloud challenge to the durable preflight before its proof is submitted.
 * A replay returns idempotently; a changed challenge under the same ceremony fails closed.
 */
export async function persistDeviceKeyCeremonyChallenge(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  challenge: DeviceKeyCeremonyChallenge;
  at?: Date;
}): Promise<{ idempotent: boolean }> {
  const challenge = DeviceKeyCeremonyChallengeSchema.parse(input.challenge);
  const challengeSha256 = sha256Hex(Buffer.from(challenge.challenge, "base64url"));
  if (challengeSha256 !== challenge.challengeSha256) {
    throw new Error("The device-key challenge checksum is invalid.");
  }
  const at = input.at ?? new Date();
  return input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.ceremonyKind === "pair") {
      throw new Error("The local device-key preflight is missing.");
    }
    if (
      ceremony.enrollmentId !== challenge.ceremonyId ||
      ceremony.operationId !== challenge.operationId ||
      ceremony.authorizationId !== challenge.authorizationId ||
      ceremony.authorizationReceiptSha256 !== challenge.authorizationReceiptSha256 ||
      ceremony.ceremonyKind !== challenge.ceremonyKind ||
      ceremony.deviceId !== challenge.deviceId ||
      ceremony.currentKeyVersion !== challenge.currentKeyVersion ||
      ceremony.nextKeyVersion !== challenge.nextKeyVersion ||
      ceremony.publicKeyFingerprint !== challenge.newPublicKeySha256 ||
      ceremony.ownerConfirmationSha256 !== challenge.ownerConfirmationSha256
    ) {
      throw new Error("The cloud challenge conflicts with the durable device-key preflight.");
    }
    if (ceremony.challengeId) {
      if (
        ceremony.challengeId !== challenge.challengeId ||
        ceremony.challengeSha256 !== challenge.challengeSha256 ||
        ceremony.challengeExpiresAt?.getTime() !== Date.parse(challenge.expiresAt)
      ) {
        throw new Error("The persisted device-key challenge conflicts with this response.");
      }
      return { idempotent: true };
    }
    if (
      ceremony.status !== "pending" ||
      ceremony.attemptCount < 1 ||
      ceremony.attemptCount > ceremony.maximumAttempts
    ) {
      throw new Error("The local device-key preflight cannot accept a challenge.");
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "challenge_verified",
        challengeId: challenge.challengeId,
        challengeSha256: challenge.challengeSha256,
        challengeExpiresAt: new Date(challenge.expiresAt),
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
    return { idempotent: false };
  });
}

/**
 * Persists only the exact proof-signature digest before cloud activation. The one-time code,
 * signature, and proof body remain process-local, while the non-secret digest makes an exact
 * confirmation lookup possible after a process crash.
 */
export async function persistDeviceKeyCeremonyProofDigest(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  proof: DeviceKeyCeremonyProof;
  at?: Date;
}): Promise<{ proofSha256: string; idempotent: boolean }> {
  const proof = DeviceKeyCeremonyProofSchema.parse(input.proof);
  const proofSha256 = sha256Hex(Buffer.from(proof.signature, "base64url"));
  const at = input.at ?? new Date();
  return input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.ceremonyKind === "pair") {
      throw new Error("The local device-key preflight is missing.");
    }
    if (
      ceremony.enrollmentId !== proof.ceremonyId ||
      ceremony.protocolVersion !== proof.protocolVersion ||
      ceremony.operationId !== proof.operationId ||
      ceremony.challengeId !== proof.challengeId ||
      ceremony.authorizationId !== proof.authorizationId ||
      ceremony.authorizationReceiptSha256 !== proof.authorizationReceiptSha256 ||
      ceremony.ceremonyKind !== proof.ceremonyKind ||
      ceremony.deviceId !== proof.deviceId ||
      ceremony.currentKeyVersion !== proof.currentKeyVersion ||
      ceremony.nextKeyVersion !== proof.nextKeyVersion ||
      ceremony.publicKeyFingerprint !== proof.newPublicKeySha256 ||
      ceremony.ownerConfirmationSha256 !== proof.ownerConfirmationSha256 ||
      ceremony.enrollmentCodeSha256 !== sha256Hex(proof.oneTimeCode) ||
      ceremony.challengeExpiresAt === null ||
      Date.parse(proof.proofTimestamp) > ceremony.challengeExpiresAt.getTime()
    ) {
      throw new Error("The device-key proof conflicts with the durable challenge.");
    }
    if (ceremony.proofSha256) {
      if (ceremony.proofSha256 !== proofSha256) {
        throw new Error("The persisted device-key proof digest conflicts with this proof.");
      }
      return { proofSha256, idempotent: true };
    }
    if (ceremony.status !== "challenge_verified" || ceremony.confirmationReceipt) {
      throw new Error("The local device-key ceremony cannot accept a proof digest.");
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({ proofSha256, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
    return { proofSha256, idempotent: false };
  });
}

/**
 * Persists the cloud-active receipt before any live Keychain swap. A process crash after this
 * transaction is recoverable because the staged key still exists and the exact receipt identifies
 * the only key/version the cloud will accept.
 */
export async function persistCloudActivatedDeviceKeyReceipt(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  confirmation: DeviceKeyCeremonyConfirmation;
  at?: Date;
}): Promise<{ receiptSha256: string; idempotent: boolean }> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  const at = input.at ?? new Date();
  return input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony) throw new Error("The local device-key ceremony is missing.");
    assertCeremonyConfirmation(ceremony, confirmation);
    if (ceremony.confirmationReceiptSha256) {
      if (ceremony.confirmationReceiptSha256 !== receiptSha256) {
        throw new Error("The persisted cloud-active receipt conflicts with this confirmation.");
      }
      return { receiptSha256, idempotent: true };
    }
    if (ceremony.status !== "challenge_verified" || !ceremony.proofSha256) {
      throw new Error("The local device-key ceremony cannot accept a cloud receipt.");
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "cloud_activated",
        confirmationReceipt: confirmation,
        confirmationReceiptSha256: receiptSha256,
        confirmedDeviceRowVersion: confirmation.deviceRowVersion,
        cloudActivatedAt: new Date(confirmation.activatedAt),
        deviceId: confirmation.deviceId,
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
    return { receiptSha256, idempotent: false };
  });
}

/** Records that the confirmed key is live; recovery items are deliberately retained. */
export async function markCloudActivatedDeviceKeyStaged(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  confirmation: DeviceKeyCeremonyConfirmation;
  at?: Date;
}): Promise<void> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.confirmationReceiptSha256 !== receiptSha256) {
      throw new Error("The durable cloud-active receipt is missing.");
    }
    assertCeremonyConfirmation(ceremony, confirmation);
    if (ceremony.status === "consumed" || ceremony.status === "local_staged") return;
    if (ceremony.status !== "cloud_activated") {
      throw new Error("The cloud-active device-key ceremony cannot be staged.");
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({ status: "local_staged", localStagedAt: at, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

/**
 * Atomically advances local public metadata to the key that is already active in the cloud. This
 * is idempotent and must commit before temporary/backup Keychain items are removed.
 */
export async function commitCloudActivatedDeviceKeyMetadata(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  confirmation: DeviceKeyCeremonyConfirmation;
  at?: Date;
}): Promise<void> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.confirmationReceiptSha256 !== receiptSha256) {
      throw new Error("The durable cloud-active receipt is missing.");
    }
    assertCeremonyConfirmation(ceremony, confirmation);
    if (!["local_staged", "consumed"].includes(ceremony.status)) {
      throw new Error("The confirmed device key has not been staged locally.");
    }
    const [device] = await transaction
      .select()
      .from(cloudBridgeDevices)
      .where(buildCloudBridgeDevicePredicate(input.ownerTenantId, confirmation.deviceId))
      .limit(1)
      .for("update");
    if (!device) throw new Error("The local bridge device is missing.");
    if (ceremony.status === "consumed") {
      assertConsumedDeviceKeyMetadata(ceremony, device, confirmation);
      return;
    }
    const alreadyActive =
      device.keyVersion === confirmation.activeKeyVersion &&
      device.publicKeyFingerprint === confirmation.activePublicKeySha256 &&
      device.rowVersion === confirmation.deviceRowVersion;
    const expectedLocalPriorRowVersion =
      confirmation.expectedDeviceRowVersion - (confirmation.ceremonyKind === "re_pair" ? 1 : 0);
    if (
      !alreadyActive &&
      (device.keyVersion !== confirmation.priorKeyVersion ||
        device.publicKeyFingerprint !== confirmation.priorPublicKeySha256 ||
        device.rowVersion !== expectedLocalPriorRowVersion)
    ) {
      throw new Error("The local bridge device changed outside this ceremony.");
    }
    if (!alreadyActive) {
      await transaction
        .update(cloudBridgeDevices)
        .set({
          keyVersion: confirmation.activeKeyVersion,
          publicKeyFingerprint: confirmation.activePublicKeySha256,
          status: "offline",
          rotatedAt: new Date(confirmation.activatedAt),
          revokedAt: null,
          unpairedAt: null,
          rowVersion: confirmation.deviceRowVersion,
          updatedAt: at,
        })
        .where(buildCloudBridgeDevicePredicate(input.ownerTenantId, confirmation.deviceId));
    }
    await transaction
      .update(cloudPairingCeremonies)
      .set({ status: "consumed", consumedAt: at, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

/**
 * Reconciles the newest receipt whose cloud activation may have outlived this process. The cloud
 * receipt is authoritative: once it exists, the confirmed key must remain live and the local
 * metadata transaction must be retried until it commits. A consumed receipt is also revisited so
 * a crash between the database commit and Keychain cleanup does not retain temporary key items.
 */
export async function recoverLatestCloudActivatedDeviceKey(input: {
  db: Database;
  ownerTenantId: string;
  keychainService: string;
  keychain?: KeychainOptions;
}): Promise<"none" | "metadata_recovered" | "cleanup_reconciled"> {
  const ceremonies = await input.db.query.cloudPairingCeremonies.findMany({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, input.ownerTenantId),
        operators.inArray(table.ceremonyKind, ["rotate", "re_pair"]),
        operators.inArray(table.status, ["cloud_activated", "local_staged", "consumed"]),
        operators.isNull(table.localCleanupCompletedAt),
      ),
    orderBy: (table, operators) => [operators.desc(table.updatedAt)],
  });
  if (ceremonies.length > 1) {
    throw new Error(
      "Multiple device-key activation cleanup candidates are ambiguous; no Keychain item was changed.",
    );
  }
  const ceremony = ceremonies[0];
  if (!ceremony?.confirmationReceipt) return "none";
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(ceremony.confirmationReceipt);

  if (ceremony.status !== "consumed") {
    await recoverCloudActivatedDeviceKey({
      confirmation,
      service: input.keychainService,
      ...(input.keychain ? { keychain: input.keychain } : {}),
    });
    await markCloudActivatedDeviceKeyStaged({
      db: input.db,
      ownerTenantId: input.ownerTenantId,
      enrollmentId: ceremony.enrollmentId,
      confirmation,
    });
  }

  // A consumed row means the metadata transaction committed, not merely that the live Keychain
  // fingerprint looks right. Re-read and lock the exact durable receipt/device binding before the
  // only remaining copies of the temporary and prior keys are removed.
  await commitCloudActivatedDeviceKeyMetadata({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: ceremony.enrollmentId,
    confirmation,
  });

  await markConsumedDeviceKeyCleanupCompleted({
    db: input.db,
    ownerTenantId: input.ownerTenantId,
    enrollmentId: ceremony.enrollmentId,
    confirmation,
    cleanupRecoveryItems: async () =>
      commitLocalDeviceKeyActivation({
        confirmation,
        service: input.keychainService,
        ...(input.keychain ? { keychain: input.keychain } : {}),
      }),
  });
  return ceremony.status === "consumed" ? "cleanup_reconciled" : "metadata_recovered";
}

/**
 * Records cleanup only after the live key and both ceremony-scoped recovery accounts were verified
 * by `commitLocalDeviceKeyActivation`. The exact durable receipt/device binding is locked and
 * re-checked so an evolving heartbeat/status row cannot substitute another key.
 */
export async function markConsumedDeviceKeyCleanupCompleted(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  confirmation: DeviceKeyCeremonyConfirmation;
  cleanupRecoveryItems: () => Promise<void>;
  at?: Date;
}): Promise<void> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || ceremony.confirmationReceiptSha256 !== receiptSha256) {
      throw new Error("The durable consumed device-key receipt is missing during cleanup.");
    }
    assertCeremonyConfirmation(ceremony, confirmation);
    if (ceremony.status !== "consumed") {
      throw new Error("Device-key cleanup cannot complete before metadata consumption.");
    }
    const [device] = await transaction
      .select()
      .from(cloudBridgeDevices)
      .where(buildCloudBridgeDevicePredicate(input.ownerTenantId, confirmation.deviceId))
      .limit(1)
      .for("update");
    if (!device) throw new Error("The local bridge device is missing during cleanup.");
    assertConsumedDeviceKeyMetadata(ceremony, device, confirmation);
    await input.cleanupRecoveryItems();
    if (ceremony.localCleanupCompletedAt !== null) return;
    await transaction
      .update(cloudPairingCeremonies)
      .set({ localCleanupCompletedAt: at, updatedAt: at })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

/**
 * Completes a proof-bound ceremony only from an exact authoritative cloud terminal receipt. The
 * exact row remains locked through Keychain removal and receipt/marker persistence.
 */
export async function markTerminalDeviceKeyCleanupCompleted(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  query: DeviceKeyCeremonyConfirmationQuery;
  result: DeviceKeyCeremonyRecoveryResult;
  cleanupRecoveryItems: () => Promise<void>;
  at?: Date;
}): Promise<void> {
  const query = DeviceKeyCeremonyConfirmationQuerySchema.parse(input.query);
  const result = parseDeviceKeyCeremonyRecoveryResultForQuery({
    query,
    result: DeviceKeyCeremonyRecoveryResultSchema.parse(input.result),
  });
  if (result.status !== "terminal_unconsumed") {
    throw new Error("Only an authoritative terminal-unconsumed result can complete this cleanup.");
  }
  const resultSha256 = sha256Hex(canonicalizeJson(result));
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony) throw new Error("The proof-bound device-key ceremony is missing.");
    assertCeremonyRecoveryQuery(ceremony, query);
    if (
      ceremony.confirmationReceipt !== null ||
      ceremony.cloudActivatedAt !== null ||
      ceremony.localStagedAt !== null ||
      ceremony.consumedAt !== null ||
      !["pending", "challenge_verified", "expired", "cancelled", "failed"].includes(ceremony.status)
    ) {
      throw new Error("A cloud-active device-key ceremony cannot be terminalized as unconsumed.");
    }
    if (ceremony.localCleanupCompletedAt !== null) {
      const durableResult = DeviceKeyCeremonyRecoveryResultSchema.safeParse(
        ceremony.terminalResolutionReceipt,
      );
      if (
        ceremony.status !== result.terminalStatus ||
        !durableResult.success ||
        canonicalizeJson(durableResult.data) !== canonicalizeJson(result) ||
        ceremony.terminalResolutionReceiptSha256 !== resultSha256
      ) {
        throw new Error(
          "The completed terminal device-key status conflicts with the cloud receipt.",
        );
      }
      await input.cleanupRecoveryItems();
      return;
    }
    await input.cleanupRecoveryItems();
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: result.terminalStatus,
        localCleanupCompletedAt: at,
        terminalResolutionReceipt: result,
        terminalResolutionReceiptSha256: resultSha256,
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

/**
 * Completes challenge-response loss only from the cloud's exact serialized cancellation receipt.
 * The local row is locked and revalidated before any Keychain item is removed.
 */
export async function markPreProofTerminalDeviceKeyCleanupCompleted(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  query: DeviceKeyCeremonyPreProofResolutionQuery;
  result: DeviceKeyCeremonyPreProofResolutionResult;
  cleanupRecoveryItems: () => Promise<void>;
  at?: Date;
}): Promise<void> {
  const query = DeviceKeyCeremonyPreProofResolutionQuerySchema.parse(input.query);
  const result = parseDeviceKeyCeremonyPreProofResolutionResult({
    query,
    result: DeviceKeyCeremonyPreProofResolutionResultSchema.parse(input.result),
  });
  const resultSha256 = sha256Hex(canonicalizeJson(result));
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony) throw new Error("The pre-proof device-key ceremony is missing.");
    assertCeremonyPreProofResolutionQuery(ceremony, query);
    if (
      ceremony.proofSha256 !== null ||
      ceremony.confirmationReceipt !== null ||
      ceremony.cloudActivatedAt !== null ||
      ceremony.localStagedAt !== null ||
      ceremony.consumedAt !== null ||
      !["pending", "challenge_verified", "expired", "cancelled", "failed"].includes(ceremony.status)
    ) {
      throw new Error("A proof-bound or cloud-active ceremony cannot use pre-proof cancellation.");
    }
    if (ceremony.localCleanupCompletedAt !== null) {
      const durableResult = DeviceKeyCeremonyPreProofResolutionResultSchema.safeParse(
        ceremony.terminalResolutionReceipt,
      );
      if (
        ceremony.status !== result.terminalStatus ||
        !durableResult.success ||
        canonicalizeJson(durableResult.data) !== canonicalizeJson(result) ||
        ceremony.terminalResolutionReceiptSha256 !== resultSha256
      ) {
        throw new Error("The completed pre-proof terminal receipt is inconsistent.");
      }
      await input.cleanupRecoveryItems();
      return;
    }
    await input.cleanupRecoveryItems();
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: result.terminalStatus,
        localCleanupCompletedAt: at,
        terminalResolutionReceipt: result,
        terminalResolutionReceiptSha256: resultSha256,
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

/** Safely retires only an attempt that never crossed the challenge or proof transport boundary. */
export async function markUnsubmittedDeviceKeyCleanupCompleted(input: {
  db: Database;
  ownerTenantId: string;
  enrollmentId: string;
  cleanupRecoveryItems: () => Promise<void>;
  at?: Date;
}): Promise<void> {
  const at = input.at ?? new Date();
  await input.db.transaction(async (transaction) => {
    const [ceremony] = await transaction
      .select()
      .from(cloudPairingCeremonies)
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId))
      .limit(1)
      .for("update");
    if (!ceremony || !["rotate", "re_pair"].includes(ceremony.ceremonyKind)) {
      throw new Error("The local device-key cleanup candidate is missing.");
    }
    if (
      ceremony.proofSha256 !== null ||
      ceremony.attemptCount !== 0 ||
      ceremony.challengeId !== null ||
      ceremony.challengeSha256 !== null ||
      ceremony.challengeExpiresAt !== null ||
      ceremony.confirmationReceipt !== null ||
      ceremony.terminalResolutionReceipt !== null ||
      ceremony.cloudActivatedAt !== null ||
      ceremony.localStagedAt !== null ||
      ceremony.consumedAt !== null
    ) {
      throw new Error(
        "A challenge-exposed, proof-bound, or cloud-active ceremony requires authoritative cloud recovery.",
      );
    }
    const receipt = DeviceKeyCeremonyLocalCancellationReceiptSchema.parse({
      receiptVersion: "agng-device-key-local-cancellation-v1",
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
      proofState: "not_submitted",
      terminalStatus: "cancelled",
      cancelledAt: at.toISOString(),
    });
    const receiptSha256 = sha256Hex(canonicalizeJson(receipt));
    if (ceremony.localCleanupCompletedAt !== null) {
      const durable = DeviceKeyCeremonyLocalCancellationReceiptSchema.safeParse(
        ceremony.terminalResolutionReceipt,
      );
      if (
        ceremony.status !== "cancelled" ||
        !durable.success ||
        (durable.success &&
          canonicalizeJson(durable.data) !==
            canonicalizeJson({ ...receipt, cancelledAt: durable.data.cancelledAt })) ||
        ceremony.terminalResolutionReceiptSha256 !==
          (durable.success ? sha256Hex(canonicalizeJson(durable.data)) : null)
      ) {
        throw new Error("The local pre-proof cleanup receipt is inconsistent.");
      }
      await input.cleanupRecoveryItems();
      return;
    }
    await input.cleanupRecoveryItems();
    await transaction
      .update(cloudPairingCeremonies)
      .set({
        status: "cancelled",
        localCleanupCompletedAt: at,
        terminalResolutionReceipt: receipt,
        terminalResolutionReceiptSha256: receiptSha256,
        updatedAt: at,
      })
      .where(buildCloudPairingCeremonyPredicate(input.ownerTenantId, input.enrollmentId));
  });
}

type Ceremony = typeof cloudPairingCeremonies.$inferSelect;

function assertCeremonyEnrollment(
  ceremony: Ceremony,
  enrollment: DeviceKeyCeremonyEnrollment,
  authorization: DeviceKeyCeremonyAuthorizationReceipt,
  input: {
    ownerTenantId: string;
    actorUserId: string;
    ownerCommandId: string;
    oneTimeCodeSha256: string;
  },
): void {
  if (
    ceremony.tenantId !== input.ownerTenantId ||
    ceremony.actorUserId !== input.actorUserId ||
    ceremony.ownerCommandId !== input.ownerCommandId ||
    ceremony.authorizationId !== authorization.authorizationId ||
    ceremony.authorizationReceiptSha256 !== authorization.receiptSha256 ||
    ceremony.expectedDeviceRowVersion !== authorization.expectedDeviceRowVersion ||
    ceremony.authorizationRowVersion !== authorization.authorizationRowVersion ||
    DeviceKeyCeremonyAuthorizationReceiptSchema.parse(ceremony.authorizationReceipt)
      .receiptSha256 !== authorization.receiptSha256 ||
    ceremony.enrollmentId !== enrollment.ceremonyId ||
    ceremony.ceremonyKind !== enrollment.ceremonyKind ||
    ceremony.operationId !== enrollment.operationId ||
    ceremony.deviceId !== enrollment.deviceId ||
    ceremony.currentKeyVersion !== enrollment.currentKeyVersion ||
    ceremony.nextKeyVersion !== enrollment.nextKeyVersion ||
    ceremony.publicKeyFingerprint !== enrollment.newPublicKeySha256 ||
    ceremony.priorPublicKeyFingerprint !== enrollment.priorPublicKeySha256 ||
    ceremony.ownerCommandSha256 !== enrollment.ownerCommandSha256 ||
    ceremony.ownerConfirmationSha256 !== enrollment.ownerConfirmationSha256 ||
    ceremony.enrollmentCodeSha256 !== input.oneTimeCodeSha256 ||
    ceremony.protocolVersion !== enrollment.protocolVersion ||
    ceremony.buildIdentity !== enrollment.buildIdentity ||
    ceremony.expiresAt.getTime() !== Date.parse(enrollment.expiresAt)
  ) {
    throw new Error("The durable device-key preflight conflicts with this enrollment.");
  }
}

function assertCeremonyConfirmation(
  ceremony: Ceremony,
  confirmation: DeviceKeyCeremonyConfirmation,
): void {
  const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
    ceremony.authorizationReceipt,
  );
  if (
    ceremony.enrollmentId !== confirmation.ceremonyId ||
    ceremony.ceremonyKind !== confirmation.ceremonyKind ||
    ceremony.operationId !== confirmation.operationId ||
    ceremony.authorizationId !== confirmation.authorizationId ||
    ceremony.authorizationReceiptSha256 !== confirmation.authorizationReceiptSha256 ||
    authorization.authorizationId !== confirmation.authorizationId ||
    authorization.receiptSha256 !== confirmation.authorizationReceiptSha256 ||
    authorization.ceremonyId !== confirmation.ceremonyId ||
    authorization.ceremonyKind !== confirmation.ceremonyKind ||
    authorization.deviceId !== confirmation.deviceId ||
    authorization.expectedDeviceRowVersion !== ceremony.expectedDeviceRowVersion ||
    authorization.currentKeyVersion !== confirmation.priorKeyVersion ||
    authorization.nextKeyVersion !== confirmation.activeKeyVersion ||
    authorization.priorPublicKeySha256 !== confirmation.priorPublicKeySha256 ||
    authorization.ownerConfirmationSha256 !== confirmation.ownerConfirmationSha256 ||
    confirmation.expectedDeviceRowVersion !== ceremony.expectedDeviceRowVersion ||
    ceremony.deviceId !== confirmation.deviceId ||
    ceremony.currentKeyVersion !== confirmation.priorKeyVersion ||
    ceremony.nextKeyVersion !== confirmation.activeKeyVersion ||
    ceremony.priorPublicKeyFingerprint !== confirmation.priorPublicKeySha256 ||
    ceremony.publicKeyFingerprint !== confirmation.activePublicKeySha256 ||
    ceremony.ownerConfirmationSha256 !== confirmation.ownerConfirmationSha256 ||
    ceremony.expectedDeviceRowVersion === null ||
    confirmation.deviceRowVersion !==
      ceremony.expectedDeviceRowVersion + (confirmation.ceremonyKind === "rotate" ? 2 : 1) ||
    Date.parse(confirmation.activatedAt) > ceremony.expiresAt.getTime() ||
    (ceremony.confirmedDeviceRowVersion != null &&
      ceremony.confirmedDeviceRowVersion !== confirmation.deviceRowVersion)
  ) {
    throw new Error("The cloud-active receipt does not match the local device-key ceremony.");
  }
  if (ceremony.confirmationReceipt !== null) {
    const durable = DeviceKeyCeremonyConfirmationSchema.safeParse(ceremony.confirmationReceipt);
    if (
      !durable.success ||
      canonicalizeJson(durable.data) !== canonicalizeJson(confirmation) ||
      ceremony.confirmationReceiptSha256 !== sha256Hex(canonicalizeJson(durable.data)) ||
      ceremony.confirmedDeviceRowVersion !== confirmation.deviceRowVersion ||
      ceremony.cloudActivatedAt?.getTime() !== Date.parse(confirmation.activatedAt)
    ) {
      throw new Error("The durable device-key confirmation binding is inconsistent.");
    }
  }
}

function assertCeremonyRecoveryQuery(
  ceremony: Ceremony,
  query: DeviceKeyCeremonyConfirmationQuery,
): void {
  if (
    ceremony.enrollmentId !== query.ceremonyId ||
    ceremony.operationId !== query.operationId ||
    ceremony.authorizationId !== query.authorizationId ||
    ceremony.authorizationReceiptSha256 !== query.authorizationReceiptSha256 ||
    ceremony.ownerCommandId !== query.commandId ||
    ceremony.ownerCommandSha256 !== query.commandSha256 ||
    ceremony.ceremonyKind !== query.ceremonyKind ||
    ceremony.deviceId !== query.deviceId ||
    ceremony.currentKeyVersion !== query.currentKeyVersion ||
    ceremony.nextKeyVersion !== query.nextKeyVersion ||
    ceremony.priorPublicKeyFingerprint !== query.priorPublicKeySha256 ||
    ceremony.publicKeyFingerprint !== query.newPublicKeySha256 ||
    ceremony.ownerConfirmationSha256 !== query.ownerConfirmationSha256 ||
    ceremony.expectedDeviceRowVersion !== query.expectedDeviceRowVersion ||
    ceremony.challengeId !== query.challengeId ||
    ceremony.challengeSha256 !== query.challengeSha256 ||
    ceremony.proofSha256 !== query.proofSha256 ||
    ceremony.protocolVersion !== query.protocolVersion
  ) {
    throw new Error("The authoritative recovery result conflicts with the local exact query.");
  }
}

function assertCeremonyPreProofResolutionQuery(
  ceremony: Ceremony,
  query: DeviceKeyCeremonyPreProofResolutionQuery,
): void {
  if (
    ceremony.enrollmentId !== query.ceremonyId ||
    ceremony.operationId !== query.operationId ||
    ceremony.authorizationId !== query.authorizationId ||
    ceremony.authorizationReceiptSha256 !== query.authorizationReceiptSha256 ||
    ceremony.ownerCommandId !== query.commandId ||
    ceremony.ownerCommandSha256 !== query.commandSha256 ||
    ceremony.ceremonyKind !== query.ceremonyKind ||
    ceremony.deviceId !== query.deviceId ||
    ceremony.currentKeyVersion !== query.currentKeyVersion ||
    ceremony.nextKeyVersion !== query.nextKeyVersion ||
    ceremony.priorPublicKeyFingerprint !== query.priorPublicKeySha256 ||
    ceremony.publicKeyFingerprint !== query.newPublicKeySha256 ||
    ceremony.ownerConfirmationSha256 !== query.ownerConfirmationSha256 ||
    ceremony.expectedDeviceRowVersion !== query.expectedDeviceRowVersion ||
    ceremony.enrollmentCodeSha256 !== query.enrollmentCodeSha256 ||
    ceremony.protocolVersion !== query.protocolVersion
  ) {
    throw new Error("The pre-proof terminal result conflicts with the local exact query.");
  }
}

type Device = typeof cloudBridgeDevices.$inferSelect;

function assertConsumedDeviceKeyMetadata(
  ceremony: Ceremony,
  device: Device,
  confirmation: DeviceKeyCeremonyConfirmation,
): void {
  if (
    ceremony.status !== "consumed" ||
    ceremony.localStagedAt === null ||
    ceremony.consumedAt === null ||
    ceremony.terminalResolutionReceipt !== null ||
    ceremony.terminalResolutionReceiptSha256 !== null ||
    device.tenantId !== ceremony.tenantId ||
    device.deviceId !== confirmation.deviceId ||
    device.keyVersion !== confirmation.activeKeyVersion ||
    device.publicKeyFingerprint !== confirmation.activePublicKeySha256 ||
    device.rowVersion < confirmation.deviceRowVersion
  ) {
    throw new Error(
      "The consumed device-key metadata does not match its durable cloud confirmation; Keychain recovery items were retained.",
    );
  }
}

function assertAuthorizationMatchesEnrollment(
  authorization: DeviceKeyCeremonyAuthorizationReceipt,
  enrollment: DeviceKeyCeremonyEnrollment,
  ownerCommandId: string,
): void {
  if (
    authorization.commandId !== ownerCommandId ||
    authorization.authorizationId !== enrollment.authorizationId ||
    authorization.receiptSha256 !== enrollment.authorizationReceiptSha256 ||
    authorization.ceremonyId !== enrollment.ceremonyId ||
    authorization.ceremonyKind !== enrollment.ceremonyKind ||
    authorization.deviceId !== enrollment.deviceId ||
    authorization.currentKeyVersion !== enrollment.currentKeyVersion ||
    authorization.nextKeyVersion !== enrollment.nextKeyVersion ||
    authorization.priorPublicKeySha256 !== enrollment.priorPublicKeySha256 ||
    authorization.commandSha256 !== enrollment.ownerCommandSha256 ||
    authorization.ownerConfirmationSha256 !== enrollment.ownerConfirmationSha256 ||
    authorization.reasonCode !== enrollment.reasonCode ||
    Date.parse(enrollment.expiresAt) > Date.parse(authorization.expiresAt)
  ) {
    throw new Error("The device-key enrollment conflicts with its cloud authorization receipt.");
  }
}
