import { createPublicKey, randomBytes, randomUUID, sign } from "node:crypto";

import {
  CLOUD_PROTOCOL_VERSION,
  PairingChallengeSchema,
  PairingDisplayIdentitySchema,
  PairingEnrollmentSchema,
  PairingProofSchema,
  PairingConfirmationResultSchema,
  canonicalPairingProofPayload,
  sha256Hex,
  type PairingChallenge,
  type PairingEnrollment,
  type PairingProof,
  type PairingConfirmationResult,
} from "@agng/cloud-contracts";

import {
  generateAndStoreBridgeKey,
  isKeychainItemNotFoundError,
  readBridgePrivateKey,
  removeBridgePrivateKey,
  storeBridgePrivateKey,
  publicKeyIdentity,
  type KeychainOptions,
} from "./keychain.js";

export interface LocalPairingCeremony {
  enrollment: PairingEnrollment;
  enrollmentCodeSha256: string;
  publicKeyFingerprint: string;
  temporaryKeychainAccount: string;
}

export async function beginLocalPairing(input: {
  service: string;
  buildIdentity: string;
  localDisplayIdentity: string;
  keyVersion?: number;
  lifetimeSeconds?: number;
  now?: Date;
  keychain?: KeychainOptions;
}): Promise<LocalPairingCeremony> {
  const localDisplayIdentity = PairingDisplayIdentitySchema.parse(input.localDisplayIdentity);
  const now = input.now ?? new Date();
  if (!Number.isFinite(now.getTime())) throw new Error("Pairing time is invalid.");
  const lifetimeSeconds = input.lifetimeSeconds ?? 600;
  if (!Number.isSafeInteger(lifetimeSeconds) || lifetimeSeconds < 60 || lifetimeSeconds > 900) {
    throw new Error("Pairing lifetime must be between 60 and 900 seconds.");
  }
  const expiresAt = PairingEnrollmentSchema.shape.expiresAt.parse(
    new Date(now.getTime() + lifetimeSeconds * 1_000).toISOString(),
  );
  const keyVersion = PairingEnrollmentSchema.shape.keyVersion.parse(input.keyVersion ?? 1);
  const buildIdentity = PairingEnrollmentSchema.shape.buildIdentity.parse(input.buildIdentity);
  const enrollmentId = randomUUID();
  const deviceId = randomUUID();
  const temporaryKeychainAccount = `pairing:${enrollmentId}`;
  const identity = await generateAndStoreBridgeKey(
    { deviceId: temporaryKeychainAccount, service: input.service },
    input.keychain,
  );
  const oneTimeCode = randomBytes(32).toString("base64url");
  const enrollment = PairingEnrollmentSchema.parse({
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    enrollmentId,
    deviceId,
    oneTimeCode,
    expiresAt,
    localDisplayIdentity,
    publicKeyAlgorithm: "Ed25519",
    publicKey: identity.publicKey,
    publicKeySha256: identity.publicKeyFingerprint,
    keyVersion,
    buildIdentity,
  });
  return {
    enrollment,
    enrollmentCodeSha256: sha256Hex(oneTimeCode),
    publicKeyFingerprint: identity.publicKeyFingerprint,
    temporaryKeychainAccount,
  };
}

export async function provePairingChallenge(input: {
  challenge: PairingChallenge;
  enrollmentId: string;
  deviceId: string;
  oneTimeCode: string;
  service: string;
  now?: Date;
  keychain?: KeychainOptions;
}): Promise<PairingProof> {
  const challenge = PairingChallengeSchema.parse(input.challenge);
  const now = input.now ?? new Date();
  if (challenge.enrollmentId !== input.enrollmentId) {
    throw new Error("The pairing challenge belongs to another enrollment.");
  }
  if (challenge.deviceId !== input.deviceId) {
    throw new Error("The pairing challenge belongs to another device.");
  }
  if (sha256Hex(Buffer.from(challenge.challenge, "base64url")) !== challenge.challengeSha256) {
    throw new Error("The pairing challenge checksum is invalid.");
  }
  if (Date.parse(challenge.expiresAt) <= now.getTime()) {
    throw new Error("The pairing challenge has expired.");
  }
  const privateKey = await readBridgePrivateKey(
    { deviceId: `pairing:${input.enrollmentId}`, service: input.service },
    input.keychain,
  );
  const identity = publicKeyIdentity(createPublicKey(privateKey));
  const proofTimestamp = now.toISOString();
  const signingFields = {
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    enrollmentId: challenge.enrollmentId,
    challengeId: challenge.challengeId,
    deviceId: input.deviceId,
    keyVersion: challenge.keyVersion,
    publicKey: identity.publicKey,
    publicKeySha256: identity.publicKeyFingerprint,
    proofTimestamp,
  } as const;
  const signature = sign(
    null,
    canonicalPairingProofPayload({ challenge, proof: signingFields }),
    privateKey,
  ).toString("base64url");
  return PairingProofSchema.parse({
    ...signingFields,
    oneTimeCode: input.oneTimeCode,
    signature,
  });
}

/**
 * Copies the proven key to the live device account but deliberately retains the enrollment copy.
 * The caller must durably persist the exact cloud receipt and local device row before committing
 * the Keychain move. Re-running this operation after a crash is safe.
 */
export async function stageLocalPairingKey(input: {
  enrollmentId: string;
  deviceId: string;
  service: string;
  expectedPublicKeySha256?: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  const temporary = `pairing:${input.enrollmentId}`;
  let key: Awaited<ReturnType<typeof readBridgePrivateKey>>;
  try {
    key = await readBridgePrivateKey(
      { deviceId: temporary, service: input.service },
      input.keychain,
    );
  } catch (error) {
    if (!isKeychainItemNotFoundError(error)) throw error;
    // A process crash after the Keychain move but before local DB finalization is recoverable.
    const live = await readBridgePrivateKey(
      { deviceId: input.deviceId, service: input.service },
      input.keychain,
    );
    if (
      input.expectedPublicKeySha256 === undefined ||
      publicKeyIdentity(createPublicKey(live)).publicKeyFingerprint !==
        input.expectedPublicKeySha256
    ) {
      throw new Error("The recoverable live bridge key does not match the pairing receipt.");
    }
    return;
  }
  const stagedIdentity = publicKeyIdentity(createPublicKey(key));
  if (
    input.expectedPublicKeySha256 !== undefined &&
    stagedIdentity.publicKeyFingerprint !== input.expectedPublicKeySha256
  ) {
    throw new Error("The temporary pairing key does not match the pairing receipt.");
  }
  try {
    const current = await readBridgePrivateKey(
      { deviceId: input.deviceId, service: input.service },
      input.keychain,
    );
    if (
      publicKeyIdentity(createPublicKey(current)).publicKeyFingerprint !==
      stagedIdentity.publicKeyFingerprint
    ) {
      throw new Error("The live bridge key conflicts with this pairing receipt.");
    }
  } catch (error) {
    if (error instanceof Error && error.message.includes("conflicts")) throw error;
    if (!isKeychainItemNotFoundError(error)) throw error;
    await storeBridgePrivateKey(
      { deviceId: input.deviceId, service: input.service },
      key,
      input.keychain,
    );
  }
  const live = await readBridgePrivateKey(
    { deviceId: input.deviceId, service: input.service },
    input.keychain,
  );
  if (
    publicKeyIdentity(createPublicKey(live)).publicKeyFingerprint !==
    stagedIdentity.publicKeyFingerprint
  ) {
    throw new Error("The staged live bridge key failed verification.");
  }
}

/** Removes the recoverable enrollment copy only after the local database commit succeeds. */
export async function commitLocalPairingKey(input: {
  enrollmentId: string;
  deviceId: string;
  service: string;
  expectedPublicKeySha256?: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  const live = await readBridgePrivateKey(
    { deviceId: input.deviceId, service: input.service },
    input.keychain,
  );
  const liveFingerprint = publicKeyIdentity(createPublicKey(live)).publicKeyFingerprint;
  if (
    input.expectedPublicKeySha256 !== undefined &&
    liveFingerprint !== input.expectedPublicKeySha256
  ) {
    throw new Error("The live bridge key does not match the persisted pairing receipt.");
  }
  await removePairingKeyIfPresent(input);
}

/** Backwards-compatible one-shot helper for callers that already own a durable commit boundary. */
export async function finalizeLocalPairingKey(input: {
  enrollmentId: string;
  deviceId: string;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  try {
    await stageLocalPairingKey(input);
  } catch (error) {
    if (
      !(error instanceof Error) ||
      !error.message.includes("does not match the pairing receipt")
    ) {
      throw error;
    }
    // Legacy callers do not carry the receipt fingerprint. A missing enrollment item is
    // idempotent only when a valid Ed25519 live key already exists for this exact opaque device.
    await readBridgePrivateKey(
      { deviceId: input.deviceId, service: input.service },
      input.keychain,
    );
  }
  await commitLocalPairingKey(input);
}

export function validatePairingConfirmation(input: {
  confirmation: unknown;
  enrollment: PairingEnrollment;
  now?: Date;
}): PairingConfirmationResult {
  if (
    !input.confirmation ||
    typeof input.confirmation !== "object" ||
    Array.isArray(input.confirmation)
  ) {
    throw new Error("The cloud pairing confirmation receipt is invalid.");
  }
  const receipt = input.confirmation as Record<string, unknown>;
  const receiptKeys = Object.keys(receipt).sort();
  const expectedKeys = ["deviceId", "keyVersion", "pairedAt", "publicKeySha256", "status"];
  if (
    receiptKeys.length !== expectedKeys.length ||
    receiptKeys.some((key, index) => key !== expectedKeys[index])
  ) {
    throw new Error("The cloud pairing confirmation receipt has unexpected fields.");
  }
  const confirmation = PairingConfirmationResultSchema.parse({
    resultVersion: "agng-pairing-confirmation-v1",
    ...receipt,
    requiresSessionRefresh: true,
  });
  const enrollment = PairingEnrollmentSchema.parse(input.enrollment);
  const now = input.now ?? new Date();
  const pairedAt = Date.parse(confirmation.pairedAt);
  if (
    confirmation.deviceId !== enrollment.deviceId ||
    confirmation.keyVersion !== enrollment.keyVersion ||
    confirmation.publicKeySha256 !== enrollment.publicKeySha256 ||
    pairedAt > now.getTime() + 120_000 ||
    pairedAt > Date.parse(enrollment.expiresAt) ||
    pairedAt < Date.parse(enrollment.expiresAt) - 1_020_000
  ) {
    throw new Error("The cloud pairing confirmation does not match this local enrollment.");
  }
  return confirmation;
}

export async function cancelLocalPairingKey(input: {
  enrollmentId: string;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  await removePairingKeyIfPresent(input);
}

async function removePairingKeyIfPresent(input: {
  enrollmentId: string;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  try {
    await removeBridgePrivateKey(
      { deviceId: `pairing:${input.enrollmentId}`, service: input.service },
      input.keychain,
    );
  } catch (error) {
    if (!isKeychainItemNotFoundError(error)) throw error;
    // A prior cleanup may already have removed this exact short-lived enrollment item.
  }
}

export function pairingChallengePayload(
  challengeInput: PairingChallenge,
  proof: Omit<PairingProof, "oneTimeCode" | "signature">,
): Uint8Array {
  const challenge = PairingChallengeSchema.parse(challengeInput);
  return canonicalPairingProofPayload({ challenge, proof });
}
