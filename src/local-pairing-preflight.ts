import {
  CLOUD_PROTOCOL_VERSION,
  InitialPairingResolutionQuerySchema,
  InitialPairingResolutionResultSchema,
  PairingConfirmationResultSchema,
  PairingEnrollmentSchema,
  PairingProofSchema,
  sha256Hex,
} from "@agng/cloud-contracts";
import { cloudExtensionSettings, type DatabaseHandle } from "@agng/db";

export type LocalPairingSettingsSnapshot = {
  extensionEnabled: boolean;
  intakePaused: boolean;
  maintenanceReadOnly: boolean;
  providerSpendPaused: boolean;
  bridgeEnabled: boolean;
  bridgeStatus: string;
  identityRegistrationMode: string;
  stationStatus: string;
  protocolVersion: string;
  updatedByUserId: string | null;
};

export type LocalPairingPreflightStore = {
  listActiveOwnerUserIds(tenantId: string): Promise<readonly string[]>;
  listLocalBridgeDeviceIds(tenantId: string): Promise<readonly string[]>;
  createFailClosedSettings(tenantId: string, ownerUserId: string): Promise<void>;
  findSettings(tenantId: string): Promise<LocalPairingSettingsSnapshot | undefined>;
};

export type InitialPairingRecoveryStatus = "paired" | "local_staged" | "consumed";

export type InitialPairingRecoveryActions = {
  stageKey(): Promise<void>;
  markLocalStaged(): Promise<void>;
  commitMetadata(): Promise<void>;
  verifyConsumedMetadata(): Promise<void>;
  cleanupTemporaryKey(): Promise<void>;
};

export type InitialPairingResolutionIdentity = {
  enrollmentId: string;
  deviceId: string | null;
  keyVersion: number;
  publicKeySha256: string;
};

export type InitialPairingSensitiveClipboardIdentity = InitialPairingResolutionIdentity & {
  enrollmentCodeSha256: string;
  protocolVersion: string;
  buildIdentity: string;
  expiresAt: Date;
};

/** Identifies only the enrollment/proof secret belonging to this exact durable local row. */
export function isExactSensitiveInitialPairingClipboardPayload(
  candidate: unknown,
  input: InitialPairingSensitiveClipboardIdentity,
): boolean {
  const enrollment = PairingEnrollmentSchema.safeParse(candidate);
  if (enrollment.success) {
    return (
      enrollment.data.enrollmentId === input.enrollmentId &&
      enrollment.data.deviceId === input.deviceId &&
      enrollment.data.keyVersion === input.keyVersion &&
      enrollment.data.publicKeySha256 === input.publicKeySha256 &&
      enrollment.data.protocolVersion === input.protocolVersion &&
      enrollment.data.buildIdentity === input.buildIdentity &&
      Date.parse(enrollment.data.expiresAt) === input.expiresAt.getTime() &&
      sha256Hex(enrollment.data.oneTimeCode) === input.enrollmentCodeSha256
    );
  }
  const proof = PairingProofSchema.safeParse(candidate);
  return (
    proof.success &&
    proof.data.enrollmentId === input.enrollmentId &&
    proof.data.deviceId === input.deviceId &&
    proof.data.keyVersion === input.keyVersion &&
    proof.data.publicKeySha256 === input.publicKeySha256 &&
    proof.data.protocolVersion === input.protocolVersion &&
    sha256Hex(proof.data.oneTimeCode) === input.enrollmentCodeSha256
  );
}

export function buildInitialPairingResolutionQuery(input: InitialPairingResolutionIdentity) {
  return InitialPairingResolutionQuerySchema.parse({
    queryVersion: "agng-initial-pairing-resolution-query-v1",
    action: "inspect",
    requestId: input.enrollmentId,
    enrollmentId: input.enrollmentId,
    deviceId: input.deviceId,
    keyVersion: input.keyVersion,
    publicKeySha256: input.publicKeySha256,
  });
}

export function parseExactInitialPairingResolution(
  candidate: unknown,
  input: InitialPairingResolutionIdentity,
) {
  const parsed = InitialPairingResolutionResultSchema.safeParse(candidate);
  if (!parsed.success) return undefined;
  const result = parsed.data;
  if (
    result.requestId !== input.enrollmentId ||
    result.enrollmentId !== input.enrollmentId ||
    result.deviceId !== input.deviceId ||
    result.keyVersion !== input.keyVersion ||
    result.publicKeySha256 !== input.publicKeySha256
  ) {
    return undefined;
  }
  return result;
}

export function createDatabaseLocalPairingPreflightStore(
  database: DatabaseHandle,
): LocalPairingPreflightStore {
  return {
    async listActiveOwnerUserIds(tenantId) {
      const rows = await database.client<{ user_id: string }[]>`
        SELECT workspace_members.user_id
        FROM workspace_members
        INNER JOIN users ON users.id = workspace_members.user_id
        INNER JOIN workspaces ON workspaces.id = workspace_members.tenant_id
        WHERE workspace_members.tenant_id = ${tenantId}
          AND workspace_members.role = 'owner'
          AND users.disabled_at IS NULL
          AND workspaces.deleted_at IS NULL
        ORDER BY workspace_members.user_id
        LIMIT 2
      `;
      return rows.map((row) => row.user_id);
    },
    async createFailClosedSettings(tenantId, ownerUserId) {
      await database.db
        .insert(cloudExtensionSettings)
        .values({ tenantId, updatedByUserId: ownerUserId })
        .onConflictDoNothing({ target: cloudExtensionSettings.tenantId });
    },
    async findSettings(tenantId) {
      return database.db.query.cloudExtensionSettings.findFirst({
        where: (table, operators) => operators.eq(table.tenantId, tenantId),
      });
    },
    async listLocalBridgeDeviceIds(tenantId) {
      const devices = await database.db.query.cloudBridgeDevices.findMany({
        columns: { deviceId: true },
        where: (table, operators) => operators.eq(table.tenantId, tenantId),
        limit: 1,
      });
      return devices.map((device) => device.deviceId);
    },
  };
}

export async function ensureLocalPairingPreflight(
  store: LocalPairingPreflightStore,
  tenantId: string,
): Promise<{ ownerUserId: string }> {
  const ownerUserId = await requireActiveLocalPairingOwner(store, tenantId);
  await ensureNoLocalBridgeDevice(store, tenantId);
  await ensureInitialLocalPairingSettings(store, tenantId, ownerUserId);
  return { ownerUserId };
}

export async function requireActiveLocalPairingOwner(
  store: LocalPairingPreflightStore,
  tenantId: string,
): Promise<string> {
  const ownerUserIds = await store.listActiveOwnerUserIds(tenantId);
  if (ownerUserIds.length !== 1) {
    throw new Error("Pairing requires exactly one active local workspace owner.");
  }
  return ownerUserIds[0]!;
}

export async function ensureInitialLocalPairingSettings(
  store: LocalPairingPreflightStore,
  tenantId: string,
  ownerUserId: string,
): Promise<void> {
  await store.createFailClosedSettings(tenantId, ownerUserId);
  const settings = await store.findSettings(tenantId);
  if (!settings) {
    throw new Error("Fail-closed local Cloud Control settings could not be established.");
  }
  assertExactFailClosedPairingState(settings, ownerUserId);
}

export async function ensureNoLocalBridgeDevice(
  store: LocalPairingPreflightStore,
  tenantId: string,
): Promise<void> {
  if ((await store.listLocalBridgeDeviceIds(tenantId)).length !== 0) {
    throw new Error(
      "Initial pairing requires no existing local bridge device; use the authorized rotate or re-pair ceremony instead.",
    );
  }
}

export function isExactFailClosedPairingState(
  settings: LocalPairingSettingsSnapshot,
  ownerUserId: string,
): boolean {
  return (
    settings.updatedByUserId === ownerUserId &&
    settings.extensionEnabled === false &&
    settings.intakePaused === true &&
    settings.maintenanceReadOnly === true &&
    settings.providerSpendPaused === true &&
    settings.bridgeEnabled === false &&
    settings.bridgeStatus === "disabled" &&
    settings.identityRegistrationMode === "invite_only" &&
    settings.stationStatus === "offline" &&
    settings.protocolVersion === CLOUD_PROTOCOL_VERSION
  );
}

export function assertExactFailClosedPairingState(
  settings: LocalPairingSettingsSnapshot,
  ownerUserId: string,
): void {
  if (!isExactFailClosedPairingState(settings, ownerUserId)) {
    throw new Error(
      "Local Cloud Control settings are not in the owner-attributed fail-closed pairing state; restore the safe defaults before pairing.",
    );
  }
}

export function assertExactCompletedPairingState(
  settings: LocalPairingSettingsSnapshot,
  ownerUserId: string,
): void {
  if (
    settings.updatedByUserId !== ownerUserId ||
    settings.extensionEnabled !== false ||
    settings.intakePaused !== true ||
    settings.maintenanceReadOnly !== true ||
    settings.providerSpendPaused !== true ||
    settings.bridgeEnabled !== false ||
    settings.bridgeStatus !== "offline" ||
    settings.identityRegistrationMode !== "invite_only" ||
    settings.stationStatus !== "offline" ||
    settings.protocolVersion !== CLOUD_PROTOCOL_VERSION
  ) {
    throw new Error(
      "The consumed local pairing metadata is not in its owner-attributed offline state.",
    );
  }
}

/**
 * Replays only the unfinished side of an initial pairing. A consumed database receipt means the
 * metadata transaction already committed, so recovery verifies it and performs Keychain cleanup
 * without staging a key or writing metadata again.
 */
export async function reconcileInitialPairingRecovery(
  status: InitialPairingRecoveryStatus,
  actions: InitialPairingRecoveryActions,
): Promise<"metadata_recovered" | "cleanup_reconciled"> {
  if (status === "consumed") {
    await actions.verifyConsumedMetadata();
    await actions.cleanupTemporaryKey();
    return "cleanup_reconciled";
  }

  await actions.stageKey();
  if (status === "paired") await actions.markLocalStaged();
  await actions.commitMetadata();
  await actions.cleanupTemporaryKey();
  return "metadata_recovered";
}

export function parseRecoverablePairingConfirmation(input: {
  rawReceipt: unknown;
  deviceId: string | null;
  keyVersion: number;
  publicKeySha256: string;
  enrollmentExpiresAt: Date;
  now?: Date;
}): ReturnType<(typeof PairingConfirmationResultSchema)["parse"]> | undefined {
  if (
    !input.rawReceipt ||
    typeof input.rawReceipt !== "object" ||
    Array.isArray(input.rawReceipt)
  ) {
    return undefined;
  }
  const fields = input.rawReceipt as Record<string, unknown>;
  const expectedKeys = ["deviceId", "keyVersion", "pairedAt", "publicKeySha256", "status"];
  const actualKeys = Object.keys(fields).sort();
  if (
    actualKeys.length !== expectedKeys.length ||
    actualKeys.some((key, index) => key !== expectedKeys[index])
  ) {
    return undefined;
  }

  const parsed = PairingConfirmationResultSchema.safeParse({
    resultVersion: "agng-pairing-confirmation-v1",
    ...fields,
    requiresSessionRefresh: true,
  });
  if (!parsed.success) return undefined;
  const confirmation = parsed.data;
  const now = input.now ?? new Date();
  const pairedAt = Date.parse(confirmation.pairedAt);
  if (
    confirmation.deviceId !== input.deviceId ||
    confirmation.keyVersion !== input.keyVersion ||
    confirmation.publicKeySha256 !== input.publicKeySha256 ||
    pairedAt > now.getTime() + 120_000 ||
    pairedAt > input.enrollmentExpiresAt.getTime() ||
    pairedAt < input.enrollmentExpiresAt.getTime() - 1_020_000
  ) {
    return undefined;
  }
  return confirmation;
}
