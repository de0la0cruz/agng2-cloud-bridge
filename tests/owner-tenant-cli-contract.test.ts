import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  formatOwnerTenantOutput,
  normalizeOwnerEmail,
  requireUniqueOwnerTenantId,
} from "../src/owner-tenant.js";

const bridgeRoot = resolve(import.meta.dirname, "..");
const repositoryRoot = resolve(bridgeRoot, "../..");

describe("local bridge CLI contracts", () => {
  it("loads the ignored root environment for every operational entry point", () => {
    const bridgePackage = JSON.parse(readFileSync(resolve(bridgeRoot, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
    };
    const expected = {
      "device-key": "src/device-key-cli.ts",
      "owner-tenant": "src/owner-tenant-cli.ts",
      pair: "src/pair-cli.ts",
      supervisor: "src/launch-agent-cli.ts",
      start: "src/index.ts",
    };

    for (const [name, entryPoint] of Object.entries(expected)) {
      expect(bridgePackage.scripts[name]).toBe(
        `node --env-file=../../.env --import tsx ${entryPoint}`,
      );
    }

    const rootPackage = JSON.parse(
      readFileSync(resolve(repositoryRoot, "package.json"), "utf8"),
    ) as { scripts: Record<string, string> };
    expect(rootPackage.scripts["cloud:owner-tenant"]).toBe(
      "pnpm --filter @agng/cloud-bridge owner-tenant",
    );
  });

  it("keeps owner-tenant resolution read-only", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/owner-tenant.ts"), "utf8");

    expect(source).toContain("SELECT workspace_members.tenant_id");
    expect(source).toContain("lower(users.email)");
    expect(source).toContain("users.disabled_at IS NULL");
    expect(source).toContain("workspaces.deleted_at IS NULL");
    expect(source).not.toMatch(/\b(?:insert|update|delete)\b/iu);
  });

  it("resolves zero, one, or multiple active owner rows without ambiguous output", () => {
    expect(() => requireUniqueOwnerTenantId([])).toThrow(
      "exactly one active local workspace owner",
    );
    expect(requireUniqueOwnerTenantId([{ tenant_id: "tenant-one" }])).toBe("tenant-one");
    expect(() =>
      requireUniqueOwnerTenantId([{ tenant_id: "tenant-one" }, { tenant_id: "tenant-two" }]),
    ).toThrow("exactly one active local workspace owner");
    expect(formatOwnerTenantOutput("tenant-one")).toBe("tenant-one\n");
    expect(normalizeOwnerEmail("  OWNER@AGNG.LOCAL  ")).toBe("owner@agng.local");
    expect(() => normalizeOwnerEmail("not-an-email")).toThrow("--email must be a valid address.");
  });

  it("checks the active owner before recovery and initial-only settings before key creation", () => {
    const pairSource = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const ownerCheck = pairSource.indexOf("await requireActiveLocalPairingOwner");
    const recovery = pairSource.indexOf("await recoverPersistedPairing");
    const clipboardRecovery = pairSource.indexOf("await inspectClipboardPairingRecovery");
    const deviceAbsence = pairSource.indexOf("await ensureNoLocalBridgeDevice");
    const initialSettings = pairSource.indexOf("await ensureInitialLocalPairingSettings");
    const keyCreation = pairSource.indexOf("await beginLocalPairing");
    const storeSource = readFileSync(resolve(bridgeRoot, "src/local-pairing-preflight.ts"), "utf8");

    expect(ownerCheck).toBeGreaterThan(-1);
    expect(recovery).toBeGreaterThan(ownerCheck);
    expect(clipboardRecovery).toBeGreaterThan(recovery);
    expect(deviceAbsence).toBeGreaterThan(clipboardRecovery);
    expect(initialSettings).toBeGreaterThan(deviceAbsence);
    expect(keyCreation).toBeGreaterThan(initialSettings);
    expect(storeSource).toContain("users.disabled_at IS NULL");
    expect(storeSource).toContain("workspaces.deleted_at IS NULL");
    expect(storeSource).toContain("updatedByUserId: ownerUserId");
    expect(storeSource).toContain(
      ".onConflictDoNothing({ target: cloudExtensionSettings.tenantId })",
    );
  });

  it("requires a disabled bridge and holds the shared process lock for the whole CLI", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const disabledCheck = source.indexOf("if (config.enabled)");
    const lock = source.indexOf("await acquireProcessLock(config.lockFile)");
    const database = source.indexOf("await openPairingResources(databaseUrl, processLock)");
    const ceremony = source.indexOf("await beginLocalPairing");
    const resourceClose = source.indexOf("await closePairingResources", ceremony);
    const closeHelper = source.slice(
      source.indexOf("async function closePairingResources"),
      source.indexOf("type ClipboardPairingRecoveryInspection"),
    );
    const databaseClose = closeHelper.indexOf("await input.database.close()");
    const lockRelease = closeHelper.indexOf("await input.processLock.release()");

    expect(disabledCheck).toBeGreaterThan(-1);
    expect(lock).toBeGreaterThan(disabledCheck);
    expect(database).toBeGreaterThan(lock);
    expect(ceremony).toBeGreaterThan(database);
    expect(resourceClose).toBeGreaterThan(ceremony);
    expect(databaseClose).toBeGreaterThan(-1);
    expect(lockRelease).toBeGreaterThan(databaseClose);
  });

  it("clears clipboard data only after the exact related payload still matches", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const helper = source.slice(
      source.indexOf("async function replaceClipboardIfExact"),
      source.indexOf("async function requireSuccess"),
    );
    const read = helper.indexOf("current = await readClipboard()");
    const exact = helper.indexOf("sha256Hex(current) !== expectedSha256");
    const replace = helper.indexOf("await writeClipboard(safeMarker)");
    expect(read).toBeGreaterThan(-1);
    expect(exact).toBeGreaterThan(read);
    expect(replace).toBeGreaterThan(exact);
    expect(source).toContain("isExactSensitiveInitialPairingClipboardPayload");
    expect(source).not.toContain("writeClipboard(canonicalizeJson(clipboardRecovery.query))");
  });

  it("clears exact exposed enrollment and proof payloads without suppressing cleanup failures", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const failureHandler = source.slice(
      source.indexOf("} catch (error)"),
      source.indexOf("let cleanupFailure: Error | undefined"),
    );
    const proofBoundary = failureHandler.indexOf("if (proofExposed && !cloudConfirmed)");
    const enrollmentBoundary = failureHandler.indexOf(
      "else if (enrollmentExposed && !proofExposed && !cloudConfirmed)",
    );
    const exactCleanup = failureHandler.indexOf("await replaceClipboardIfExact(");
    const cleanupCapture = failureHandler.indexOf("clipboardCleanupError = failure");
    const aggregate = failureHandler.indexOf("new AggregateError", cleanupCapture);

    expect(proofBoundary).toBeGreaterThan(-1);
    expect(enrollmentBoundary).toBeGreaterThan(proofBoundary);
    expect(exactCleanup).toBeGreaterThan(enrollmentBoundary);
    expect(cleanupCapture).toBeGreaterThan(exactCleanup);
    expect(aggregate).toBeGreaterThan(cleanupCapture);
    expect(failureHandler).toContain("exactRelatedClipboardSha256");
    expect(failureHandler).toContain("Pairing failed and sensitive clipboard cleanup is required.");
    expect(failureHandler).not.toContain(".catch(() => undefined)");
  });

  it("locks and validates terminal state before deleting a temporary key", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    for (const [startName, endName] of [
      [
        "async function reconcileTerminalInitialPairingCancellation",
        "async function reconcileLocallyUnexposedInitialPairing",
      ],
      [
        "async function reconcileLocallyUnexposedInitialPairing",
        "async function markLocalPairingCleanupCompleted",
      ],
    ] as const) {
      const body = source.slice(source.indexOf(startName), source.indexOf(endName));
      const lock = body.indexOf('.for("update")');
      const validation = body.indexOf("ceremony.confirmationReceipt");
      const keyDelete = body.indexOf("await cancelLocalPairingKey");
      const marker = body.indexOf("localCleanupCompletedAt:");
      expect(lock).toBeGreaterThan(-1);
      expect(validation).toBeGreaterThan(lock);
      expect(keyDelete).toBeGreaterThan(validation);
      expect(marker).toBeGreaterThan(keyDelete);
    }
    expect(source).toContain(
      "!enrollmentExposed && !proofExposed && !cloudConfirmed && !pairingRecoveryRequired",
    );
    expect(source).toContain("LocalInitialPairingNotExposedReceiptSchema.parse");
    expect(source).toContain("ceremony?.enrollmentId ?? input.enrollmentId");
    expect(source).toContain("if (!ceremony) return;");
  });

  it("preserves a primary ceremony failure when resource cleanup also fails", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const finalizer = source.slice(
      source.indexOf("} catch (error)"),
      source.indexOf("async function openPairingResources"),
    );
    expect(finalizer).toContain("pairingFailure = normalizePairingFailure(handledFailure)");
    expect(finalizer).toContain("[pairingFailure, cleanupFailure]");
    expect(finalizer).toContain("Pairing failed and process resources also failed to close.");
  });

  it("locks and revalidates exact owner-attributed settings before initial metadata writes", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const completion = source.indexOf("async function completeLocalPairing");
    const completionSource = source.slice(
      completion,
      source.indexOf("type InitialPairingCeremonyRow"),
    );
    const workspaceFence = completionSource.indexOf(".from(workspaces)");
    const membershipFence = completionSource.indexOf(".from(workspaceMembers)");
    const memberUserFence = completionSource.indexOf(".from(users)");
    const uniqueActiveOwner = completionSource.indexOf("activeOwnerUserIds.length !== 1");
    const settingsLock = completionSource.indexOf(".from(cloudExtensionSettings)");
    const rowLock = completionSource.indexOf('.for("update")', settingsLock);
    const exactStateCheck = completionSource.indexOf(
      "assertExactFailClosedPairingState(settings, input.ownerUserId)",
    );
    const zeroDeviceFence = completionSource.indexOf(".from(cloudBridgeDevices)");
    const zeroDeviceCheck = completionSource.indexOf("existingDevices.length !== 0");
    const deviceInsert = completionSource.indexOf(".insert(cloudBridgeDevices)");

    expect(completion).toBeGreaterThan(-1);
    expect(workspaceFence).toBeGreaterThan(-1);
    expect(membershipFence).toBeGreaterThan(workspaceFence);
    expect(memberUserFence).toBeGreaterThan(membershipFence);
    expect(uniqueActiveOwner).toBeGreaterThan(memberUserFence);
    expect(settingsLock).toBeGreaterThan(uniqueActiveOwner);
    expect(settingsLock).toBeGreaterThan(-1);
    expect(rowLock).toBeGreaterThan(settingsLock);
    expect(exactStateCheck).toBeGreaterThan(rowLock);
    expect(zeroDeviceFence).toBeGreaterThan(exactStateCheck);
    expect(zeroDeviceCheck).toBeGreaterThan(zeroDeviceFence);
    expect(deviceInsert).toBeGreaterThan(zeroDeviceCheck);
    expect(source).toContain('["paired", "local_staged", "consumed"]');
    expect(source).toContain("verifyConsumedMetadata");
    expect(source).toContain("input.device.deviceId !== input.confirmation.deviceId");
  });

  it("preserves a cloud-confirmed key and clipboard receipt until local persistence is durable", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/pair-cli.ts"), "utf8");
    const confirmation = source.indexOf("const confirmation = validatePairingConfirmation");
    const cloudConfirmed = source.indexOf("cloudConfirmed = true", confirmation);
    const receiptPersistence = source.indexOf("await persistCloudPairingReceipt", cloudConfirmed);
    const persisted = source.indexOf("cloudReceiptPersisted = true", receiptPersistence);

    expect(confirmation).toBeGreaterThan(-1);
    expect(cloudConfirmed).toBeGreaterThan(confirmation);
    expect(receiptPersistence).toBeGreaterThan(cloudConfirmed);
    expect(persisted).toBeGreaterThan(receiptPersistence);
    expect(source).toContain("if (proofExposed && !cloudConfirmed)");
    expect(source).toContain("AGNG pairing activation outcome is unresolved");
    expect(source).toContain("cloudReceiptPersisted");
    expect(source).toContain(
      "!enrollmentExposed && !proofExposed && !cloudConfirmed && !pairingRecoveryRequired",
    );
    expect(source).toContain("!pairingRecoveryRequired");
    expect(source).toContain("An unresolved initial pairing exists");
    expect(source).toContain("More than one unresolved local pairing challenge exists");
    expect(source).toContain("operators.isNull(table.localCleanupCompletedAt)");
    expect(source).toContain("parseRecoverablePairingConfirmation");

    const persistedLookup = source.indexOf("const persistedRecovery =");
    const persistedFlag = source.indexOf("cloudReceiptPersisted = true", persistedLookup);
    const persistedRecoveryCall = source.indexOf("await recoverPersistedPairing", persistedFlag);
    expect(persistedLookup).toBeGreaterThan(-1);
    expect(persistedFlag).toBeGreaterThan(persistedLookup);
    expect(persistedRecoveryCall).toBeGreaterThan(persistedFlag);

    const proofCreation = source.indexOf("const proof = await provePairingChallenge");
    const proofBoundary = source.indexOf("proofExposed = true", proofCreation);
    const proofSerialization = source.indexOf("const serializedProof = canonicalizeJson(proof)");
    const proofClipboard = source.indexOf("await writeClipboard(serializedProof)", proofCreation);
    expect(proofCreation).toBeGreaterThan(-1);
    expect(proofBoundary).toBeGreaterThan(proofCreation);
    expect(proofSerialization).toBeGreaterThan(proofBoundary);
    expect(proofClipboard).toBeGreaterThan(proofSerialization);
    expect(source).toContain("activation outcome is unresolved");
  });

  it("requires the shared active-owner query before a device-key ceremony", () => {
    const source = readFileSync(resolve(bridgeRoot, "src/device-key-cli.ts"), "utf8");
    const ownerCheck = source.indexOf(".listActiveOwnerUserIds");
    const reconciliation = source.indexOf("await reconcileDeviceKeyCeremony");
    const execution = source.indexOf("await executeDeviceKeyCeremony");

    expect(ownerCheck).toBeGreaterThan(-1);
    expect(reconciliation).toBeGreaterThan(ownerCheck);
    expect(execution).toBeGreaterThan(reconciliation);
    expect(source).toContain("actorUserId: ownerUserId");
  });
});
