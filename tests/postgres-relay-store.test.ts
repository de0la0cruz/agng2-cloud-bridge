import { canonicalizeJson, sha256Hex, type OwnerControlCommand } from "@agng/cloud-contracts";
import { describe, expect, it } from "vitest";

import {
  buildCancelledCanonicalSuppression,
  buildProviderStartPersistencePatch,
  deleteCancelledCanonicalArtifacts,
  reconcileCancelledCanonicalResultCleanup,
  resolveOwnerCommandRetryTransition,
  resolveProviderSettlementLocalTransition,
  resolveProviderUncertaintyLocalTransition,
} from "../src/postgres-relay-store.js";

const at = new Date("2026-07-16T18:00:01.000Z");
const cloudStartedAt = "2026-07-16T18:00:00.000Z";
const common = {
  localAuthorizationId: "123e4567-e89b-42d3-a456-426614174001",
  providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174002",
  providerAuthorizationSha256: "a".repeat(64),
  cloudJobId: "123e4567-e89b-42d3-a456-426614174003",
  authorizedJobRowVersion: 7,
  providerRequestSha256: "b".repeat(64),
  providerStartOperationId: "123e4567-e89b-42d3-a456-426614174004",
  providerStartReceiptSha256: "c".repeat(64),
  cloudStartedAt,
  rowVersion: 11,
  at,
};

describe("provider-start persistence", () => {
  it("queues the exact pre-call abort when eligibility closes while cloud start is in flight", () => {
    const patch = buildProviderStartPersistencePatch({ ...common, locallyEligible: false });
    const expectedEvidence = {
      evidenceVersion: "agng-local-provider-abort-evidence-v1",
      localAuthorizationId: common.localAuthorizationId,
      providerAuthorizationId: common.providerAuthorizationId,
      providerAuthorizationSha256: common.providerAuthorizationSha256,
      cloudJobId: common.cloudJobId,
      authorizedJobRowVersion: common.authorizedJobRowVersion,
      providerRequestSha256: common.providerRequestSha256,
      providerStartOperationId: common.providerStartOperationId,
      providerStartReceiptSha256: common.providerStartReceiptSha256,
      cloudStartedAt,
      localProviderCallStarted: false,
      reason: "local_final_recheck_failed_before_provider_call",
    };

    expect(patch).toEqual({
      status: "abort_requested",
      providerStartOperationId: common.providerStartOperationId,
      providerStartReceiptSha256: common.providerStartReceiptSha256,
      cloudStartedAt: new Date(cloudStartedAt),
      abortEvidenceSha256: sha256Hex(canonicalizeJson(expectedEvidence)),
      nextAttemptAt: at,
      attemptCount: 0,
      lastSafeErrorCode: "provider_call_blocked_after_cloud_start",
      rowVersion: 12,
      updatedAt: at,
    });
  });

  it("authorizes the local call only while the final gate remains open", () => {
    expect(buildProviderStartPersistencePatch({ ...common, locallyEligible: true })).toMatchObject({
      status: "start_authorized",
      abortEvidenceSha256: null,
      lastSafeErrorCode: null,
      rowVersion: 12,
    });
  });

  it("fails closed instead of creating an unverifiable abort", () => {
    expect(() =>
      buildProviderStartPersistencePatch({
        ...common,
        locallyEligible: false,
        providerAuthorizationSha256: null,
      }),
    ).toThrow("provider_start_abort_evidence_incomplete");
  });
});

describe("provider-uncertainty owner reconciliation", () => {
  const command = {
    commandVersion: "agng-owner-command-v1",
    commandKind: "resolve_provider_uncertainty",
    commandId: "123e4567-e89b-42d3-a456-426614174030",
    providerAuthorizationId: common.providerAuthorizationId,
    jobId: common.cloudJobId,
    expectedRowVersion: 9,
    resolutionBasis: "conservative_maximum",
    inputTokens: null,
    outputTokens: null,
    totalTokens: null,
    accountedMicrousd: null,
    resolutionEvidenceSha256: "f".repeat(64),
    reasonCode: "owner_reconciled_provider_incident",
    idempotencyKey: "provider-uncertainty-resolution-0001",
    commandSha256: "1".repeat(64),
    actorEvidenceSha256: "2".repeat(64),
    expectedBeforeSha256: "3".repeat(64),
    intendedAfterSha256: "4".repeat(64),
    issuedAt: "2026-07-16T18:03:00.000Z",
  } satisfies Extract<OwnerControlCommand, { commandKind: "resolve_provider_uncertainty" }>;
  const unresolved = {
    status: "uncertain",
    uncertaintyReceiptSha256: "5".repeat(64),
    uncertaintyResolutionBasis: null,
    uncertaintyResolutionEvidenceSha256: null,
    uncertaintyResolutionCommandId: null,
    uncertaintyResolutionCommandSha256: null,
    uncertaintyResolutionJobRowVersion: null,
    rowVersion: 12,
  };

  it("never terminalizes the immutable safety command after twenty lost responses", () => {
    let transition: { attemptCount: number; status: "sent" | "failed" } = {
      attemptCount: 0,
      status: "sent",
    };
    for (let lost = 0; lost < 25; lost += 1) {
      transition = resolveOwnerCommandRetryTransition({
        attemptCount: transition.attemptCount,
        retryUntilAuthoritative: true,
      });
    }
    expect(transition).toEqual({ attemptCount: 20, status: "sent" });
    expect(
      resolveOwnerCommandRetryTransition({ attemptCount: 19, retryUntilAuthoritative: false }),
    ).toEqual({ attemptCount: 20, status: "failed" });
  });

  it("records one exact authoritative resolution and replays it without observed usage", () => {
    const reconciledAt = new Date("2026-07-16T18:04:00.000Z");
    const first = resolveProviderUncertaintyLocalTransition({
      authorization: unresolved,
      command,
      authoritativeJobRowVersion: 9,
      reconciledAt,
    });
    expect(first.duplicate).toBe(false);
    if (first.duplicate) throw new Error("expected a first resolution patch");
    expect(first.patch).toMatchObject({
      status: "resolved_uncertain",
      uncertaintyResolutionBasis: "conservative_maximum",
      uncertaintyResolutionCommandId: command.commandId,
      uncertaintyResolutionCommandSha256: command.commandSha256,
      uncertaintyResolutionJobRowVersion: 9,
    });
    expect(first.patch).not.toHaveProperty("inputTokens");
    expect(first.patch).not.toHaveProperty("actualMicrousd");

    expect(
      resolveProviderUncertaintyLocalTransition({
        authorization: { ...unresolved, ...first.patch },
        command,
        authoritativeJobRowVersion: 9,
        reconciledAt: new Date("2026-07-16T18:05:00.000Z"),
      }),
    ).toEqual({ duplicate: true });
    expect(() =>
      resolveProviderUncertaintyLocalTransition({
        authorization: { ...unresolved, ...first.patch },
        command: { ...command, resolutionEvidenceSha256: "6".repeat(64) },
        authoritativeJobRowVersion: 9,
        reconciledAt,
      }),
    ).toThrow("provider_uncertainty_resolution_receipt_conflict");
    expect(() =>
      resolveProviderUncertaintyLocalTransition({
        authorization: unresolved,
        command,
        authoritativeJobRowVersion: 10,
        reconciledAt,
      }),
    ).toThrow("provider_uncertainty_resolution_incident_missing");
  });
});

describe("provider-settlement cancellation races", () => {
  it("preserves a cloud cancellation that committed ahead of the stale local snapshot", () => {
    expect(
      resolveProviderSettlementLocalTransition({
        localCancellationRequested: false,
        localLeaseRowVersion: 7,
        settlementJobRowVersion: 8,
        authoritativeJobState: "cancel_requested",
        terminalWithoutResult: true,
      }),
    ).toEqual({ state: "cancelled", leaseRowVersion: 8 });
  });

  it("terminalizes an over-limit result only with an exact non-cancelled cloud row version", () => {
    expect(
      resolveProviderSettlementLocalTransition({
        localCancellationRequested: false,
        localLeaseRowVersion: 7,
        settlementJobRowVersion: 7,
        authoritativeJobState: "running_local",
        terminalWithoutResult: true,
      }),
    ).toEqual({ state: "failed_terminal", leaseRowVersion: 7 });
    expect(() =>
      resolveProviderSettlementLocalTransition({
        localCancellationRequested: false,
        localLeaseRowVersion: 7,
        settlementJobRowVersion: 8,
        authoritativeJobState: "running_local",
        terminalWithoutResult: true,
      }),
    ).toThrow("provider_settlement_job_version_mismatch");
  });

  it("scrubs a stale-cloud-cancel result and every undelivered result/progress outbox", () => {
    const observedAt = new Date("2026-07-16T18:00:02.000Z");
    const suppression = buildCancelledCanonicalSuppression({
      result: {
        id: "123e4567-e89b-42d3-a456-426614174010",
        deletedAt: null,
        safeProjection: { privateRenderedText: "must not remain" },
      },
      outboxes: [
        {
          id: "123e4567-e89b-42d3-a456-426614174011",
          status: "pending",
          deliveredAt: null,
          rowVersion: 2,
          safeProjection: { kind: "result", privateRenderedText: "must not remain" },
        },
        {
          id: "123e4567-e89b-42d3-a456-426614174012",
          status: "retryable",
          deliveredAt: null,
          rowVersion: 4,
          safeProjection: { kind: "progress", safeMessage: "result pending" },
        },
      ],
      observedAt,
    });

    expect(suppression.result).toEqual({
      id: "123e4567-e89b-42d3-a456-426614174010",
      patch: { deletedAt: observedAt, safeProjection: {} },
    });
    expect(suppression.outboxes).toEqual([
      {
        id: "123e4567-e89b-42d3-a456-426614174011",
        patch: {
          status: "deleted",
          cloudLocalResultId: null,
          safeProjection: {},
          lastSafeErrorCode: "cancelled_before_delivery",
          rowVersion: 3,
          updatedAt: observedAt,
        },
      },
      {
        id: "123e4567-e89b-42d3-a456-426614174012",
        patch: {
          status: "deleted",
          cloudLocalResultId: null,
          safeProjection: {},
          lastSafeErrorCode: "cancelled_before_delivery",
          rowVersion: 5,
          updatedAt: observedAt,
        },
      },
    ]);
  });

  it("erases only the two deterministic tenant/job-bound canonical locators", async () => {
    const deleted: string[] = [];
    const memberTenantId = "123e4567-e89b-42d3-a456-426614174020";
    const cloudJobId = "123e4567-e89b-42d3-a456-426614174021";
    const resultSha256 = "d".repeat(64);
    const provenanceSha256 = "e".repeat(64);
    const locator = (kind: "result" | "provenance", checksum: string) =>
      `local-cloud-private:v1/artifacts/${memberTenantId}/${cloudJobId}/${kind}-${checksum}.${kind === "result" ? "md" : "json"}`;
    const storage = {
      canonicalArtifactLocator(input: {
        memberTenantId: string;
        cloudJobId: string;
        kind: "result" | "provenance";
        expectedSha256: string;
      }) {
        return locator(input.kind, input.expectedSha256);
      },
      async delete(value: string) {
        deleted.push(value);
      },
    };

    await expect(
      deleteCancelledCanonicalArtifacts({
        storage,
        memberTenantId,
        cloudJobId,
        resultSha256,
        provenanceSha256,
        resultStorageLocator: locator("result", resultSha256),
        provenanceStorageLocator: locator("provenance", provenanceSha256),
      }),
    ).resolves.toBe(2);
    expect(deleted).toEqual([
      locator("result", resultSha256),
      locator("provenance", provenanceSha256),
    ]);

    await expect(
      deleteCancelledCanonicalArtifacts({
        storage,
        memberTenantId,
        cloudJobId,
        resultSha256,
        provenanceSha256,
        resultStorageLocator: locator("result", "f".repeat(64)),
        provenanceStorageLocator: locator("provenance", provenanceSha256),
      }),
    ).rejects.toMatchObject({ safeCode: "cancelled_canonical_storage_binding_mismatch" });
    expect(deleted).toHaveLength(2);
  });

  it("retries partial file cleanup and a lost tombstone-finalization response idempotently", async () => {
    const memberTenantId = "123e4567-e89b-42d3-a456-426614174030";
    const cloudJobId = "123e4567-e89b-42d3-a456-426614174031";
    const resultSha256 = "1".repeat(64);
    const provenanceSha256 = "2".repeat(64);
    const locator = (kind: "result" | "provenance", checksum: string) =>
      `local-cloud-private:v1/artifacts/${memberTenantId}/${cloudJobId}/${kind}-${checksum}.${kind === "result" ? "md" : "json"}`;
    let failProvenanceOnce = true;
    const storage = {
      canonicalArtifactLocator(input: { kind: "result" | "provenance"; expectedSha256: string }) {
        return locator(input.kind, input.expectedSha256);
      },
      async delete(value: string) {
        if (value === locator("provenance", provenanceSha256) && failProvenanceOnce) {
          failProvenanceOnce = false;
          throw new Error("simulated_provenance_delete_interruption");
        }
      },
    };
    const artifactInput = {
      storage,
      memberTenantId,
      cloudJobId,
      resultSha256,
      provenanceSha256,
      resultStorageLocator: locator("result", resultSha256),
      provenanceStorageLocator: locator("provenance", provenanceSha256),
    };
    let finalizeCalls = 0;
    await expect(
      reconcileCancelledCanonicalResultCleanup({
        ...artifactInput,
        finalizeTombstone: async () => {
          finalizeCalls += 1;
          return 1;
        },
      }),
    ).rejects.toThrow("simulated_provenance_delete_interruption");
    expect(finalizeCalls).toBe(0);
    await expect(
      reconcileCancelledCanonicalResultCleanup({
        ...artifactInput,
        finalizeTombstone: async () => {
          finalizeCalls += 1;
          return 1;
        },
      }),
    ).resolves.toEqual({ removedFiles: 2, removedRows: 1 });
    expect(finalizeCalls).toBe(1);

    let tombstonePresent = true;
    let loseFirstResponse = true;
    const finalizeTombstone = async () => {
      if (!tombstonePresent) return 0;
      tombstonePresent = false;
      if (loseFirstResponse) {
        loseFirstResponse = false;
        throw new Error("simulated_lost_database_response");
      }
      return 1;
    };
    await expect(
      reconcileCancelledCanonicalResultCleanup({ ...artifactInput, finalizeTombstone }),
    ).rejects.toThrow("simulated_lost_database_response");
    await expect(
      reconcileCancelledCanonicalResultCleanup({ ...artifactInput, finalizeTombstone }),
    ).resolves.toEqual({ removedFiles: 2, removedRows: 0 });
  });
});
