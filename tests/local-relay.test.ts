import { ClaimedJobPayloadSchema, LocalMailboxOwnerCommandSchema } from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import { parseCloudBridgeConfig } from "../src/config.js";
import {
  createInMemoryCloudRelayForTests,
  createProductionLocalRelay,
  createUnconfiguredProductionRelay,
} from "../src/local-relay.js";
import { runBridgeCycle } from "../src/runtime.js";

const claimedJob = ClaimedJobPayloadSchema.parse({
  protocolVersion: "1.0.0",
  jobId: "123e4567-e89b-42d3-a456-426614174010",
  internalMemberId: "123e4567-e89b-42d3-a456-426614174011",
  idempotencyKey: "member-job-request-0001",
  canonicalRequestSha256: "a".repeat(64),
  claimEnvelopeSha256: "d".repeat(64),
  requestKind: "source_bounded_question",
  sourceScope: "member_uploads",
  frozenProfile: {
    profileId: "123e4567-e89b-42d3-a456-426614174012",
    profileVersion: 1,
    profileChecksum: "b".repeat(64),
  },
  selectedPublicSourceAliases: [],
  uploads: [
    {
      uploadId: "123e4567-e89b-42d3-a456-426614174013",
      objectId: "123e4567-e89b-42d3-a456-426614174013",
      opaqueObjectKey: "member/opaque-source-0001.txt",
      displayName: "bounded-source.txt",
      expectedBytes: 128,
      expectedSha256: "c".repeat(64),
      declaredMediaType: "text/plain",
      detectedMediaType: "text/plain",
    },
  ],
  privateRequestText: "What does the bounded source state?",
  sourceHandling: "untrusted_evidence",
  lexicalOccurrencePolicy: "occurrence_only",
  contextualPosturePolicy: "truth_neutral",
  lease: {
    jobId: "123e4567-e89b-42d3-a456-426614174010",
    deviceId: "123e4567-e89b-42d3-a456-426614174000",
    leaseToken: "opaque-lease-token-with-at-least-thirty-two-bytes",
    attempt: 1,
    rowVersion: 1,
    leasedAt: "2026-07-16T18:00:00.000Z",
    expiresAt: "2026-07-16T18:03:00.000Z",
    heartbeatAt: "2026-07-16T18:00:00.000Z",
  },
});

describe("test-only local relay", () => {
  it("maps a cloud job once and resolves redelivery idempotently", async () => {
    const relay = createInMemoryCloudRelayForTests();
    const first = await relay.acceptClaim(claimedJob);
    const second = await relay.acceptClaim(claimedJob);
    expect(first.duplicate).toBe(false);
    expect(second).toEqual({ ...first, duplicate: true });
    expect(relay.acceptedCount()).toBe(1);
  });

  it("persists one canonical result and retries the same outbox after a lost acknowledgement", async () => {
    const relay = createInMemoryCloudRelayForTests();
    await relay.acceptClaim(claimedJob);
    const result = {
      cloudJobId: claimedJob.jobId,
      resultSha256: "d".repeat(64),
      provenanceSha256: "e".repeat(64),
      resultBytes: 12,
      resultStorageLocator: `local-cloud-private:v1/artifacts/123e4567-e89b-42d3-a456-426614174099/${claimedJob.jobId}/result-${"d".repeat(64)}.md`,
      provenanceStorageLocator: `local-cloud-private:v1/artifacts/123e4567-e89b-42d3-a456-426614174099/${claimedJob.jobId}/provenance-${"e".repeat(64)}.json`,
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174021",
      providerAuthorizationSha256: "f".repeat(64),
      providerRequestIdSha256: "a".repeat(64),
      providerModel: "test-model",
      providerInputTokens: 10,
      providerOutputTokens: 2,
      providerTotalTokens: 12,
      providerCostMicrousd: 1,
      safeProjection: {
        projectionVersion: "agng-result-v1" as const,
        deliveryId: "123e4567-e89b-42d3-a456-426614174020",
        jobId: claimedJob.jobId,
        resultKind: "source_bounded_answer" as const,
        displayName: "Bounded answer",
        renderedText: "Bounded text",
        resultSha256: "d".repeat(64),
        resultBytes: 12,
        citations: [],
        provenance: {
          processingProfileId: "123e4567-e89b-42d3-a456-426614174012",
          processingProfileVersion: 1,
          processingProfileChecksum: "b".repeat(64),
          sourceCount: 1,
        },
        completedAt: "2026-07-16T18:02:00.000Z",
      },
    };
    expect(await relay.recordCanonicalResult(result)).toMatchObject({ duplicate: false });
    expect(await relay.recordCanonicalResult(result)).toMatchObject({ duplicate: true });
    const firstAttempt = await relay.pendingDeliveries(10);
    const retryAfterLostAck = await relay.pendingDeliveries(10);
    expect(firstAttempt).toEqual(retryAfterLostAck);
    expect(firstAttempt).toHaveLength(1);
    await relay.markDelivered({
      deliveryId: result.safeProjection.deliveryId,
      expectedRowVersion: 1,
      authoritativeRowVersion: 2,
    });
    expect(await relay.pendingDeliveries(10)).toEqual([]);
  });

  it("keeps the durable cancellation fence unacknowledged while the local worker is active", async () => {
    const command = LocalMailboxOwnerCommandSchema.parse({
      commandVersion: "agng-local-mailbox-command-v1",
      commandId: "123e4567-e89b-42d3-a456-426614174080",
      jobId: claimedJob.jobId,
      commandKind: "cancel_local_job",
      commandSha256: "7".repeat(64),
      eventSequence: 1,
      expectedJobRowVersion: 1,
      requestSha256: "8".repeat(64),
      issuedAt: "2026-07-16T18:00:00.000Z",
      expiresAt: "2026-07-16T19:00:00.000Z",
    });
    const cancellation = {
      cloudJobId: claimedJob.jobId,
      memberTenantId: "123e4567-e89b-42d3-a456-426614174081",
      localRunId: "123e4567-e89b-42d3-a456-426614174082",
      queueJobId: "cloud-local-run-0001",
    };
    const prepareMailboxCancellation = vi.fn().mockResolvedValue(cancellation);
    const applyMailboxOwnerCommand = vi.fn().mockResolvedValue({
      outcome: "applied",
      safeReasonCode: "local_cancellation_fenced",
    });
    const requestCancellation = vi
      .fn()
      .mockResolvedValueOnce("already_running")
      .mockResolvedValueOnce("already_terminal");
    const relay = createProductionLocalRelay({
      store: {
        prepareMailboxCancellation,
        applyMailboxOwnerCommand,
      } as never,
      queue: {
        assertReady() {},
        requestCancellation,
      } as never,
      ingress: {} as never,
    });

    await expect(relay.applyMailboxOwnerCommand(command)).resolves.toEqual({
      disposition: "retry",
      safeReasonCode: "local_cancellation_waiting_for_terminal",
    });
    expect(applyMailboxOwnerCommand).not.toHaveBeenCalled();

    await expect(relay.applyMailboxOwnerCommand(command)).resolves.toEqual({
      disposition: "acknowledge",
      outcome: "applied",
      safeReasonCode: "local_cancellation_fenced",
    });
    expect(prepareMailboxCancellation).toHaveBeenCalledTimes(2);
    expect(requestCancellation).toHaveBeenCalledTimes(2);
    expect(applyMailboxOwnerCommand).toHaveBeenCalledOnce();
    expect(applyMailboxOwnerCommand).toHaveBeenCalledWith(command);
  });

  it("does not send a heartbeat when the production relay is unconfigured", async () => {
    const request = vi.fn();
    const config = parseCloudBridgeConfig({
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: "123e4567-e89b-42d3-a456-426614174000",
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174010",
    });
    await expect(
      runBridgeCycle({
        client: { request },
        relay: createUnconfiguredProductionRelay(),
        config: { ...config, deviceId: config.deviceId! },
        buildIdentity: "agng-test-build-0001",
      }),
    ).rejects.toThrow(/not configured/u);
    expect(request).not.toHaveBeenCalled();
  });
});
