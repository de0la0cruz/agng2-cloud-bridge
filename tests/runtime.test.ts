import {
  ClaimedJobPayloadSchema,
  canonicalizeJson,
  controlSnapshotChecksum,
  ownerControlCommandChecksum,
  sha256Hex,
  type JsonValue,
  type OwnerControlCommand,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import { parseCloudBridgeConfig } from "../src/config.js";
import {
  createInMemoryCloudRelayForTests,
  type LocalDelivery,
  type LocalLeaseRenewal,
  type LocalProviderAuthorizationReleaseRequest,
  type LocalProviderAbortRequest,
  type LocalProviderStartRequest,
  type LocalProviderUncertaintyRequest,
} from "../src/local-relay.js";
import {
  assertOwnerActionResultIntegrity,
  runBridgeCycle,
  stableOperationId,
} from "../src/runtime.js";
import { BridgeRequestError, type SignedBridgeClient } from "../src/signed-client.js";

const deviceId = "123e4567-e89b-42d3-a456-426614174000";
const now = new Date("2026-07-16T18:00:00.000Z");

describe("outbound bridge runtime", () => {
  it("persists unique local acceptance before sending its typed evidence hashes", async () => {
    const claim = ClaimedJobPayloadSchema.parse({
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
        deviceId,
        leaseToken: "opaque-lease-token-with-at-least-thirty-two-bytes",
        attempt: 1,
        rowVersion: 1,
        leasedAt: now.toISOString(),
        expiresAt: "2026-07-16T18:03:00.000Z",
        heartbeatAt: now.toISOString(),
      },
    });
    const requests: Array<Record<string, unknown>> = [];
    const client: SignedBridgeClient = {
      async request(body) {
        requests.push(body);
        if (body.operation === "heartbeat")
          return {
            resultVersion: "agng-device-heartbeat-result-v1",
            deviceId,
            acceptedAt: now.toISOString(),
            nextHeartbeatSeconds: 60,
          } as never;
        if (body.operation === "claim_job")
          return {
            protocolVersion: "1.0.0",
            serverTime: now.toISOString(),
            claimedJob: claim,
            ownerCommands: [],
            deletionCommands: [],
          } as never;
        if (body.operation === "fetch_control_snapshot") return snapshotResult() as never;
        if (body.operation === "acknowledge_local_acceptance")
          return {
            resultVersion: "agng-job-advance-result-v1",
            operation: "acknowledge_local_acceptance",
            jobId: claim.jobId,
            state: "accepted_local",
            rowVersion: 2,
          } as never;
        return {
          resultVersion: "agng-device-mutation-result-v1",
          operationId: body.operationId,
          outcome: "applied",
          safeCode: "accepted",
          rowVersion: 2,
        } as never;
      },
    };
    const config = parseCloudBridgeConfig({
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: deviceId,
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174099",
    });
    const relay = createInMemoryCloudRelayForTests();
    expect(
      await runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-test-build-0001",
        now: () => now,
      }),
    ).toEqual({ hadWork: true });
    const acknowledgement = requests.find(
      (request) => request.operation === "acknowledge_local_acceptance",
    );
    expect(acknowledgement).toMatchObject({
      jobId: claim.jobId,
      acceptance: "accepted_local",
      localMappingKeySha256: expect.stringMatching(/^[a-f0-9]{64}$/u),
      acceptanceEvidenceSha256: expect.stringMatching(/^[a-f0-9]{64}$/u),
    });
    expect(relay.acceptedCount()).toBe(1);
    expect(typeof client.request).toBe("function");
  });

  it("persists the opaque digit cursor across 50-plus-event snapshot pages without skipping", async () => {
    const cursors: Array<string | undefined> = [];
    let snapshotPage = 0;
    const client: SignedBridgeClient = {
      async request(body) {
        if (body.operation === "heartbeat")
          return {
            resultVersion: "agng-device-heartbeat-result-v1",
            deviceId,
            acceptedAt: now.toISOString(),
            nextHeartbeatSeconds: 60,
          } as never;
        if (body.operation === "fetch_control_snapshot") {
          cursors.push(body.cursor);
          const nextCursor = snapshotPage++ === 0 ? "50" : "51";
          return snapshotResult(nextCursor) as never;
        }
        if (body.operation === "claim_job")
          return {
            protocolVersion: "1.0.0",
            serverTime: now.toISOString(),
            claimedJob: null,
            ownerCommands: [],
            deletionCommands: [],
          } as never;
        throw new Error(`Unexpected operation ${body.operation}`);
      },
    };
    const config = parseCloudBridgeConfig({
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: deviceId,
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174099",
    });
    const relay = createInMemoryCloudRelayForTests();
    for (let page = 0; page < 3; page += 1) {
      await runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-test-build-0001",
        now: () => now,
      });
    }
    expect(cursors).toEqual([undefined, "50", "51"]);
  });

  it("reuses the exact acceptance operation and body after a lost response", async () => {
    const claim = sampleClaim();
    const acceptanceBodies: Array<Record<string, unknown>> = [];
    const client: SignedBridgeClient = {
      async request(body) {
        if (body.operation === "heartbeat")
          return {
            resultVersion: "agng-device-heartbeat-result-v1",
            deviceId,
            acceptedAt: now.toISOString(),
            nextHeartbeatSeconds: 60,
          } as never;
        if (body.operation === "fetch_control_snapshot") return snapshotResult() as never;
        if (body.operation === "claim_job")
          return {
            protocolVersion: "1.0.0",
            serverTime: now.toISOString(),
            claimedJob: claim,
            ownerCommands: [],
            deletionCommands: [],
          } as never;
        if (body.operation === "acknowledge_local_acceptance") {
          acceptanceBodies.push(body);
          if (acceptanceBodies.length === 1) {
            throw new BridgeRequestError(503, "lost_acceptance_response");
          }
          return {
            resultVersion: "agng-job-advance-result-v1",
            operation: "acknowledge_local_acceptance",
            jobId: claim.jobId,
            state: "accepted_local",
            rowVersion: 2,
          } as never;
        }
        throw new Error(`Unexpected operation ${body.operation}`);
      },
    };
    const config = parseCloudBridgeConfig({
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: deviceId,
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174099",
    });
    const relay = createInMemoryCloudRelayForTests();
    await expect(
      runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-test-build-0001",
        now: () => now,
      }),
    ).rejects.toMatchObject({ safeCode: "lost_acceptance_response" });
    await expect(
      runBridgeCycle({
        client,
        relay,
        config: { ...config, deviceId },
        buildIdentity: "agng-test-build-0001",
        now: () => now,
      }),
    ).resolves.toEqual({ hadWork: true });
    expect(acceptanceBodies).toHaveLength(2);
    expect(acceptanceBodies[1]).toEqual(acceptanceBodies[0]);
    expect(acceptanceBodies[0]?.operationId).toBe(
      stableOperationId(`accept:${deviceId}:${claim.jobId}`),
    );
  });

  it("reuses the exact active-lease renewal operation and body after a lost response", async () => {
    const lease: LocalLeaseRenewal = {
      cloudJobId: "123e4567-e89b-42d3-a456-426614174030",
      leaseTokenSha256: "7".repeat(64),
      rowVersion: 9,
      expiresAt: new Date("2026-07-16T18:00:20.000Z"),
    };
    let persisted = false;
    const renewalBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingLeaseRenewals() {
        return persisted ? [] : [lease];
      },
      async persistAuthoritativeJobState() {
        persisted = true;
      },
    };
    const client = noClaimClient(async (body) => {
      renewalBodies.push(body);
      if (renewalBodies.length === 1) {
        throw new BridgeRequestError(503, "lost_lease_renewal_response");
      }
      return {
        resultVersion: "agng-lease-renewal-result-v1",
        deviceId,
        jobId: lease.cloudJobId,
        leaseTokenSha256: lease.leaseTokenSha256,
        rowVersion: 10,
        expiresAt: "2026-07-16T18:03:00.000Z",
      };
    });

    await expect(runCycle(client, relay)).rejects.toMatchObject({
      safeCode: "lost_lease_renewal_response",
    });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(renewalBodies).toHaveLength(2);
    expect(renewalBodies[1]).toEqual(renewalBodies[0]);
    expect(renewalBodies[0]?.operationId).toBe(
      stableOperationId(`renew:${deviceId}:${lease.cloudJobId}:${lease.rowVersion}`),
    );
  });

  it("reuses the exact progress outbox operation and body after a lost response", async () => {
    const delivery: LocalDelivery = {
      deliveryId: "123e4567-e89b-42d3-a456-426614174040",
      cloudJobId: "123e4567-e89b-42d3-a456-426614174041",
      kind: "progress",
      payloadSha256: "8".repeat(64),
      safeProjection: {
        protocolVersion: "1.0.0",
        jobId: "123e4567-e89b-42d3-a456-426614174041",
        sequence: 4,
        state: "running_local",
        occurredAt: now.toISOString(),
        safeCode: "local_processing_started",
        safeMessage: "The isolated local processing service started.",
        progressPercent: 70,
        retryable: false,
      },
      leaseTokenSha256: "9".repeat(64),
      expectedRowVersion: 12,
      eventSequence: 4,
    };
    let delivered = false;
    const progressBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingDeliveries() {
        return delivered ? [] : [delivery];
      },
      async markDelivered() {
        delivered = true;
      },
    };
    const client = noClaimClient(async (body) => {
      progressBodies.push(body);
      if (progressBodies.length === 1) {
        throw new BridgeRequestError(503, "lost_progress_response");
      }
      return {
        resultVersion: "agng-job-advance-result-v1",
        operation: "append_progress",
        jobId: delivery.cloudJobId,
        state: "running_local",
        rowVersion: 13,
      };
    }, "append_progress");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(progressBodies).toHaveLength(2);
    expect(progressBodies[1]).toEqual(progressBodies[0]);
    expect(progressBodies[0]?.operationId).toBe(delivery.deliveryId);
  });

  it("reuses the exact result outbox operation and body after a lost response", async () => {
    const renderedText = "Bounded text";
    const safeProjection = {
      projectionVersion: "agng-result-v1" as const,
      deliveryId: "123e4567-e89b-42d3-a456-426614174050",
      jobId: "123e4567-e89b-42d3-a456-426614174051",
      resultKind: "source_bounded_answer" as const,
      displayName: "Bounded answer",
      renderedText,
      resultSha256: sha256Hex(new TextEncoder().encode(renderedText)),
      resultBytes: new TextEncoder().encode(renderedText).byteLength,
      citations: [],
      provenance: {
        processingProfileId: "123e4567-e89b-42d3-a456-426614174052",
        processingProfileVersion: 1,
        processingProfileChecksum: "b".repeat(64),
        sourceCount: 1,
      },
      completedAt: "2026-07-16T18:02:00.000Z",
    };
    const delivery: LocalDelivery = {
      deliveryId: safeProjection.deliveryId,
      cloudJobId: safeProjection.jobId,
      kind: "result",
      payloadSha256: sha256Hex(canonicalizeJson(safeProjection)),
      safeProjection,
      leaseTokenSha256: "c".repeat(64),
      expectedRowVersion: 14,
      resultSha256: safeProjection.resultSha256,
      provenanceSha256: "d".repeat(64),
      resultBytes: safeProjection.resultBytes,
      acceptanceEvidenceSha256: "e".repeat(64),
      deliveryEvidenceSha256: "f".repeat(64),
      safeProjectionSha256: sha256Hex(canonicalizeJson(safeProjection)),
    };
    let delivered = false;
    const resultBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingDeliveries() {
        return delivered ? [] : [delivery];
      },
      async markDelivered() {
        delivered = true;
      },
    };
    const client = noClaimClient(async (body) => {
      resultBodies.push(body);
      if (resultBodies.length === 1) {
        throw new BridgeRequestError(503, "lost_result_response");
      }
      return {
        resultVersion: "agng-job-delivery-result-v1",
        jobId: delivery.cloudJobId,
        artifactId: "123e4567-e89b-42d3-a456-426614174053",
        rowVersion: 15,
        created: true,
      };
    }, "deliver_result");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(resultBodies).toHaveLength(2);
    expect(resultBodies[1]).toEqual(resultBodies[0]);
    expect(resultBodies[0]?.operationId).toBe(delivery.deliveryId);
  });

  it("reuses the deletion identity and exact acknowledgement body after a lost response", async () => {
    const deletion = {
      commandVersion: "agng-local-deletion-command-v1" as const,
      protocolVersion: "1.0.0" as const,
      operation: "delete_local_member_data" as const,
      deletionId: "123e4567-e89b-42d3-a456-426614174060",
      internalMemberId: "123e4567-e89b-42d3-a456-426614174061",
      idempotencyKey: "delete-member-lost-response-0001",
      eventSequence: 1,
      commandSha256: "6".repeat(64),
      requestedAt: "2026-07-16T17:59:00.000Z",
      expiresAt: "2026-07-16T19:00:00.000Z",
    };
    const acknowledgementBodies: Array<Record<string, unknown>> = [];
    const client: SignedBridgeClient = {
      async request(body) {
        if (body.operation === "heartbeat") return heartbeatResult() as never;
        if (body.operation === "fetch_control_snapshot") return snapshotResult() as never;
        if (body.operation === "claim_job")
          return {
            protocolVersion: "1.0.0",
            serverTime: now.toISOString(),
            claimedJob: null,
            ownerCommands: [],
            deletionCommands: [deletion],
          } as never;
        if (body.operation === "acknowledge_deletion") {
          acknowledgementBodies.push(body);
          if (acknowledgementBodies.length === 1) {
            throw new BridgeRequestError(503, "lost_deletion_response");
          }
          return {
            resultVersion: "agng-device-mutation-result-v1",
            operationId: body.operationId,
            outcome: "applied",
            safeCode: "deletion_acknowledged",
          } as never;
        }
        throw new Error(`Unexpected operation ${body.operation}`);
      },
    };
    const relay = createInMemoryCloudRelayForTests();

    await expect(runCycle(client, relay)).rejects.toMatchObject({
      safeCode: "lost_deletion_response",
    });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(acknowledgementBodies).toHaveLength(2);
    expect(acknowledgementBodies[1]).toEqual(acknowledgementBodies[0]);
    expect(acknowledgementBodies[0]?.operationId).toBe(deletion.deletionId);
  });

  it("withholds an active-job cancellation acknowledgement then retries its exact lost terminal acknowledgement", async () => {
    const command = {
      commandVersion: "agng-local-mailbox-command-v1" as const,
      commandId: "123e4567-e89b-42d3-a456-426614174062",
      jobId: "123e4567-e89b-42d3-a456-426614174063",
      commandKind: "cancel_local_job" as const,
      commandSha256: "7".repeat(64),
      eventSequence: 1,
      expectedJobRowVersion: 4,
      requestSha256: "8".repeat(64),
      issuedAt: "2026-07-16T17:59:00.000Z",
      expiresAt: "2026-07-16T19:00:00.000Z",
    };
    const acknowledgementBodies: Array<Record<string, unknown>> = [];
    const client: SignedBridgeClient = {
      async request(body) {
        if (body.operation === "heartbeat") return heartbeatResult() as never;
        if (body.operation === "fetch_control_snapshot") return snapshotResult() as never;
        if (body.operation === "claim_job")
          return {
            protocolVersion: "1.0.0",
            serverTime: now.toISOString(),
            claimedJob: null,
            ownerCommands: [command],
            deletionCommands: [],
          } as never;
        if (body.operation === "acknowledge_owner_command") {
          acknowledgementBodies.push(body);
          if (acknowledgementBodies.length === 1) {
            throw new BridgeRequestError(503, "lost_cancellation_acknowledgement");
          }
          return {
            resultVersion: "agng-device-mutation-result-v1",
            operationId: body.operationId,
            outcome: "applied",
            safeCode: "local_command_acknowledged",
          } as never;
        }
        throw new Error(`Unexpected operation ${body.operation}`);
      },
    };
    const baseRelay = createInMemoryCloudRelayForTests();
    const terminalResolution = {
      disposition: "acknowledge" as const,
      outcome: "applied" as const,
      safeReasonCode: "local_cancellation_fenced",
    };
    const applyMailboxOwnerCommand = vi
      .fn()
      .mockResolvedValueOnce({
        disposition: "retry",
        safeReasonCode: "local_cancellation_waiting_for_terminal",
      })
      .mockResolvedValue(terminalResolution);
    const relay = { ...baseRelay, applyMailboxOwnerCommand };

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(acknowledgementBodies).toHaveLength(0);
    await expect(runCycle(client, relay)).rejects.toMatchObject({
      safeCode: "lost_cancellation_acknowledgement",
    });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(applyMailboxOwnerCommand).toHaveBeenCalledTimes(3);
    expect(acknowledgementBodies).toHaveLength(2);
    expect(acknowledgementBodies[1]).toEqual(acknowledgementBodies[0]);
    expect(acknowledgementBodies[0]).toMatchObject({
      operationId: command.commandId,
      commandId: command.commandId,
      commandSha256: command.commandSha256,
      outcome: "applied",
      safeReasonCode: "local_cancellation_fenced",
    });
  });

  it("retries one exact cloud provider-start fence after a lost response", async () => {
    const startRequest: LocalProviderStartRequest = {
      localAuthorizationId: "123e4567-e89b-42d3-a456-426614174070",
      cloudJobId: "123e4567-e89b-42d3-a456-426614174071",
      idempotencyKey: "provider-start-123e4567-e89b-42d3-a456-426614174070",
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 22,
      authorizedJobRowVersion: 22,
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174072",
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
    };
    let stored = false;
    const startBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingProviderStarts() {
        return stored ? [] : [startRequest];
      },
      async markProviderStartAuthorized() {
        stored = true;
      },
    };
    const client = noClaimClient(async (body) => {
      startBodies.push(body);
      if (startBodies.length === 1) {
        throw new BridgeRequestError(503, "lost_provider_start_response");
      }
      return {
        startVersion: "agng-provider-execution-start-v1",
        authorizationId: startRequest.providerAuthorizationId,
        jobId: startRequest.cloudJobId,
        outcome: "idempotent",
        providerRequestSha256: startRequest.providerRequestSha256,
        startedAt: "2026-07-16T18:00:30.000Z",
      };
    }, "begin_provider_execution");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(startBodies).toHaveLength(2);
    expect(startBodies[1]).toEqual(startBodies[0]);
    expect(startBodies[0]?.operationId).toBe(
      stableOperationId(`provider-start:${startRequest.localAuthorizationId}`),
    );
  });

  it("retries only the exact incident report after a lost post-start uncertainty response", async () => {
    const request: LocalProviderUncertaintyRequest = {
      localAuthorizationId: "123e4567-e89b-42d3-a456-426614174076",
      cloudJobId: "123e4567-e89b-42d3-a456-426614174077",
      idempotencyKey: "provider-uncertainty-123e4567-e89b-42d3-a456-426614174076",
      leaseTokenSha256: "1".repeat(64),
      expectedRowVersion: 25,
      authorizedJobRowVersion: 22,
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174078",
      providerAuthorizationSha256: "2".repeat(64),
      providerRequestSha256: "3".repeat(64),
      uncertaintyReason: "provider_response_lost_after_start",
      uncertaintyEvidenceSha256: "4".repeat(64),
    };
    let stored = false;
    const bodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingProviderUncertainties() {
        return stored ? [] : [request];
      },
      async markProviderUncertaintyRecorded() {
        stored = true;
      },
    };
    const client = noClaimClient(async (body) => {
      bodies.push(body);
      if (bodies.length === 1) {
        throw new BridgeRequestError(503, "lost_provider_uncertainty_response");
      }
      return {
        uncertaintyVersion: "agng-provider-execution-uncertainty-v1",
        authorizationId: request.providerAuthorizationId,
        jobId: request.cloudJobId,
        incidentId: String(body.operationId),
        jobRowVersion: 26,
        outcome: "idempotent",
        uncertaintyReason: request.uncertaintyReason,
        uncertaintyEvidenceSha256: request.uncertaintyEvidenceSha256,
        providerSpendPaused: true,
        recordedAt: "2026-07-16T18:00:45.000Z",
      };
    }, "report_provider_execution_uncertain");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(bodies).toHaveLength(2);
    expect(bodies[1]).toEqual(bodies[0]);
    expect(bodies[0]).toMatchObject({
      operation: "report_provider_execution_uncertain",
      operationId: stableOperationId(`provider-uncertainty:${request.localAuthorizationId}`),
      uncertaintyReason: request.uncertaintyReason,
      uncertaintyEvidenceSha256: request.uncertaintyEvidenceSha256,
    });
    expect(bodies.some((body) => body.operation === "begin_provider_execution")).toBe(false);
  });

  it("reconciles an offline-past-expiry start before releasing the proven-unused authorization", async () => {
    const startRequest: LocalProviderStartRequest = {
      localAuthorizationId: "123e4567-e89b-42d3-a456-426614174073",
      cloudJobId: "123e4567-e89b-42d3-a456-426614174074",
      idempotencyKey: "provider-start-123e4567-e89b-42d3-a456-426614174073",
      leaseTokenSha256: "a".repeat(64),
      expectedRowVersion: 31,
      authorizedJobRowVersion: 31,
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174075",
      providerAuthorizationSha256: "b".repeat(64),
      providerRequestSha256: "c".repeat(64),
    };
    const releaseRequest: LocalProviderAuthorizationReleaseRequest = {
      ...startRequest,
      idempotencyKey: "provider-release-123e4567-e89b-42d3-a456-426614174073",
      releaseEvidenceSha256: "d".repeat(64),
    };
    let resolvedUnused = false;
    let released = false;
    const startBodies: Array<Record<string, unknown>> = [];
    const releaseBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingProviderStarts() {
        return resolvedUnused ? [] : [startRequest];
      },
      async markProviderStartExpiredUnused() {
        resolvedUnused = true;
      },
      async pendingProviderAuthorizationReleases() {
        return resolvedUnused && !released ? [releaseRequest] : [];
      },
      async markProviderAuthorizationReleased() {
        released = true;
      },
    };
    const client: SignedBridgeClient = noClaimClient(
      async (body) => {
        if (body.operation === "begin_provider_execution") {
          startBodies.push(body);
          if (startBodies.length === 1) {
            throw new BridgeRequestError(503, "offline_past_provider_start_expiry");
          }
          return {
            startVersion: "agng-provider-execution-start-resolution-v1",
            authorizationId: startRequest.providerAuthorizationId,
            jobId: startRequest.cloudJobId,
            providerRequestSha256: startRequest.providerRequestSha256,
            outcome: "expired_unused",
            resolvedAt: "2026-07-16T18:02:30.000Z",
          };
        }
        releaseBodies.push(body);
        return {
          releaseVersion: "agng-provider-authorization-release-v1",
          authorizationId: releaseRequest.providerAuthorizationId,
          jobId: releaseRequest.cloudJobId,
          outcome: "released",
          releaseReason: "expired_unused",
          releaseEvidenceSha256: releaseRequest.releaseEvidenceSha256,
          releasedAt: "2026-07-16T18:02:31.000Z",
        };
      },
      ["begin_provider_execution", "release_provider_authorization"],
    );

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    expect(releaseBodies).toHaveLength(0);
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(startBodies).toHaveLength(2);
    expect(startBodies[1]).toEqual(startBodies[0]);
    expect(releaseBodies).toHaveLength(1);
    expect(resolvedUnused).toBe(true);
    expect(released).toBe(true);
  });

  it("requires and retries exact unused-release proof before reauthorization", async () => {
    const releaseRequest: LocalProviderAuthorizationReleaseRequest = {
      localAuthorizationId: "123e4567-e89b-42d3-a456-426614174080",
      cloudJobId: "123e4567-e89b-42d3-a456-426614174081",
      idempotencyKey: "provider-release-123e4567-e89b-42d3-a456-426614174080",
      leaseTokenSha256: "4".repeat(64),
      expectedRowVersion: 23,
      authorizedJobRowVersion: 23,
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174082",
      providerAuthorizationSha256: "5".repeat(64),
      releaseEvidenceSha256: "6".repeat(64),
    };
    let stored = false;
    const releaseBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingProviderAuthorizationReleases() {
        return stored ? [] : [releaseRequest];
      },
      async markProviderAuthorizationReleased() {
        stored = true;
      },
    };
    const client = noClaimClient(async (body) => {
      releaseBodies.push(body);
      if (releaseBodies.length === 1) {
        throw new BridgeRequestError(503, "lost_provider_release_response");
      }
      return {
        releaseVersion: "agng-provider-authorization-release-v1",
        authorizationId: releaseRequest.providerAuthorizationId,
        jobId: releaseRequest.cloudJobId,
        outcome: "idempotent",
        releaseReason: "expired_unused",
        releaseEvidenceSha256: releaseRequest.releaseEvidenceSha256,
        releasedAt: "2026-07-16T18:02:30.000Z",
      };
    }, "release_provider_authorization");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(releaseBodies).toHaveLength(2);
    expect(releaseBodies[1]).toEqual(releaseBodies[0]);
    expect(releaseBodies[0]).toMatchObject({
      operationId: stableOperationId(`provider-release:${releaseRequest.localAuthorizationId}`),
      releaseReason: "expired_unused",
      releaseEvidenceSha256: releaseRequest.releaseEvidenceSha256,
    });
  });

  it("retries the exact pre-call abort until the durable cloud receipt is stored", async () => {
    const abortRequest: LocalProviderAbortRequest = {
      localAuthorizationId: "123e4567-e89b-42d3-a456-426614174090",
      cloudJobId: "123e4567-e89b-42d3-a456-426614174091",
      idempotencyKey: "provider-abort-123e4567-e89b-42d3-a456-426614174090",
      leaseTokenSha256: "7".repeat(64),
      expectedRowVersion: 44,
      authorizedJobRowVersion: 44,
      providerAuthorizationId: "123e4567-e89b-42d3-a456-426614174092",
      providerAuthorizationSha256: "8".repeat(64),
      providerRequestSha256: "9".repeat(64),
      abortEvidenceSha256: "a".repeat(64),
    };
    let stored = false;
    const abortBodies: Array<Record<string, unknown>> = [];
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingProviderAborts() {
        return stored ? [] : [abortRequest];
      },
      async markProviderAborted() {
        stored = true;
      },
    };
    const client = noClaimClient(async (body) => {
      abortBodies.push(body);
      if (abortBodies.length === 1) {
        throw new BridgeRequestError(503, "lost_provider_abort_response");
      }
      return {
        abortVersion: "agng-provider-execution-abort-v1",
        authorizationId: abortRequest.providerAuthorizationId,
        jobId: abortRequest.cloudJobId,
        outcome: "idempotent",
        abortReason: "aborted_before_provider_call",
        abortEvidenceSha256: abortRequest.abortEvidenceSha256,
        abortedAt: "2026-07-16T18:03:00.000Z",
      };
    }, "abort_provider_execution_before_call");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: false });
    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(abortBodies).toHaveLength(2);
    expect(abortBodies[1]).toEqual(abortBodies[0]);
    expect(abortBodies[0]).toMatchObject({
      operationId: stableOperationId(`provider-abort:${abortRequest.localAuthorizationId}`),
      abortReason: "aborted_before_provider_call",
      abortEvidenceSha256: abortRequest.abortEvidenceSha256,
    });
  });

  it("durably stores a strict finalized owner export before acknowledging the local command", async () => {
    const commandId = "123e4567-e89b-42d3-a456-426614174030";
    const memberId = "123e4567-e89b-42d3-a456-426614174031";
    const exportId = "123e4567-e89b-42d3-a456-426614174032";
    const commandDraft = {
      commandVersion: "agng-owner-command-v1" as const,
      commandId,
      commandKind: "export_member_data" as const,
      idempotencyKey: "owner-export-runtime-0001",
      commandSha256: "0".repeat(64),
      actorEvidenceSha256: "1".repeat(64),
      expectedBeforeSha256: "2".repeat(64),
      intendedAfterSha256: "3".repeat(64),
      reasonCode: "owner_requested_export",
      issuedAt: now.toISOString(),
      memberId,
      expectedRowVersion: 2,
      exportFormat: "agng-member-export-v1" as const,
    };
    const command = {
      ...commandDraft,
      commandSha256: ownerControlCommandChecksum(commandDraft),
    } satisfies Extract<OwnerControlCommand, { commandKind: "export_member_data" }>;
    const canonicalDocument = canonicalizeJson({
      exportVersion: "agng-member-export-v1",
      exportId,
      internalMemberId: memberId,
      generatedAt: now.toISOString(),
      profile: {
        displayName: "Member",
        locale: "en-US",
        timezone: "UTC",
        accessibilityPreferences: {},
      },
      settings: {
        conversationProjectionEnabled: false,
        memoryEnabled: false,
        defaultRetentionDays: 30,
        preferences: {},
      },
      policyAcceptance: {
        privacyVersionAccepted: "privacy-v1",
        termsVersionAccepted: "terms-v1",
        acceptedAt: now.toISOString(),
      },
      uploads: [],
      jobs: [],
      artifacts: [],
      namedMemory: [],
      deletionState: [],
      safeAuditHistory: [],
      localItemsDisclosure:
        "Canonical local-only request, source, and result bodies are unavailable while the owner station is offline.",
    });
    const retrieval = {
      resultVersion: "agng-owner-member-export-retrieval-v1" as const,
      commandId,
      exportId,
      internalMemberId: memberId,
      state: "finalized" as const,
      canonicalDocument,
      documentSha256: sha256Hex(canonicalDocument),
      documentBytes: Buffer.byteLength(canonicalDocument, "utf8"),
      recordCount: 4,
      rowVersion: 3,
      finalizedAt: "2026-07-16T18:01:00.000Z",
      retentionExpiresAt: "2026-07-23T18:01:00.000Z",
    };
    const events: string[] = [];
    let acknowledged = false;
    const baseRelay = createInMemoryCloudRelayForTests();
    const relay = {
      ...baseRelay,
      async pendingOwnerControlCommands() {
        return acknowledged ? [] : [command];
      },
      async persistOwnerMemberExport(input: {
        command: typeof command;
        retrieval: typeof retrieval;
      }) {
        expect(input).toEqual({ command, retrieval });
        events.push("persist");
        return { duplicate: false, localRelativePath: `owner-exports/${exportId}.json` };
      },
      async markOwnerControlCommand(input: {
        commandId: string;
        outcome: "applied" | "idempotent" | "rejected";
        safeCode: string;
        rowVersion?: number;
      }) {
        expect(events).toEqual(["persist"]);
        expect(input).toEqual({
          commandId,
          outcome: "applied",
          safeCode: "owner_export_retrieved",
          rowVersion: retrieval.rowVersion,
        });
        events.push("acknowledge");
        acknowledged = true;
      },
    };
    const client = noClaimClient((body) => {
      expect(body).toMatchObject({
        operationId: commandId,
        idempotencyKey: command.idempotencyKey,
        command,
      });
      return retrieval;
    }, "execute_owner_command");

    await expect(runCycle(client, relay)).resolves.toEqual({ hadWork: true });
    expect(events).toEqual(["persist", "acknowledge"]);
  });

  it("verifies a strict bounded owner action receipt before local persistence", () => {
    const body = {
      resultVersion: "agng-owner-action-result-v1" as const,
      commandId: "123e4567-e89b-42d3-a456-426614174030",
      completedAt: now.toISOString(),
      actionKind: "inspect_bounded_audit" as const,
      targetKind: "job" as const,
      targetId: "123e4567-e89b-42d3-a456-426614174031",
      targetRowVersion: 4,
      safeFields: [{ name: "status" as const, value: "completed" }],
    };
    const receipt = {
      ...body,
      resultSha256: sha256Hex(canonicalizeJson(body)),
    };
    expect(() =>
      assertOwnerActionResultIntegrity(body.commandId, "inspect_bounded_audit", receipt),
    ).not.toThrow();
    expect(() =>
      assertOwnerActionResultIntegrity(body.commandId, "inspect_bounded_audit", {
        ...receipt,
        resultSha256: "0".repeat(64),
      }),
    ).toThrow("owner_action_result_checksum_conflict");
  });
});

function bridgeConfig() {
  const config = parseCloudBridgeConfig({
    CLOUD_BRIDGE_ENABLED: "true",
    CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
    CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
    CLOUD_BRIDGE_DEVICE_ID: deviceId,
    CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174099",
  });
  return { ...config, deviceId };
}

function runCycle(
  client: SignedBridgeClient,
  relay: ReturnType<typeof createInMemoryCloudRelayForTests>,
) {
  return runBridgeCycle({
    client,
    relay,
    config: bridgeConfig(),
    buildIdentity: "agng-test-build-0001",
    now: () => now,
  });
}

function heartbeatResult() {
  return {
    resultVersion: "agng-device-heartbeat-result-v1" as const,
    deviceId,
    acceptedAt: now.toISOString(),
    nextHeartbeatSeconds: 60,
  };
}

function snapshotResult(nextCursor = "0") {
  const body = {
    snapshotVersion: "agng-control-snapshot-v1" as const,
    generatedAt: now.toISOString(),
    nextCursor,
    globalControls: snapshotGlobalControls(),
    quotaProfiles: [],
    members: [],
    uploads: [],
    jobs: [],
    devices: [],
    processingProfiles: [],
    sourceReleases: [],
    deletions: [],
    outbox: [],
    tombstones: [],
  };
  return { ...body, snapshotChecksum: controlSnapshotChecksum(body) };
}

function snapshotGlobalControls() {
  return {
    rowVersion: 1,
    intakeState: "paused" as const,
    providerSpendPaused: true,
    safetyState: "intake_paused" as const,
    usageAllocationUnits: 0,
    usageConsumedUnits: 0,
    updatedAt: now.toISOString(),
  };
}

function noClaimClient(
  mutation: (body: Record<string, unknown>) => Promise<JsonValue> | JsonValue,
  operation: string | readonly string[] = "renew_lease",
): SignedBridgeClient {
  return {
    async request(body) {
      if (body.operation === "heartbeat") return heartbeatResult() as never;
      if (body.operation === "fetch_control_snapshot") return snapshotResult() as never;
      if (
        (typeof operation === "string" && body.operation === operation) ||
        (Array.isArray(operation) && operation.includes(body.operation))
      ) {
        return (await mutation(body)) as never;
      }
      if (body.operation === "claim_job")
        return {
          protocolVersion: "1.0.0",
          serverTime: now.toISOString(),
          claimedJob: null,
          ownerCommands: [],
          deletionCommands: [],
        } as never;
      throw new Error(`Unexpected operation ${body.operation}`);
    },
  };
}

function sampleClaim() {
  return ClaimedJobPayloadSchema.parse({
    protocolVersion: "1.0.0",
    jobId: "123e4567-e89b-42d3-a456-426614174020",
    internalMemberId: "123e4567-e89b-42d3-a456-426614174021",
    idempotencyKey: "member-job-request-lost-response-0001",
    canonicalRequestSha256: "a".repeat(64),
    claimEnvelopeSha256: "d".repeat(64),
    requestKind: "source_bounded_question",
    sourceScope: "member_uploads",
    frozenProfile: {
      profileId: "123e4567-e89b-42d3-a456-426614174022",
      profileVersion: 1,
      profileChecksum: "b".repeat(64),
    },
    selectedPublicSourceAliases: [],
    uploads: [
      {
        uploadId: "123e4567-e89b-42d3-a456-426614174023",
        objectId: "123e4567-e89b-42d3-a456-426614174023",
        opaqueObjectKey: "member/opaque-lost-response-source.txt",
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
      jobId: "123e4567-e89b-42d3-a456-426614174020",
      deviceId,
      leaseToken: "opaque-lease-token-lost-response-at-least-thirty-two-bytes",
      attempt: 1,
      rowVersion: 1,
      leasedAt: now.toISOString(),
      expiresAt: "2026-07-16T18:03:00.000Z",
      heartbeatAt: now.toISOString(),
    },
  });
}
