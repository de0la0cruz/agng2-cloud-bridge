import { Queue } from "bullmq";

import {
  CORPUS_WORKER_HEARTBEAT_KEY,
  CORPUS_JOB_BACKOFF,
  QUEUE_NAMES,
  cloudMemberJobSchema,
  type CorpusJob,
} from "@agng/shared";

import {
  immutableClaimSha256,
  LocalRelayConflictError,
  type ExistingLocalQueueBoundary,
} from "./local-relay.js";

export const CLOUD_MEMBER_PROCESSING_CAPABILITY = "agng-cloud-member-processing-v1";

/**
 * Producer for the existing corpus BullMQ queue. It refuses to enqueue unless the authoritative
 * worker heartbeat explicitly advertises the matching cloud-member processor capability.
 */
export function createExistingCorpusQueueBoundary(input: {
  redisUrl: string;
  ownerTenantId: string;
}): ExistingLocalQueueBoundary & { assertCapability(): Promise<void>; close(): Promise<void> } {
  assertRedisUrl(input.redisUrl);
  const queue = new Queue<CorpusJob, unknown, CorpusJob["kind"]>(QUEUE_NAMES.corpus, {
    connection: { url: input.redisUrl, maxRetriesPerRequest: 1 },
  });
  let closed = false;
  return {
    assertReady() {
      if (closed) throw new LocalRelayConflictError("local_queue_closed");
    },
    async assertCapability() {
      if (closed) throw new LocalRelayConflictError("local_queue_closed");
      const client = await queue.client;
      if (!hasCloudMemberCapability(await client.get(CORPUS_WORKER_HEARTBEAT_KEY))) {
        throw new LocalRelayConflictError("cloud_member_worker_capability_missing");
      }
    },
    async enqueue(acceptance) {
      if (closed) throw new LocalRelayConflictError("local_queue_closed");
      const client = await queue.client;
      const heartbeat = await client.get(CORPUS_WORKER_HEARTBEAT_KEY);
      if (!hasCloudMemberCapability(heartbeat)) {
        throw new LocalRelayConflictError("cloud_member_worker_capability_missing");
      }
      const claim = acceptance.claim;
      const job = cloudMemberJobSchema.parse({
        kind: "process_cloud_member_job",
        ownerTenantId: input.ownerTenantId,
        tenantId: acceptance.memberTenantId,
        cloudJobMappingId: acceptance.mappingId,
        cloudJobId: claim.jobId,
        localRunId: acceptance.localRunId,
        idempotencyKey: acceptance.idempotencyKey,
        claimEnvelopeSha256: immutableClaimSha256(claim),
        requestKind: claim.requestKind,
        frozenProfile: claim.frozenProfile,
      });
      const queued = await queue.add(job.kind, job, {
        jobId: `cloud-${claim.jobId}`,
        attempts: 20,
        backoff: CORPUS_JOB_BACKOFF,
        removeOnComplete: { age: 7 * 24 * 60 * 60, count: 5_000 },
        removeOnFail: false,
      });
      if (!queued.id) throw new LocalRelayConflictError("local_queue_identity_missing");
      return { queueJobId: queued.id };
    },
    async requestCancellation({ queueJobId }) {
      if (closed) throw new LocalRelayConflictError("local_queue_closed");
      const job = await queue.getJob(queueJobId);
      if (!job) return "already_terminal";
      const state = await job.getState();
      if (state === "completed" || state === "failed") return "already_terminal";
      if (state === "active") return "already_running";
      await job.remove();
      return "cancelled";
    },
    async close() {
      if (closed) return;
      closed = true;
      await queue.close();
    },
  };
}

export function hasCloudMemberCapability(value: string | null): boolean {
  if (!value || value.length > 8_192) return false;
  try {
    const parsed = JSON.parse(value) as Record<string, unknown>;
    return parsed.cloudMemberProcessingVersion === CLOUD_MEMBER_PROCESSING_CAPABILITY;
  } catch {
    return false;
  }
}

function assertRedisUrl(value: string): void {
  const url = new URL(value);
  if (!["redis:", "rediss:"].includes(url.protocol)) {
    throw new TypeError("The local queue requires a redis or rediss URL.");
  }
}
