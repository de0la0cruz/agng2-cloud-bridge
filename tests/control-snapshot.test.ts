import { describe, expect, it } from "vitest";

import {
  shouldApplyControlResourceVersion,
  validateControlSnapshotAdvance,
} from "../src/postgres-relay-store";

const CHECKSUM_A = "a".repeat(64);
const CHECKSUM_B = "b".repeat(64);

describe("authoritative control snapshot replay fencing", () => {
  it("accepts a monotonic page and treats an exact restart replay as idempotent", () => {
    expect(
      validateControlSnapshotAdvance({
        currentCursor: "50",
        currentChecksum: CHECKSUM_A,
        currentGeneratedAt: "2026-07-16T20:00:00.000Z",
        incomingCursor: "51",
        incomingChecksum: CHECKSUM_B,
        incomingGeneratedAt: "2026-07-16T20:00:01.000Z",
      }),
    ).toBe("apply");
    expect(
      validateControlSnapshotAdvance({
        currentCursor: "51",
        currentChecksum: CHECKSUM_B,
        currentGeneratedAt: "2026-07-16T20:00:01.000Z",
        incomingCursor: "51",
        incomingChecksum: CHECKSUM_B,
        incomingGeneratedAt: "2026-07-16T20:00:01.000Z",
      }),
    ).toBe("replay");
  });

  it("rejects stale pages, equal-cursor tampering, and generated-at regression", () => {
    expect(() =>
      validateControlSnapshotAdvance({
        currentCursor: "51",
        currentChecksum: CHECKSUM_B,
        incomingCursor: "50",
        incomingChecksum: CHECKSUM_A,
        incomingGeneratedAt: "2026-07-16T20:00:00.000Z",
      }),
    ).toThrow("control_snapshot_cursor_regression");
    expect(() =>
      validateControlSnapshotAdvance({
        currentCursor: "51",
        currentChecksum: CHECKSUM_A,
        incomingCursor: "51",
        incomingChecksum: CHECKSUM_B,
        incomingGeneratedAt: "2026-07-16T20:00:01.000Z",
      }),
    ).toThrow("control_snapshot_cursor_checksum_conflict");
    expect(() =>
      validateControlSnapshotAdvance({
        currentCursor: "51",
        currentChecksum: CHECKSUM_A,
        currentGeneratedAt: "2026-07-16T20:00:02.000Z",
        incomingCursor: "52",
        incomingChecksum: CHECKSUM_B,
        incomingGeneratedAt: "2026-07-16T20:00:01.000Z",
      }),
    ).toThrow("control_snapshot_generated_at_regression");
  });

  it("keeps a durable tombstone final across later pages and restarts", () => {
    expect(shouldApplyControlResourceVersion(undefined, 1)).toBe(true);
    expect(shouldApplyControlResourceVersion(7, 6)).toBe(false);
    expect(shouldApplyControlResourceVersion(7, 7)).toBe(false);
    expect(shouldApplyControlResourceVersion(7, 99)).toBe(false);
  });
});
