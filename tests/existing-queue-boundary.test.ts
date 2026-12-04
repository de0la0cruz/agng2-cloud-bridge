import { describe, expect, it } from "vitest";

import {
  CLOUD_MEMBER_PROCESSING_CAPABILITY,
  hasCloudMemberCapability,
} from "../src/existing-queue-boundary.js";

describe("existing corpus queue capability gate", () => {
  it("fails closed unless the current worker heartbeat advertises the exact processor", () => {
    expect(hasCloudMemberCapability(null)).toBe(false);
    expect(hasCloudMemberCapability("not-json")).toBe(false);
    expect(
      hasCloudMemberCapability(JSON.stringify({ cloudMemberProcessingVersion: "wrong" })),
    ).toBe(false);
    expect(
      hasCloudMemberCapability(
        JSON.stringify({
          cloudMemberProcessingVersion: CLOUD_MEMBER_PROCESSING_CAPABILITY,
          heartbeatAt: "2026-07-16T19:00:00.000Z",
        }),
      ),
    ).toBe(true);
  });
});
