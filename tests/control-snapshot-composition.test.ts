import { describe, expect, it } from "vitest";

import type { ControlSnapshotProjection } from "@agng/cloud-contracts";

import { compileProcessingProfile } from "../src/postgres-relay-store.js";

type SnapshotProfile = ControlSnapshotProjection["processingProfiles"][number];

const profile = (allowedSourceModes: SnapshotProfile["allowedSourceModes"]): SnapshotProfile => ({
  id: "11111111-1111-4111-8111-111111111111",
  rowVersion: 3,
  updatedAt: "2026-07-16T21:00:00.000Z",
  familyId: "22222222-2222-4222-8222-222222222222",
  version: 1,
  state: "published",
  checksum: "1".repeat(64),
  displayName: "Bounded member profile",
  allowedSourceModes,
  allowedRequestKinds: ["chat", "monograph"],
  retrievalLimit: 8,
  outputCharacterLimit: 8_000,
  citationExcerptLimit: 640,
  providerTokenLimit: 4_000,
  providerBudgetMicrousd: 20_000,
  semanticProcessingAllowed: true,
  ontologyChecksum: "2".repeat(64),
  terminologyChecksum: "3".repeat(64),
  readingProtocolChecksum: "4".repeat(64),
  systemPromptChecksum: "5".repeat(64),
  modelPolicy: {
    policyVersion: "agng-model-policy-v1",
    id: "test-policy",
    checksum: "6".repeat(64),
    model: "gpt-test",
    inputMicrousdPerMillionTokens: 1_000,
    outputMicrousdPerMillionTokens: 2_000,
  },
  maxInputTokens: 2_000,
  maxOutputTokens: 2_000,
});

describe("signed control-snapshot profile composition", () => {
  it("preserves the combined source mode as both member-upload and published-corpus authority", () => {
    const compiled = compileProcessingProfile(profile(["published_corpus_and_member_uploads"]));

    expect(compiled.sourceScope).toBe("member_uploads_and_published_corpus");
    expect(compiled.ownerCorpusAllowed).toBe(true);
  });

  it("composes an explicit union of separate member and published modes", () => {
    const compiled = compileProcessingProfile(profile(["member_uploads", "published_corpus"]));

    expect(compiled.sourceScope).toBe("member_uploads_and_published_corpus");
    expect(compiled.allowedRequestKinds).toEqual(["chat", "artifact"]);
    expect(compiled.allowedArtifactKinds).toEqual(["monograph"]);
  });

  it("does not grant owner-corpus authority to a member-upload-only profile", () => {
    const compiled = compileProcessingProfile(profile(["member_uploads"]));

    expect(compiled.sourceScope).toBe("member_uploads_only");
    expect(compiled.ownerCorpusAllowed).toBe(false);
  });
});
