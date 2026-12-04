import { generateKeyPairSync, verify } from "node:crypto";

import {
  BridgeCanonicalRequestSchema,
  canonicalBridgeSigningPayload,
  sha256Hex,
  type BridgeOperationEnvelope,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import { parseCloudBridgeConfig } from "../src/config.js";
import {
  BRIDGE_OWNER_EXPORT_RESPONSE_MAX_BYTES,
  BRIDGE_STANDARD_RESPONSE_MAX_BYTES,
  createSignedBridgeClient,
} from "../src/signed-client.js";

describe("signed outbound bridge client", () => {
  it("signs method, path, exact body hash, time, nonce, device, and protocol", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const fetchImplementation = vi.fn<typeof fetch>(async (_url, init) => {
      const headers = new Headers(init?.headers);
      const body = new Uint8Array(init?.body as ArrayBuffer);
      const request = BridgeCanonicalRequestSchema.parse({
        protocolVersion: headers.get("x-agng-protocol-version"),
        keyVersion: Number(headers.get("x-agng-key-version")),
        method: init?.method,
        canonicalPath: "/bridge/v1/heartbeat",
        canonicalQuery: [],
        bodySha256: headers.get("x-agng-body-sha256"),
        timestamp: headers.get("x-agng-timestamp"),
        nonce: headers.get("x-agng-nonce"),
        deviceId: headers.get("x-agng-device-id"),
      });
      expect(request.bodySha256).toBe(sha256Hex(body));
      expect(
        verify(
          null,
          canonicalBridgeSigningPayload(request),
          publicKey,
          Buffer.from(headers.get("x-agng-signature") ?? "", "base64url"),
        ),
      ).toBe(true);
      return Response.json({ accepted: true }, { headers: { "x-agng-protocol-version": "1.0.0" } });
    });
    const config = parseCloudBridgeConfig({
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: "123e4567-e89b-42d3-a456-426614174000",
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174010",
    });
    const client = createSignedBridgeClient({
      config: {
        ...config,
        endpoint: config.endpoint!,
        deviceId: config.deviceId!,
      },
      privateKey,
      fetchImplementation,
      now: () => new Date("2026-07-16T12:00:00.000Z"),
      nonce: () => "AAAAAAAAAAAAAAAAAAAAAA",
    });

    await expect(
      client.request({
        protocolVersion: "1.0.0",
        operation: "heartbeat",
        deviceId: "123e4567-e89b-42d3-a456-426614174000",
        operationId: "123e4567-e89b-42d3-a456-426614174002",
        idempotencyKey: "heartbeat-integration-0001",
        buildIdentity: "agng-test-build-0001",
        availability: "online",
        capacity: "available",
        queueSummary: { queued: 0, leased: 0, running: 0, deliveryPending: 0 },
        heartbeatAt: "2026-07-16T12:00:00.000Z",
      }),
    ).resolves.toEqual({ accepted: true });
    expect(fetchImplementation).toHaveBeenCalledOnce();
  });

  it("refuses an unknown operation before a network request", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const fetchImplementation = vi.fn<typeof fetch>();
    const config = parseCloudBridgeConfig({
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: "123e4567-e89b-42d3-a456-426614174000",
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174010",
    });
    const client = createSignedBridgeClient({
      config: { ...config, endpoint: config.endpoint!, deviceId: config.deviceId! },
      privateKey,
      fetchImplementation,
    });
    await expect(
      client.request({ operation: "owner_admin" } as unknown as BridgeOperationEnvelope),
    ).rejects.toThrow();
    expect(fetchImplementation).not.toHaveBeenCalled();
  });

  it("permits the exact bounded owner-export transport size and rejects one byte more", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const responses = [
      highlyEscapedOwnerExportResponse(),
      exactJsonResponse(BRIDGE_OWNER_EXPORT_RESPONSE_MAX_BYTES),
      exactJsonResponse(BRIDGE_OWNER_EXPORT_RESPONSE_MAX_BYTES + 1),
    ];
    const fetchImplementation = vi.fn<typeof fetch>(async () => responses.shift()!);
    const client = createSignedBridgeClient({
      config: enabledConfig(),
      privateKey,
      fetchImplementation,
    });
    const envelope = ownerExportEnvelope();

    await expect(client.request(envelope)).resolves.toHaveProperty("canonicalDocument");
    await expect(client.request(envelope)).resolves.toHaveProperty("padding");
    await expect(client.request(envelope)).rejects.toMatchObject({
      safeCode: "gateway_response_too_large",
    });
  });

  it("does not grant the larger export allowance to other owner or bridge operations", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const fetchImplementation = vi.fn<typeof fetch>(async () =>
      exactJsonResponse(BRIDGE_STANDARD_RESPONSE_MAX_BYTES + 1),
    );
    const client = createSignedBridgeClient({
      config: enabledConfig(),
      privateKey,
      fetchImplementation,
    });

    await expect(
      client.request({
        protocolVersion: "1.0.0",
        operation: "heartbeat",
        deviceId: "123e4567-e89b-42d3-a456-426614174000",
        operationId: "123e4567-e89b-42d3-a456-426614174002",
        idempotencyKey: "heartbeat-response-bound-0001",
        buildIdentity: "agng-test-build-0001",
        availability: "online",
        capacity: "available",
        queueSummary: { queued: 0, leased: 0, running: 0, deliveryPending: 0 },
        heartbeatAt: "2026-07-16T12:00:00.000Z",
      }),
    ).rejects.toMatchObject({ safeCode: "gateway_response_too_large" });
  });
});

function enabledConfig() {
  const config = parseCloudBridgeConfig({
    CLOUD_BRIDGE_ENABLED: "true",
    CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
    CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
    CLOUD_BRIDGE_DEVICE_ID: "123e4567-e89b-42d3-a456-426614174000",
    CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174010",
  });
  return { ...config, endpoint: config.endpoint!, deviceId: config.deviceId! };
}

function ownerExportEnvelope(): BridgeOperationEnvelope {
  return {
    protocolVersion: "1.0.0",
    operation: "execute_owner_command",
    deviceId: "123e4567-e89b-42d3-a456-426614174000",
    operationId: "123e4567-e89b-42d3-a456-426614174002",
    idempotencyKey: "owner-export-transport-0001",
    command: {
      commandVersion: "agng-owner-command-v1",
      commandId: "123e4567-e89b-42d3-a456-426614174003",
      commandKind: "export_member_data",
      idempotencyKey: "owner-export-command-0001",
      commandSha256: "1".repeat(64),
      actorEvidenceSha256: "2".repeat(64),
      expectedBeforeSha256: "3".repeat(64),
      intendedAfterSha256: "4".repeat(64),
      reasonCode: "owner_requested_export",
      issuedAt: "2026-07-16T12:00:00.000Z",
      memberId: "123e4567-e89b-42d3-a456-426614174004",
      expectedRowVersion: 2,
      exportFormat: "agng-member-export-v1",
    },
  };
}

function exactJsonResponse(byteCount: number): Response {
  const shellBytes = Buffer.byteLength('{"padding":""}', "utf8");
  if (byteCount < shellBytes) throw new Error("JSON response size is too small.");
  const body = `{"padding":"${"x".repeat(byteCount - shellBytes)}"}`;
  return new Response(body, {
    headers: { "content-length": String(Buffer.byteLength(body, "utf8")) },
  });
}

function highlyEscapedOwnerExportResponse(): Response {
  const maximumDocumentBytes = 2 * 1024 * 1024;
  // This is a valid canonical JSON string whose bytes are almost entirely escape characters. When
  // embedded as canonicalDocument in the outer response, JSON encoding expands it to roughly 4 MiB.
  const canonicalDocument = JSON.stringify(
    "\\".repeat((maximumDocumentBytes - Buffer.byteLength('""', "utf8")) / 2),
  );
  expect(Buffer.byteLength(canonicalDocument, "utf8")).toBe(maximumDocumentBytes);
  const body = JSON.stringify({ canonicalDocument });
  const serializedBytes = Buffer.byteLength(body, "utf8");
  expect(serializedBytes).toBeGreaterThan(4 * 1024 * 1024);
  expect(serializedBytes).toBeLessThanOrEqual(BRIDGE_OWNER_EXPORT_RESPONSE_MAX_BYTES);
  return new Response(body, { headers: { "content-length": String(serializedBytes) } });
}
