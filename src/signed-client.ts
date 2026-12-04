import { randomBytes, sign, type KeyObject } from "node:crypto";

import {
  BridgeCanonicalRequestSchema,
  BridgeOperationEnvelopeSchema,
  CLOUD_PROTOCOL_VERSION,
  assertSupportedProtocolVersion,
  bridgePathForEnvelope,
  canonicalBridgeSigningPayload,
  sha256Hex,
  type BridgeOperationEnvelope,
  type JsonValue,
} from "@agng/cloud-contracts";

import type { CloudBridgeConfig } from "./config.js";

export interface SignedBridgeClient {
  request<T extends JsonValue>(body: BridgeOperationEnvelope): Promise<T>;
}

export const BRIDGE_STANDARD_RESPONSE_MAX_BYTES = 1024 * 1024;
/**
 * An owner export contains a canonical document of at most 2 MiB inside a JSON string. Re-encoding
 * that canonical JSON as a response string can escape every quote/backslash (at most 2x), while
 * 64 KiB bounds the strict retrieval envelope and non-document fields. The resulting 4.0625 MiB
 * cap remains below Netlify's documented 6 MB buffered Function response limit. No other bridge
 * operation receives this larger allowance.
 */
export const BRIDGE_OWNER_EXPORT_RESPONSE_MAX_BYTES = 2 * (2 * 1024 * 1024) + 64 * 1024;

export function createSignedBridgeClient(input: {
  config: CloudBridgeConfig & { endpoint: URL; deviceId: string };
  privateKey: KeyObject;
  fetchImplementation?: typeof fetch;
  now?: () => Date;
  nonce?: () => string;
}): SignedBridgeClient {
  if (input.privateKey.type !== "private" || input.privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("Bridge signing requires an Ed25519 private key.");
  }
  const fetchImplementation = input.fetchImplementation ?? fetch;
  const now = input.now ?? (() => new Date());
  const nonce = input.nonce ?? (() => randomBytes(16).toString("base64url"));

  return {
    async request<T extends JsonValue>(body: BridgeOperationEnvelope): Promise<T> {
      const envelope = BridgeOperationEnvelopeSchema.parse(body);
      if (envelope.deviceId !== input.config.deviceId) {
        throw new Error("The bridge envelope device does not match the configured device.");
      }
      const path = bridgePathForEnvelope(envelope);
      const exactBody = new TextEncoder().encode(JSON.stringify(envelope));
      const request = BridgeCanonicalRequestSchema.parse({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        keyVersion: input.config.keyVersion,
        method: "POST",
        canonicalPath: path,
        canonicalQuery: [],
        bodySha256: sha256Hex(exactBody),
        timestamp: now().toISOString(),
        nonce: nonce(),
        deviceId: input.config.deviceId,
      });
      const signature = sign(
        null,
        canonicalBridgeSigningPayload(request),
        input.privateKey,
      ).toString("base64url");
      const url = new URL(path, input.config.endpoint);
      const response = await fetchImplementation(url, {
        method: "POST",
        redirect: "error",
        cache: "no-store",
        signal: AbortSignal.timeout(30_000),
        headers: {
          accept: "application/json",
          "cache-control": "no-store",
          "content-type": "application/json",
          "x-agng-body-sha256": request.bodySha256,
          "x-agng-device-id": request.deviceId,
          "x-agng-key-version": String(request.keyVersion),
          "x-agng-nonce": request.nonce,
          "x-agng-protocol-version": request.protocolVersion,
          "x-agng-signature": signature,
          "x-agng-timestamp": request.timestamp,
        },
        body: exactBody,
      });

      const remoteProtocol = response.headers.get("x-agng-protocol-version");
      if (remoteProtocol) assertSupportedProtocolVersion(remoteProtocol);
      if (!response.ok) {
        throw new BridgeRequestError(
          response.status,
          safeResponseCode(response.status),
          parseRetryAfter(response.headers.get("retry-after"), now()),
        );
      }
      return (await readBoundedJson(response, responseLimit(envelope))) as T;
    },
  };
}

function responseLimit(envelope: BridgeOperationEnvelope): number {
  return envelope.operation === "execute_owner_command" &&
    envelope.command.commandKind === "export_member_data"
    ? BRIDGE_OWNER_EXPORT_RESPONSE_MAX_BYTES
    : BRIDGE_STANDARD_RESPONSE_MAX_BYTES;
}

export class BridgeRequestError extends Error {
  constructor(
    readonly status: number,
    readonly safeCode: string,
    readonly retryAfterMs?: number,
  ) {
    super(`Cloud gateway request failed (${safeCode}).`);
    this.name = "BridgeRequestError";
  }
}

async function readBoundedJson(response: Response, maximumBytes: number): Promise<JsonValue> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maximumBytes) {
    throw new BridgeRequestError(502, "gateway_response_too_large");
  }
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    total += chunk.value.byteLength;
    if (total > maximumBytes) {
      await reader.cancel("response limit exceeded");
      throw new BridgeRequestError(502, "gateway_response_too_large");
    }
    chunks.push(chunk.value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf8", { fatal: true }).decode(bytes)) as JsonValue;
  } catch {
    throw new BridgeRequestError(502, "gateway_response_invalid");
  }
}

function parseRetryAfter(value: string | null, now: Date): number | undefined {
  if (!value) return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(seconds * 1_000, 3_600_000);
  const date = Date.parse(value);
  return Number.isFinite(date) ? Math.max(0, Math.min(date - now.getTime(), 3_600_000)) : undefined;
}

function safeResponseCode(status: number): string {
  if (status === 401 || status === 403) return "device_authorization_failed";
  if (status === 409) return "lease_or_idempotency_conflict";
  if (status === 429) return "cloud_rate_limited";
  if (status >= 500) return "cloud_gateway_unavailable";
  return "cloud_request_rejected";
}
