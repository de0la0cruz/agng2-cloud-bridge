import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

import { defaultCloudBridgeLockFile, validateCloudBridgeLockFile } from "./process-lock.js";

export interface CloudBridgeConfig {
  enabled: boolean;
  endpoint?: URL;
  downloadOrigin?: URL;
  deviceId?: string;
  ownerTenantId?: string;
  keyVersion: number;
  keychainService: string;
  protocolVersion: string;
  activePollMs: number;
  idlePollMs: number;
  maxBackoffMs: number;
  leaseSeconds: number;
  batchSize: number;
  lockFile: string;
  ownerExportDirectory: string;
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;

export function parseCloudBridgeConfig(
  environment: NodeJS.ProcessEnv = process.env,
): CloudBridgeConfig {
  const enabled = environment.CLOUD_BRIDGE_ENABLED === "true";
  const endpointText = environment.CLOUD_BRIDGE_ENDPOINT?.trim();
  const downloadOriginText = environment.CLOUD_BRIDGE_DOWNLOAD_ORIGIN?.trim();
  const deviceId = environment.CLOUD_BRIDGE_DEVICE_ID?.trim();
  const ownerTenantId = environment.CLOUD_BRIDGE_OWNER_TENANT_ID?.trim();
  const endpoint = endpointText ? parseEndpoint(endpointText, environment) : undefined;
  const downloadOrigin = downloadOriginText ? parseDownloadOrigin(downloadOriginText) : undefined;

  if (enabled) {
    if (!endpoint) throw new Error("CLOUD_BRIDGE_ENDPOINT is required when the bridge is enabled.");
    if (!downloadOrigin) {
      throw new Error("CLOUD_BRIDGE_DOWNLOAD_ORIGIN is required when the bridge is enabled.");
    }
    if (!deviceId || !uuidPattern.test(deviceId)) {
      throw new Error("CLOUD_BRIDGE_DEVICE_ID must be a valid UUID when the bridge is enabled.");
    }
    if (!ownerTenantId || !uuidPattern.test(ownerTenantId)) {
      throw new Error(
        "CLOUD_BRIDGE_OWNER_TENANT_ID must be a valid server-derived UUID when the bridge is enabled.",
      );
    }
  }

  return {
    enabled,
    ...(endpoint ? { endpoint } : {}),
    ...(downloadOrigin ? { downloadOrigin } : {}),
    ...(deviceId ? { deviceId } : {}),
    ...(ownerTenantId ? { ownerTenantId } : {}),
    keyVersion: parseInitialPairingKeyVersion(environment.CLOUD_BRIDGE_KEY_VERSION),
    keychainService:
      environment.CLOUD_BRIDGE_KEYCHAIN_SERVICE?.trim() || "AGNG Corpus Architect cloud bridge",
    protocolVersion: environment.CLOUD_BRIDGE_PROTOCOL_VERSION?.trim() || "1.0.0",
    activePollMs: parseDuration(environment.CLOUD_BRIDGE_ACTIVE_POLL_MS, 5_000, 1_000, 60_000),
    idlePollMs: parseDuration(environment.CLOUD_BRIDGE_IDLE_POLL_MS, 60_000, 10_000, 300_000),
    maxBackoffMs: parseDuration(
      environment.CLOUD_BRIDGE_MAX_BACKOFF_MS,
      900_000,
      60_000,
      3_600_000,
    ),
    leaseSeconds: parseDuration(environment.CLOUD_BRIDGE_LEASE_SECONDS, 180, 60, 900),
    batchSize: parseDuration(environment.CLOUD_BRIDGE_BATCH_SIZE, 10, 1, 50),
    lockFile: validateCloudBridgeLockFile(
      environment.CLOUD_BRIDGE_LOCK_FILE?.trim() || defaultCloudBridgeLockFile(),
    ),
    ownerExportDirectory: validateOwnerExportDirectory(
      environment.CLOUD_BRIDGE_OWNER_EXPORT_DIR?.trim() ||
        join(homedir(), "Library", "Application Support", "AGNG Corpus Architect", "owner-exports"),
    ),
  };
}

function parseInitialPairingKeyVersion(value: string | undefined): 1 {
  if (value !== undefined && value !== "1") {
    throw new Error("CLOUD_BRIDGE_KEY_VERSION must be exactly 1 for initial pairing.");
  }
  return 1;
}

function parseDownloadOrigin(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("CLOUD_BRIDGE_DOWNLOAD_ORIGIN must be a valid HTTPS origin.");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new Error(
      "CLOUD_BRIDGE_DOWNLOAD_ORIGIN must be an HTTPS origin without credentials, path, query, or fragment.",
    );
  }
  return url;
}

function parseEndpoint(value: string, environment: NodeJS.ProcessEnv): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("CLOUD_BRIDGE_ENDPOINT must be a valid URL.");
  }
  const explicitlyAllowedDevelopmentLoopback =
    environment.NODE_ENV !== "production" &&
    environment.CLOUD_BRIDGE_ALLOW_INSECURE_LOOPBACK_HTTP === "true" &&
    url.protocol === "http:" &&
    ["127.0.0.1", "localhost", "::1"].includes(url.hostname);
  if (
    (url.protocol !== "https:" && !explicitlyAllowedDevelopmentLoopback) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new Error(
      "CLOUD_BRIDGE_ENDPOINT must be HTTPS without credentials, query, or fragment; insecure loopback HTTP requires an explicit non-production opt-in.",
    );
  }
  url.pathname = url.pathname.replace(/\/+$/u, "");
  return url;
}

function parseDuration(
  value: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  const parsed = value === undefined ? fallback : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new Error(
      `Bridge timing values must be whole numbers between ${minimum} and ${maximum}.`,
    );
  }
  return parsed;
}

function validateOwnerExportDirectory(path: string): string {
  if (!isAbsolute(path) || path.includes("\0")) {
    throw new Error("CLOUD_BRIDGE_OWNER_EXPORT_DIR must be an absolute local path.");
  }
  return path;
}
