import { describe, expect, it } from "vitest";

import { parseCloudBridgeConfig } from "../src/config.js";
import { createPollBackoff } from "../src/polling.js";

describe("cloud bridge configuration", () => {
  it("is inert and fail-closed by default", () => {
    expect(parseCloudBridgeConfig({})).toMatchObject({
      enabled: false,
      protocolVersion: "1.0.0",
      idlePollMs: 60_000,
    });
  });

  it.each(["0", "01", "1.0", "2", " 1", "1 "])(
    "rejects non-exact initial pairing key version %j",
    (keyVersion) => {
      expect(() => parseCloudBridgeConfig({ CLOUD_BRIDGE_KEY_VERSION: keyVersion })).toThrow(
        /CLOUD_BRIDGE_KEY_VERSION must be exactly 1/u,
      );
    },
  );

  it("accepts only the exact initial pairing key version", () => {
    expect(parseCloudBridgeConfig({ CLOUD_BRIDGE_KEY_VERSION: "1" }).keyVersion).toBe(1);
  });

  it("requires an HTTPS endpoint and device UUID when enabled", () => {
    expect(() => parseCloudBridgeConfig({ CLOUD_BRIDGE_ENABLED: "true" })).toThrow(
      /CLOUD_BRIDGE_ENDPOINT/u,
    );
    expect(() =>
      parseCloudBridgeConfig({
        CLOUD_BRIDGE_ENABLED: "true",
        CLOUD_BRIDGE_ENDPOINT: "https://portal.example",
        CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
        CLOUD_BRIDGE_DEVICE_ID: "not-a-device",
      }),
    ).toThrow(/DEVICE_ID/u);
  });

  it("permits loopback HTTP only with an explicit non-production diagnostic opt-in", () => {
    const base = {
      CLOUD_BRIDGE_ENABLED: "true",
      CLOUD_BRIDGE_ENDPOINT: "http://127.0.0.1:9999/",
      CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://storage.example",
      CLOUD_BRIDGE_DEVICE_ID: "123e4567-e89b-42d3-a456-426614174000",
      CLOUD_BRIDGE_OWNER_TENANT_ID: "123e4567-e89b-42d3-a456-426614174010",
    };
    expect(() => parseCloudBridgeConfig(base)).toThrow(/explicit non-production opt-in/u);
    const config = parseCloudBridgeConfig({
      ...base,
      NODE_ENV: "test",
      CLOUD_BRIDGE_ALLOW_INSECURE_LOOPBACK_HTTP: "true",
    });
    expect(config.endpoint?.href).toBe("http://127.0.0.1:9999/");
    expect(() =>
      parseCloudBridgeConfig({
        ...base,
        NODE_ENV: "production",
        CLOUD_BRIDGE_ALLOW_INSECURE_LOOPBACK_HTTP: "true",
      }),
    ).toThrow(/must be HTTPS/u);
    expect(() =>
      parseCloudBridgeConfig({
        ...base,
        CLOUD_BRIDGE_ENDPOINT: "http://public.example",
        NODE_ENV: "test",
        CLOUD_BRIDGE_ALLOW_INSECURE_LOOPBACK_HTTP: "true",
      }),
    ).toThrow(/HTTPS/u);
  });
});

describe("adaptive polling", () => {
  it("polls quickly for work, then backs off with bounded deterministic jitter", () => {
    const backoff = createPollBackoff({
      activeMs: 5_000,
      idleMs: 60_000,
      maximumMs: 900_000,
      random: () => 0.5,
    });
    expect(backoff.success(true)).toBe(5_000);
    expect(backoff.success(false)).toBe(60_000);
    expect(backoff.success(false)).toBe(60_000);
    expect(backoff.success(false)).toBe(60_000);
    expect(backoff.success(false)).toBe(120_000);
    expect(backoff.failure()).toBe(900_000);
    expect(backoff.failure(30_000)).toBe(30_000);
  });
});
