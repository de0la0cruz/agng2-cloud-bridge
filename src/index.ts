import { createPublicKey } from "node:crypto";

import { createAiAdapter } from "@agng/ai";
import {
  createDatabase,
  createPseudonymousLocalDeletionRepository,
  databaseUrlFromEnvironment,
} from "@agng/db";
import {
  AGNG_APPLICATION_BUILD_ID,
  CloudPrivateStorage,
  createLogger,
  parseServerEnv,
} from "@agng/shared";

import { parseCloudBridgeConfig } from "./config.js";
import { createExistingCorpusQueueBoundary } from "./existing-queue-boundary.js";
import { createProductionIngressBoundary } from "./ingress-download.js";
import { publicKeyIdentity, readBridgePrivateKey } from "./keychain.js";
import { createProductionLocalRelay } from "./local-relay.js";
import { createPostgresLocalRelayStore } from "./postgres-relay-store.js";
import {
  createBullMqPseudonymousTenantQueueEraser,
  createPseudonymousLocalDeletionAdapter,
  createPseudonymousLocalFilesystemEraser,
} from "./pseudonymous-local-deletion.js";
import { acquireProcessLock } from "./process-lock.js";
import { runBridgeLoop } from "./runtime.js";
import { createSignedBridgeClient } from "./signed-client.js";
import { createBridgeWakeSignal } from "./wake-signal.js";

const logger = createLogger(process.env.LOG_LEVEL ?? "info").child({
  service: "agng-cloud-bridge",
});
const config = parseCloudBridgeConfig();

if (!config.enabled) {
  logger.info(
    { bridgeEnabled: false },
    "Cloud bridge disabled; the Local Owner Station remains fully available.",
  );
} else {
  if (!config.endpoint || !config.downloadOrigin || !config.deviceId || !config.ownerTenantId) {
    throw new Error("Enabled bridge configuration was not fully validated.");
  }
  const lock = await acquireProcessLock(config.lockFile);
  const abort = new AbortController();
  const wake = createBridgeWakeSignal();
  const shutdown = (): void => abort.abort();
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
  process.on("SIGUSR1", wake.requestWake);

  try {
    const serverEnv = parseServerEnv(process.env);
    if (!serverEnv.REDIS_URL)
      throw new Error("REDIS_URL is required when the cloud bridge is enabled.");
    const database = createDatabase(databaseUrlFromEnvironment(), {
      applicationName: "agng-cloud-bridge",
      maxConnections: 2,
    });
    const queue = createExistingCorpusQueueBoundary({
      redisUrl: serverEnv.REDIS_URL,
      ownerTenantId: config.ownerTenantId,
    });
    const deletionQueue = createBullMqPseudonymousTenantQueueEraser({
      redisUrl: serverEnv.REDIS_URL,
    });
    try {
      if (!serverEnv.OPENAI_API_KEY) {
        throw new Error("OPENAI_API_KEY is required for exact provider-resource deletion.");
      }
      const ai = createAiAdapter({
        mockExternalServices: false,
        apiKey: serverEnv.OPENAI_API_KEY,
        model: serverEnv.OPENAI_MODEL,
      });
      const deletion = createPseudonymousLocalDeletionAdapter({
        ownerTenantId: config.ownerTenantId,
        repository: createPseudonymousLocalDeletionRepository(database.db),
        queue: deletionQueue,
        storage: createPseudonymousLocalFilesystemEraser(
          serverEnv.NORMALIZED_STORAGE_DIR,
          config.ownerExportDirectory,
        ),
        provider: ai,
      });
      await queue.assertCapability();
      const privateKey = await readBridgePrivateKey({
        deviceId: config.deviceId,
        service: config.keychainService,
      });
      const localDevice = await database.db.query.cloudBridgeDevices.findFirst({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, config.ownerTenantId!),
            operators.eq(table.deviceId, config.deviceId!),
          ),
      });
      if (
        !localDevice ||
        localDevice.revokedAt ||
        localDevice.unpairedAt ||
        !["offline", "online", "paused", "degraded"].includes(localDevice.status)
      ) {
        throw new Error("The local bridge device is not active.");
      }
      if (
        publicKeyIdentity(createPublicKey(privateKey)).publicKeyFingerprint !==
        localDevice.publicKeyFingerprint
      ) {
        throw new Error("The Keychain bridge key does not match the active local device version.");
      }
      const runtimeConfig = { ...config, keyVersion: localDevice.keyVersion };
      const client = createSignedBridgeClient({
        config: { ...runtimeConfig, endpoint: config.endpoint, deviceId: config.deviceId },
        privateKey,
      });
      const relay = createProductionLocalRelay({
        store: createPostgresLocalRelayStore({
          db: database.db,
          ownerTenantId: config.ownerTenantId,
          deviceId: config.deviceId,
          keyVersion: localDevice.keyVersion,
          ownerExportDirectory: config.ownerExportDirectory,
          deletion,
          privateStorage: new CloudPrivateStorage(serverEnv.NORMALIZED_STORAGE_DIR),
        }),
        queue,
        ingress: createProductionIngressBoundary({
          db: database.db,
          ownerTenantId: config.ownerTenantId,
          deviceId: config.deviceId,
          config: { ...runtimeConfig, downloadOrigin: config.downloadOrigin },
          client,
        }),
      });
      relay.assertReady();
      logger.info(
        {
          bridgeEnabled: true,
          buildIdentity: AGNG_APPLICATION_BUILD_ID,
          protocolVersion: config.protocolVersion,
        },
        "Outbound-only cloud bridge started.",
      );
      await runBridgeLoop({
        client,
        relay,
        config: { ...runtimeConfig, deviceId: config.deviceId },
        buildIdentity: AGNG_APPLICATION_BUILD_ID,
        signal: abort.signal,
        logger,
        waitForNextPoll: wake.wait,
      });
    } finally {
      await deletionQueue.close();
      await queue.close();
      await database.close();
    }
  } finally {
    process.off("SIGUSR1", wake.requestWake);
    await lock.release();
    logger.info({ bridgeEnabled: false }, "Cloud bridge stopped.");
  }
}
