import { createHash, createPrivateKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const securityBinary = "/usr/bin/security";

export interface BridgePublicKeyIdentity {
  algorithm: "Ed25519";
  publicKey: string;
  publicKeyFingerprint: string;
}

export interface KeychainCommandRunner {
  read(args: readonly string[]): Promise<string>;
  writeSecret(args: readonly string[], secret: Uint8Array): Promise<void>;
  run(args: readonly string[]): Promise<void>;
}

export interface KeychainOptions {
  platform?: NodeJS.Platform;
  runner?: KeychainCommandRunner;
}

export type KeychainStderrClassification = "empty" | "item_not_found" | "other";

/**
 * Safe, typed representation of a failed `/usr/bin/security` invocation. The raw stderr is not
 * retained because it can contain user-controlled Keychain labels. Callers may branch only on the
 * exit status and the narrow stderr classification established at the process boundary.
 */
export class KeychainCommandError extends Error {
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stderrClassification: KeychainStderrClassification;

  constructor(input: {
    exitCode: number | null;
    signal?: NodeJS.Signals | null;
    stderrClassification: KeychainStderrClassification;
  }) {
    super("macOS Keychain command failed.");
    this.name = "KeychainCommandError";
    this.exitCode = input.exitCode;
    this.signal = input.signal ?? null;
    this.stderrClassification = input.stderrClassification;
  }
}

/** Absence is distinct from a denied, interrupted, or otherwise failed Keychain operation. */
export class KeychainItemNotFoundError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "KeychainItemNotFoundError";
  }
}

export function isKeychainItemNotFoundError(error: unknown): error is KeychainItemNotFoundError {
  return error instanceof KeychainItemNotFoundError;
}

/** Reads an Ed25519 PKCS#8 key from macOS Keychain without ever logging it. */
export async function readBridgePrivateKey(
  input: { deviceId: string; service: string },
  options: KeychainOptions = {},
): Promise<KeyObject> {
  assertMacOs(options.platform);
  const runner = options.runner ?? createSecurityCommandRunner();
  let stored = "";
  try {
    stored = await runner.read([
      "find-generic-password",
      "-a",
      keychainAccount(input.deviceId),
      "-s",
      input.service,
      "-w",
    ]);
  } catch (error) {
    if (isSecurityItemNotFound(error)) {
      throw new KeychainItemNotFoundError(
        "The paired bridge key was not available in macOS Keychain.",
        { cause: error },
      );
    }
    throw new Error("The paired bridge key could not be read from macOS Keychain.", {
      cause: error,
    });
  }
  try {
    const privateKey = createPrivateKey(stored.trim());
    assertPrivateEd25519(privateKey);
    return privateKey;
  } catch {
    throw new Error("The Keychain bridge key is not a valid Ed25519 private key.");
  } finally {
    stored = "";
  }
}

/** Generates locally and stores only the private key in Keychain; callers receive public data. */
export async function generateAndStoreBridgeKey(
  input: { deviceId: string; service: string },
  options: KeychainOptions = {},
): Promise<BridgePublicKeyIdentity> {
  assertMacOs(options.platform);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  await storeBridgePrivateKey(input, privateKey, options);
  return publicKeyIdentity(publicKey);
}

/** Replaces one Keychain item atomically from the caller's perspective and returns no secret. */
export async function rotateBridgePrivateKey(
  input: { deviceId: string; service: string },
  options: KeychainOptions = {},
): Promise<BridgePublicKeyIdentity> {
  return generateAndStoreBridgeKey(input, options);
}

export async function storeBridgePrivateKey(
  input: { deviceId: string; service: string },
  privateKey: KeyObject,
  options: KeychainOptions = {},
): Promise<void> {
  assertMacOs(options.platform);
  assertPrivateEd25519(privateKey);
  const runner = options.runner ?? createSecurityCommandRunner();
  let privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const secret = Buffer.from(privatePem, "utf8");
  privatePem = "";
  try {
    // `-w` is deliberately final: security reads the password from child stdin, never argv.
    await runner.writeSecret(
      [
        "add-generic-password",
        "-a",
        keychainAccount(input.deviceId),
        "-s",
        input.service,
        "-U",
        "-w",
      ],
      secret,
    );
  } catch {
    throw new Error("The bridge private key could not be stored in macOS Keychain.");
  } finally {
    secret.fill(0);
  }
}

export async function removeBridgePrivateKey(
  input: { deviceId: string; service: string },
  options: KeychainOptions = {},
): Promise<void> {
  assertMacOs(options.platform);
  const runner = options.runner ?? createSecurityCommandRunner();
  try {
    await runner.run([
      "delete-generic-password",
      "-a",
      keychainAccount(input.deviceId),
      "-s",
      input.service,
    ]);
  } catch (error) {
    if (isSecurityItemNotFound(error)) {
      throw new KeychainItemNotFoundError(
        "The bridge private key was not present in macOS Keychain.",
        { cause: error },
      );
    }
    throw new Error("The bridge private key could not be removed from macOS Keychain.", {
      cause: error,
    });
  }
}

export function publicKeyIdentity(publicKey: KeyObject): BridgePublicKeyIdentity {
  if (publicKey.type !== "public" || publicKey.asymmetricKeyType !== "ed25519") {
    throw new Error("Bridge public-key identity requires an Ed25519 public key.");
  }
  const jwk = publicKey.export({ format: "jwk" });
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.x) {
    throw new Error("Bridge public-key identity could not be encoded canonically.");
  }
  const raw = Buffer.from(jwk.x, "base64url");
  if (raw.byteLength !== 32) throw new Error("Ed25519 public keys must contain exactly 32 bytes.");
  return {
    algorithm: "Ed25519",
    publicKey: raw.toString("base64url"),
    publicKeyFingerprint: createHash("sha256").update(raw).digest("hex"),
  };
}

export function createSecurityCommandRunner(
  input: {
    spawnImplementation?: typeof spawn;
    execImplementation?: typeof execFileAsync;
  } = {},
): KeychainCommandRunner {
  const spawnImplementation = input.spawnImplementation ?? spawn;
  const execImplementation = input.execImplementation ?? execFileAsync;
  return {
    async read(args) {
      try {
        const { stdout } = await execImplementation(securityBinary, [...args], {
          encoding: "utf8",
          maxBuffer: 32_768,
          timeout: 10_000,
        });
        return stdout;
      } catch (error) {
        throw toKeychainCommandError(error);
      }
    },
    async writeSecret(args, secret) {
      const child = spawnImplementation(securityBinary, [...args], {
        stdio: ["pipe", "ignore", "ignore"],
      });
      if (!child.stdin) throw new Error("macOS Keychain stdin was unavailable.");
      child.stdin.end(secret);
      await requireSuccessfulExit(child);
    },
    async run(args) {
      try {
        await execImplementation(securityBinary, [...args], {
          encoding: "utf8",
          maxBuffer: 32_768,
          timeout: 10_000,
        });
      } catch (error) {
        throw toKeychainCommandError(error);
      }
    },
  };
}

function keychainAccount(value: string): string {
  const normalized = value.trim();
  if (!/^[A-Za-z0-9._:-]{8,160}$/u.test(normalized)) {
    throw new Error("The bridge Keychain account is invalid.");
  }
  return normalized;
}

function assertPrivateEd25519(key: KeyObject): void {
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    throw new Error("Bridge signing requires an Ed25519 private key.");
  }
}

function assertMacOs(platform: NodeJS.Platform | undefined): void {
  if ((platform ?? process.platform) !== "darwin") {
    throw new Error("The initial bridge key store requires macOS Keychain.");
  }
}

async function requireSuccessfulExit(child: ChildProcess): Promise<void> {
  const [code, signal] = (await once(child, "exit")) as [number | null, NodeJS.Signals | null];
  if (code !== 0 || signal !== null) {
    throw new Error("macOS Keychain command failed.");
  }
}

function toKeychainCommandError(error: unknown): KeychainCommandError {
  if (error instanceof KeychainCommandError) return error;
  const record = isRecord(error) ? error : {};
  const exitCode = typeof record.code === "number" ? record.code : null;
  const signal = isNodeSignal(record.signal) ? record.signal : null;
  const stderr = typeof record.stderr === "string" ? record.stderr : "";
  return new KeychainCommandError({
    exitCode,
    signal,
    stderrClassification: classifySecurityStderr(stderr),
  });
}

function classifySecurityStderr(stderr: string): KeychainStderrClassification {
  if (stderr.length === 0) return "empty";
  return /(?:errSecItemNotFound|The specified item could not be found in the keychain\.)/u.test(
    stderr,
  )
    ? "item_not_found"
    : "other";
}

function isSecurityItemNotFound(error: unknown): boolean {
  return (
    error instanceof KeychainCommandError &&
    error.exitCode === 44 &&
    error.signal === null &&
    error.stderrClassification === "item_not_found"
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isNodeSignal(value: unknown): value is NodeJS.Signals {
  return typeof value === "string" && /^SIG[A-Z0-9]+$/u.test(value);
}
