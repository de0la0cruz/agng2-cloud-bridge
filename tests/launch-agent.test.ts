import { chmod, link, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  PINNED_NODE_VERSION,
  assertOwnerOnlyLaunchAgentSecretFile,
  assertPersistentRuntimePath,
  assertPinnedNodeVersion,
  renderLaunchAgentPlist,
} from "../src/launch-agent.js";

describe("cloud bridge LaunchAgent", () => {
  it("renders exact persistent executable and loader paths without embedding secrets", () => {
    const plist = renderLaunchAgentPlist({
      repositoryRoot: "/Users/owner/AGNG & Corpus",
      envFilePath: "/Users/owner/AGNG & Corpus/.env",
      nodeExecutable: "/opt/agng/node-v24.18.0/bin/node",
      tsxLoaderPath: "/Users/owner/AGNG & Corpus/node_modules/tsx/dist/loader.mjs",
      bridgeEntryPath: "/Users/owner/AGNG & Corpus/apps/cloud-bridge/src/index.ts",
      stdoutPath: "/Users/owner/Library/Logs/AGNG/cloud-bridge.stdout.log",
      stderrPath: "/Users/owner/Library/Logs/AGNG/cloud-bridge.stderr.log",
    });

    expect(plist).toContain("<string>/opt/agng/node-v24.18.0/bin/node</string>");
    expect(plist).toContain(
      "<string>--import=file:///Users/owner/AGNG%20&amp;%20Corpus/node_modules/tsx/dist/loader.mjs</string>",
    );
    expect(plist).toContain("<string>--env-file=/Users/owner/AGNG &amp; Corpus/.env</string>");
    expect(plist).toContain("<key>SuccessfulExit</key>\n    <false/>");
    expect(plist).not.toContain("DATABASE_URL=");
    expect(plist).not.toContain("PRIVATE_KEY");
  });

  it("rejects disposable runtime locations used only by the current Codex session", () => {
    for (const path of [
      "/private/tmp/agng-runtime/bin/node",
      "/tmp/node/bin/node",
      "/private/var/folders/aa/session/node",
      "/var/folders/aa/session/node_modules",
    ]) {
      expect(() => assertPersistentRuntimePath(path, "test runtime")).toThrow(/volatile storage/u);
    }
    expect(() =>
      assertPersistentRuntimePath("/Users/owner/.local/share/agng/node/bin/node", "Node"),
    ).not.toThrow();
  });

  it("requires the repository-pinned Node version", () => {
    expect(() => assertPinnedNodeVersion(`${PINNED_NODE_VERSION}\n`)).not.toThrow();
    expect(() => assertPinnedNodeVersion("v24.17.0\n")).toThrow(/requires Node 24\.18\.0/u);
    expect(() => assertPinnedNodeVersion("v25.0.0\n")).toThrow(/requires Node 24\.18\.0/u);
  });

  it("accepts only one owner-owned 0600 regular environment file", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-launch-env-"));
    const environment = join(directory, ".env");
    try {
      await writeFile(environment, "SAFE_TEST_NAME=redacted\n", { mode: 0o600 });
      await expect(assertOwnerOnlyLaunchAgentSecretFile(environment)).resolves.toBeUndefined();

      await chmod(environment, 0o640);
      await expect(assertOwnerOnlyLaunchAgentSecretFile(environment)).rejects.toThrow(/mode 0600/u);
      await chmod(environment, 0o600);

      await expect(
        assertOwnerOnlyLaunchAgentSecretFile(environment, (process.getuid?.() ?? 0) + 1),
      ).rejects.toThrow(/owner-owned/u);

      const hardLink = join(directory, "environment-hard-link");
      await link(environment, hardLink);
      await expect(assertOwnerOnlyLaunchAgentSecretFile(environment)).rejects.toThrow(
        /non-linked/u,
      );
      await rm(hardLink);

      const symbolicLink = join(directory, "environment-symbolic-link");
      await symlink(environment, symbolicLink);
      await expect(assertOwnerOnlyLaunchAgentSecretFile(symbolicLink)).rejects.toThrow(
        /non-linked/u,
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
