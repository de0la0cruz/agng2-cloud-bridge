# agng2-cloud-bridge

Local bridge between an AGNG2 owner station and the cloud control plane.

## What it is

A Node/TypeScript service that pairs a local device with the cloud app and relays work between them. It handles device-key generation and activation (`device-key-*.ts`, `keychain.ts`), pairing (`pairing.ts`, `pair-cli.ts`), a signed client for the cloud protocol (`signed-client.ts`), a polling and mailbox relay loop (`runtime.ts`, `polling.ts`, `local-relay.ts`), ingress downloads, owner exports, pseudonymous local deletion, a process lock, and a launch supervisor (`launch-agent.ts`). It stays disabled unless configured, and the local owner station keeps working without it. Tests are in `tests/`.

## Source and scope

This repository is a sanitized, single-folder extract of the `apps/cloud-bridge` sub-app from the private AGNG2 monorepo, published for peer review.

- It starts from a fresh git history; no history from the private repo is included.
- Workspace packages it depends on (`@agng/*`, declared as `workspace:*` in `package.json`) are **not** included, so it will not install or build on its own.
- Excluded on purpose: environment files, keys and credentials, build output, logs, local runner scripts and execution logs, ledger contents, and anything tied to a specific machine.
- Absolute host paths in the original were replaced with placeholders (`/Users/example-operator`). Paths under `/private/tmp` are the original app's fixed macOS runtime locations, kept as written.

## Status

Not green and not live. See [`STATUS.json`](./STATUS.json). Nothing here claims a green or live state.
