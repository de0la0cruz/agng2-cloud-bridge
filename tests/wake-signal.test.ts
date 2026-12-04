import { describe, expect, it, vi } from "vitest";

import { createBridgeWakeSignal } from "../src/wake-signal";

describe("local outbound bridge wake signal", () => {
  it("wakes the current delay and coalesces repeated requests without opening an inbound route", async () => {
    vi.useFakeTimers();
    const wake = createBridgeWakeSignal();
    const shutdown = new AbortController();
    let completed = false;
    const waiting = wake.wait(60_000, shutdown.signal).then(() => {
      completed = true;
    });
    wake.requestWake();
    wake.requestWake();
    await waiting;
    expect(completed).toBe(true);

    const pending = wake.wait(60_000, shutdown.signal);
    await pending;
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
  });
});
