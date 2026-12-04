export interface BridgeWakeSignal {
  requestWake: () => void;
  wait: (delayMs: number, shutdownSignal: AbortSignal) => Promise<void>;
}

/** Coalesces any number of local SIGUSR1 requests into the next outbound polling cycle. */
export function createBridgeWakeSignal(): BridgeWakeSignal {
  let pending = false;
  let wakeCurrentWait: (() => void) | undefined;
  const requestWake = (): void => {
    pending = true;
    wakeCurrentWait?.();
  };
  const wait = async (delayMs: number, shutdownSignal: AbortSignal): Promise<void> => {
    if (pending) {
      pending = false;
      return;
    }
    await new Promise<void>((resolve) => {
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        shutdownSignal.removeEventListener("abort", finish);
        wakeCurrentWait = undefined;
        pending = false;
        resolve();
      };
      const timer = setTimeout(finish, delayMs);
      wakeCurrentWait = finish;
      shutdownSignal.addEventListener("abort", finish, { once: true });
    });
  };
  return { requestWake, wait };
}
