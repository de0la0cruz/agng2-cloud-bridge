export interface PollBackoff {
  success(hadWork: boolean): number;
  failure(retryAfterMs?: number): number;
}

export function createPollBackoff(input: {
  activeMs: number;
  idleMs: number;
  maximumMs: number;
  random?: () => number;
}): PollBackoff {
  const random = input.random ?? Math.random;
  let consecutiveIdleOrFailures = 0;

  const jitter = (base: number): number => {
    const factor = 0.85 + random() * 0.3;
    return Math.max(250, Math.round(base * factor));
  };

  return {
    success(hadWork) {
      if (hadWork) {
        consecutiveIdleOrFailures = 0;
        return jitter(input.activeMs);
      }
      consecutiveIdleOrFailures = Math.min(consecutiveIdleOrFailures + 1, 8);
      const exponent = Math.max(0, consecutiveIdleOrFailures - 3);
      return jitter(Math.min(input.maximumMs, input.idleMs * 2 ** exponent));
    },
    failure(retryAfterMs) {
      consecutiveIdleOrFailures = Math.min(consecutiveIdleOrFailures + 1, 8);
      const calculated = Math.min(
        input.maximumMs,
        input.idleMs * 2 ** Math.min(consecutiveIdleOrFailures, 6),
      );
      return jitter(
        retryAfterMs === undefined
          ? calculated
          : Math.max(input.activeMs, Math.min(input.maximumMs, retryAfterMs)),
      );
    },
  };
}
