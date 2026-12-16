type Logger = {
 info: (fields: Record<string, unknown>, message: string) => void;
 error: (fields: Record<string, unknown>, message: string) => void;
};
type Options = {
 workerEnabled: boolean;
 retryPollMs: number;
 shutdownTimeoutMs: number;
 retryOne: () => Promise<boolean>;
 prune: () => Promise<unknown>;
 closeHttp: () => Promise<unknown>;
 closeStore: () => Promise<unknown>;
 log: Logger;
};

/** Owns background work so shutdown can stop claims and await work before closing MongoDB. */
export function startLifecycle(options: Options) {
 let stopping = false;
 let activeRetry: Promise<void> | undefined;
 let activePrune: Promise<void> | undefined;
 let shutdown: Promise<boolean> | undefined;
 const tick = () => {
  if (stopping || activeRetry || !options.workerEnabled) return;
  activeRetry = (async () => {
   for (let n = 0; n < 10 && !stopping; n++) {
    if (!await options.retryOne()) break;
   }
  })().catch(() => options.log.error({event:'retry_worker_failed'}, 'Retry worker failed. Uncertain submissions require review.'))
   .finally(() => { activeRetry = undefined; });
 };
 const pruneTimer = setInterval(() => {
  if (stopping || activePrune) return;
  activePrune = options.prune().then(() => {}, () => {
   options.log.error({event:'prune_failed'}, 'MongoDB cleanup failed.');
  }).finally(() => { activePrune = undefined; });
 }, 15 * 60000);
 pruneTimer.unref();
 const retryTimer = options.workerEnabled ? setInterval(tick, options.retryPollMs) : undefined;
 retryTimer?.unref();
 options.log.info({event:'retry_worker_configured', enabled:options.workerEnabled}, 'Delivery retry worker configured.');
 tick();
 return {
  stop(signal: string): Promise<boolean> {
   if (shutdown) return shutdown;
   stopping = true;
   clearInterval(pruneTimer);
   if (retryTimer) clearInterval(retryTimer);
   options.log.info({event:'shutdown_started', signal, timeoutMs:options.shutdownTimeoutMs}, 'Finishing active work before shutdown.');
   shutdown = (async () => {
    let deadline: ReturnType<typeof setTimeout> | undefined;
    // Keep this timer referenced so a stuck shutdown still reaches its deadline.
    const expired = new Promise<boolean>(resolve => {
     deadline = setTimeout(() => {
      options.log.error({event:'shutdown_timeout'}, 'Shutdown deadline reached. In-flight submissions may require review.');
      resolve(false);
     }, options.shutdownTimeoutMs);
    });
    const drained = (async () => {
     try {
      // HTTP may itself create a retry record, so keep MongoDB available until both finish.
      await Promise.all([options.closeHttp(), activeRetry, activePrune]);
      await options.closeStore();
      options.log.info({event:'shutdown_completed'}, 'Active work completed and MongoDB closed.');
      return true;
     } catch {
      options.log.error({event:'shutdown_failed'}, 'Shutdown failed. In-flight submissions may require review.');
      return false;
     }
    })();
    try { return await Promise.race([drained, expired]); }
    finally { if (deadline) clearTimeout(deadline); }
   })();
   return shutdown;
  },
 };
}
