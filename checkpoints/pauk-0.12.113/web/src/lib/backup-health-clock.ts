type TimerHost = Pick<Window, "setTimeout" | "clearTimeout" | "addEventListener" | "removeEventListener">;
type Page = Pick<Document, "visibilityState" | "addEventListener" | "removeEventListener">;

export function watchBackupHealth(
  checkedAt: number, expiries: number[], onAge: (at: number) => void, refresh: () => void,
  page: Page = document, host: TimerHost = window, wall = Date.now, monotonic = () => performance.now(),
) {
  // The server sets absolute time. Client clocks only measure elapsed time,
  // covering sleep and backwards changes of the device clock.
  const started = wall(), origin = monotonic();
  let elapsed = 0, nextRefresh = 60_000, cursor = 0;
  let timer: number | undefined;
  function tick(resume = false) {
    host.clearTimeout(timer);
    elapsed = Math.max(elapsed, wall() - started, Math.floor(monotonic() - origin));
    const at = checkedAt + elapsed;
    if (cursor < expiries.length && at >= expiries[cursor]) {
      while (cursor < expiries.length && expiries[cursor] <= at) cursor++;
      onAge(at);
    }
    if (page.visibilityState !== "visible") return;
    if (resume || elapsed >= nextRefresh) {
      nextRefresh = elapsed + 60_000;
      refresh();
    }
    const untilExpiry = cursor < expiries.length ? expiries[cursor] - at : Infinity;
    timer = host.setTimeout(() => tick(), Math.max(1, Math.min(nextRefresh - elapsed, untilExpiry)));
  }
  function resume() { tick(true); }
  function show(event: PageTransitionEvent) { if (event.persisted) resume(); }
  page.addEventListener("visibilitychange", resume);
  host.addEventListener("pageshow", show);
  host.addEventListener("online", resume);
  tick();
  return () => {
    host.clearTimeout(timer);
    page.removeEventListener("visibilitychange", resume);
    host.removeEventListener("pageshow", show);
    host.removeEventListener("online", resume);
  };
}
