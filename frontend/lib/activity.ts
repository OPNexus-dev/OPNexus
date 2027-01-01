// The browser's side of the optional idle timeout (Settings > Sign-in). Pages poll the server, so a plain request says nothing
// about a person being there: a request carries ACTIVITY_HEADER only when there was input since the last one that carried it.
// The server says in IDLE_HEADER that the timeout is on; while it is off nothing here listens or sends anything.

export const ACTIVITY_HEADER = "X-OPNexus-Activity";
export const IDLE_HEADER = "X-OPNexus-Idle-Timeout";
/** A page that asks the server for nothing by itself (somebody typing into a long form) still reports its input this often. */
export const REPORT_EVERY_MS = 20_000;
export const SESSION_ENDED_EVENT = "opnexus:session-ended";
export const SECOND_FACTOR_EVENT = "opnexus:second-factor-required";
/** sessionStorage: the sign-in page says why it is shown (read once). */
export const IDLE_ENDED_KEY = "opnexus.signedOutIdle";

const INPUTS = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;

let on = false;
let pending = false;
let lastReport = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
let reporter: (() => unknown) | null = null;
let limit = 0;          // the timeout in milliseconds
let lastInput = 0;
let longPause = false;  // input came back after a pause as long as the timeout, and the server has not accepted it yet

export function idleTimeoutOn(): boolean {
  return on;
}

/** How pending input is reported when no other request does it (the API client registers a small one). */
export function setActivityReporter(report: () => unknown): void {
  reporter = report;
}

function onInput(): void {
  const now = Date.now();
  if (now - lastInput >= limit) longPause = true;
  lastInput = now;
  pending = true;
  if (timer !== undefined) return;
  timer = setTimeout(() => {
    timer = undefined;
    if (on && pending) reporter?.();
  }, Math.max(0, lastReport + REPORT_EVERY_MS - Date.now()));
}

/** Called with what the server said: the timeout is on (any number of seconds) or off (0). */
export function setIdleTimeout(seconds: number): void {
  const next = seconds > 0;
  if (next) limit = seconds * 1000;
  if (next === on || typeof window === "undefined") return;
  on = next;
  lastInput = Date.now();
  longPause = false;
  for (const name of INPUTS) {
    if (on) window.addEventListener(name, onInput, { capture: true, passive: true });
    else window.removeEventListener(name, onInput, { capture: true });
  }
  if (!on) {
    clearTimeout(timer);
    timer = undefined;
    pending = false;
    lastReport = 0;
  }
}

/** True when the request about to go out should carry the header; the input then counts as reported. */
export function takeActivity(): boolean {
  if (!on || !pending) return false;
  pending = false;
  lastReport = Date.now();
  return true;
}

/** The server took a request that carried the input: the session was still there after the pause. */
export function activityAccepted(): void {
  longPause = false;
}

/** True when nothing was typed or moved in this page for at least the timeout. A session never ends for idling earlier than that,
 *  so a session that ends while this is false ended for another reason (revoked, expired). */
export function idledOut(): boolean {
  return on && (longPause || Date.now() - lastInput >= limit);
}
