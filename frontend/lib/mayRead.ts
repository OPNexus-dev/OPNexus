import { api } from "@/lib/api";

// Does the signed-in account hold this right? For the background questions that need no page of their own (the approval badge, the
// "Blueprints" switch, the rule lifecycle switch): a role without the right would only collect a 403 per question (a red line in the browser
// console of every page). Unknown (older server, no answer) counts as "may": the server decides anyway.

const MAX_AGE_MS = 60_000;
let cache: { at: number; held: Promise<ReadonlySet<string> | null> } | null = null;

function held(): Promise<ReadonlySet<string> | null> {
  if (cache && Date.now() - cache.at < MAX_AGE_MS) return cache.held;
  const promise = Promise.resolve()
    .then(() => api.me())
    .then((state) => (state.permissions === undefined ? null : new Set<string>(state.permissions)))
    .catch(() => {
      cache = null;
      return null;
    });
  cache = { at: Date.now(), held: promise };
  return promise;
}

export async function mayRead(permission: string): Promise<boolean> {
  const permissions = await held();
  return permissions === null || permissions.has(permission);
}

/** Sign-in, sign-out, tests: the next account may hold something else. */
export function forgetMayRead(): void {
  cache = null;
}
