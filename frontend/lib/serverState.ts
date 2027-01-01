/** Does the OPNexus server answer (1.48 A2)? The API client reports here; the banner on every page reads it. */
export interface ServerState { down: boolean; lastAnswer: number | null }

let state: ServerState = { down: false, lastAnswer: null };
const listeners = new Set<() => void>();

function set(next: ServerState): void {
  const changed = next.down !== state.down;
  state = next;
  if (changed) listeners.forEach((listener) => listener());      // the time of the last answer alone redraws nothing
}

export const serverState = (): ServerState => state;
export const serverAnswered = (): void => set({ down: false, lastAnswer: Date.now() });
export const serverSilent = (): void => set({ down: true, lastAnswer: state.lastAnswer });
export function subscribeServerState(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}
