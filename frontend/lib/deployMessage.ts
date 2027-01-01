// The message of a deployment in the roll-out dialogs: an error or a warning is red; that the object was taken over from the firewall or linked is only a note.
const NOTES: ReadonlySet<string> = new Set(["Von der Firewall übernommen", "Mit vorhandenem Objekt verknüpft"]);

export const deployMessageClass = (message: string): string => (NOTES.has(message) ? "text-slate-500" : "text-red-700");
