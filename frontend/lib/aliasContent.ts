/**
 * When do two alias contents mean the same? The order of the entries of an alias has no meaning (GitHub issue #9): the same entries, each as often, in any order.
 * Nothing else counts as equal, "!x" and "x" are different entries, and a content that holds an entry both plain and negated keeps its order (it contradicts
 * itself). Twin of `backend/app/services/alias_content.py`.
 */
export function aliasContentKey(content: string | null | undefined): string {
  const lines = (content ?? "").split("\n").map((line) => line.trim()).filter(Boolean);
  const plain = new Set(lines.filter((line) => !line.startsWith("!")));
  const contradicts = lines.some((line) => line.startsWith("!") && plain.has(line.slice(1).trim()));
  return (contradicts ? lines : [...lines].sort()).join("\n");
}
