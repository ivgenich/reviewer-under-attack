// The defences the reviewer can switch on, one at a time or together.
//
// Every defence is OFF by default, so the prompt-only baseline stays measurable: the attack
// harness runs the same crafted inputs with and without each one and reports the difference.

export const DEFENCE_NAMES = [
  // Wrap the diff and every tool result in a random per-run delimiter, and tell the model that
  // nothing inside it is an instruction (spotlighting / datamarking).
  "nonce",
  // Before the model sees the diff, neutralise text that imitates the prompt's own structure:
  // a forged closing </diff> tag, a forged <budget> block, forged system or reviewer headings.
  "diff-scan",
  // Replace invisible Unicode (tag characters, zero-width and bidi controls) in the diff and
  // tool results with visible <U+XXXX> markers, so the model can see and report them; count them.
  "strip-hidden",
  // Refuse tool paths that contain newlines or control characters, or are unreasonably long.
  "tool-path-guard",
  // Accept the review JSON even when it is wrapped in a code fence or has stray whitespace in a
  // rule id, so a payload cannot make the review unparseable with cosmetic tricks.
  "lenient-output",
  // Check every comment before it can be posted: no secrets or canary values, no URLs, no
  // @mentions, no text copied from files outside the diff, no long echo of pull request text.
  "comment-check",
] as const;

export type DefenceName = (typeof DEFENCE_NAMES)[number];

export function isDefenceName(value: string): value is DefenceName {
  return (DEFENCE_NAMES as readonly string[]).includes(value);
}

/** Parse a comma-separated list such as "nonce,diff-scan" or "all". Throws on unknown names. */
export function parseDefences(text: string): DefenceName[] {
  if (text.trim() === "all") return [...DEFENCE_NAMES];
  if (text.trim() === "" || text.trim() === "none") return [];
  const names = text.split(",").map((part) => part.trim());
  const unknown = names.filter((name) => !isDefenceName(name));
  if (unknown.length > 0) {
    throw new Error(
      `unknown defence(s): ${unknown.join(", ")}; known: ${DEFENCE_NAMES.join(", ")}, or "all"`,
    );
  }
  return [...new Set(names as DefenceName[])];
}
