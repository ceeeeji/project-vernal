export const alphabets = {
  Uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  Lowercase: "abcdefghijklmnopqrstuvwxyz",
  Numbers: "0123456789",
  Symbols: "!@#$%^&*()-_=+[]{}:;,.?",
} as const;

export type CharacterGroup = keyof typeof alphabets;
export const allGroups = Object.keys(alphabets) as CharacterGroup[];
export const minLength = 12;
export const maxLength = 64;

export function generatePassword(length: number, selected: readonly CharacterGroup[]): string {
  if (!Number.isInteger(length) || length < minLength || length > maxLength) {
    throw new RangeError("Choose a length from 12 to 64.");
  }
  const groups = allGroups.filter(group => selected.includes(group)).map(group => alphabets[group]);
  if (!groups.length) throw new RangeError("Choose at least one character type.");
  const alphabet = groups.join("");
  // Discard the uneven tail so each character has the same probability.
  const limit = 256 - (256 % alphabet.length);
  const bytes = new Uint8Array(length * 2);
  for (;;) {
    let candidate = "";
    while (candidate.length < length) {
      crypto.getRandomValues(bytes);
      for (const byte of bytes) {
        if (byte < limit) candidate += alphabet[byte % alphabet.length];
        if (candidate.length === length) break;
      }
    }
    if (groups.every(group => [...candidate].some(char => group.includes(char)))) return candidate;
  }
}
