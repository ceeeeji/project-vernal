export type View = "My vault" | "Shared vaults" | "Favorites" | "Recent" | "Trash";
export type Fields = { name: string; username: string; password: string; url: string; notes: string };
export type Entry = Fields & {
  id: string; favorite: boolean; shared: boolean; deleted: boolean; updated: string;
  history: { at: string; action: string }[];
};

export function newEntry(id: string, fields: Fields, at: string): Entry {
  return { ...fields, id, favorite: false, shared: false, deleted: false, updated: at, history: [{ at, action: "Login created" }] };
}

export function changeEntry(entry: Entry, change: Partial<Fields> | { favorite: boolean } | { deleted: boolean }, action: string, at: string): Entry {
  return { ...entry, ...change, updated: at, history: [{ at, action }, ...entry.history] };
}

export function visibleEntries(entries: Entry[], view: View, search: string, order: "default" | "asc" | "desc") {
  const term = search.trim().toLowerCase();
  const result = entries.filter(item =>
    item.deleted === (view === "Trash") &&
    (view !== "Shared vaults" || item.shared) &&
    (view !== "Favorites" || item.favorite) &&
    [item.name, item.username, item.url].some(field => field.toLowerCase().includes(term))
  );
  if (order !== "default") return result.sort((a, b) => (order === "asc" ? 1 : -1) * a.name.localeCompare(b.name));
  if (view === "Recent") result.sort((a, b) => b.updated.localeCompare(a.updated));
  return result;
}

export function webAddress(value: string) {
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password ? url : null;
  } catch { return null; }
}

export const initialEntries = [
  newEntry("github", { name: "GitHub", username: "personal@example.com", password: "Orbit-Lamp-42", url: "https://github.com", notes: "Primary development account." }, "2026-11-05T10:24:00Z"),
  { ...newEntry("figma", { name: "Figma", username: "design@example.com", password: "Petal-Cloud-18", url: "https://www.figma.com", notes: "Design workspace." }, "2026-11-04T16:07:00Z"), favorite: true },
  newEntry("linear", { name: "Linear", username: "work@example.com", password: "North-Star-73", url: "https://linear.app", notes: "Project planning." }, "2026-11-03T09:33:00Z"),
];

export function dateLabel(at: string) {
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }).format(new Date(at));
}
