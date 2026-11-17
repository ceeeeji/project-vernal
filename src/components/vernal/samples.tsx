export const samples = [
  { name: "GitHub", mark: "GH", tone: "violet", website: "github.com", username: "personal@example.com" },
  { name: "Figma", mark: "Fi", tone: "peach", website: "figma.com", username: "design@example.com" },
];

export function Mark({ children, tone }: { children: string; tone: string }) {
  return <span className={`vn-mark vn-${tone}`} aria-hidden="true">{children}</span>;
}
