import { PasswordChanged } from "../../components/vernal/PasswordChanged";

export const dynamic = "force-dynamic";
export const metadata = { title: "Password changed | vernal", referrer: "no-referrer" as const, robots: { index: false } };

export default function PasswordChangedPage() {
  return <PasswordChanged />;
}
