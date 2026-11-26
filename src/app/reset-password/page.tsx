import { RecoveryPanel } from "../../components/vernal/RecoveryPanel";

export const dynamic = "force-dynamic";
export const metadata = { title: "Reset password | vernal", referrer: "no-referrer" as const, robots: { index: false } };

export default function ResetPasswordPage() {
  return <RecoveryPanel reset />;
}
