import { VaultSessionGate } from "../../components/vernal/VaultSessionGate";

export const dynamic = "force-dynamic";
export const metadata = { title: "Personal vault | vernal" };

export default function VaultPage() {
  return <VaultSessionGate />;
}
