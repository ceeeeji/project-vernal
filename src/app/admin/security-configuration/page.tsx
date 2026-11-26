import { VaultSessionGate } from "../../../components/vernal/VaultSessionGate";

export const dynamic = "force-dynamic";
export const metadata = { title: "Security Configuration | vernal" };

export default function SecurityConfigurationPage() {
  return <VaultSessionGate admin />;
}
