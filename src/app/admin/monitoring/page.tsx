import { VaultSessionGate } from "../../../components/vernal/VaultSessionGate";

export const dynamic = "force-dynamic";
export const metadata = { title: "Security monitoring | vernal" };
export default function MonitoringPage() { return <VaultSessionGate admin monitoring />; }
