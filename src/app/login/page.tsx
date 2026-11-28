import { AuthPanel } from "../../components/vernal/AuthPanel";

export const metadata = { title: "Log in | vernal" };

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ passwordChanged?: string }> }) {
  const params = await searchParams;
  return <AuthPanel mode="login" passwordChanged={params.passwordChanged === "1"} />;
}
