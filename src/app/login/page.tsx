import { AuthPanel } from "../../components/vernal/AuthPanel";

export const metadata = { title: "Log in | vernal" };

export default function LoginPage() {
  return <AuthPanel mode="login" />;
}
