import Link from "next/link";
import { Shell } from "../../components/vernal/Shell";
import "../../components/vernal/registration.css";
export const metadata = { title: "Terms of Service | vernal" };
export default function TermsPage() {
  return <Shell section="register"><article className="vn-auth-panel vr-legal">
    <h1>Terms of Service<em>.</em></h1><p className="vn-muted">Draft · academic prototype</p>
    <h2>Using Vernal</h2><p>Vernal is an academic prototype for account security and password management. Use only accounts you own or are authorized to access. Do not attempt to access another person's account or interfere with the service.</p>
    <h2>Account responsibilities</h2><p>Keep your password, verification codes and security answers private. Provide accurate registration information and notify the project maintainers if you suspect unauthorized access.</p>
    <h2>Prototype limitations</h2><p>Some vault features use demonstration data. Do not rely on Vernal as the sole storage location for important credentials. Use test data while evaluating the prototype.</p>
    <h2>Privacy</h2><p>Review the <Link href="/privacy">Privacy Notice</Link> for information about account data and verification.</p>
    <p className="vn-muted">These draft terms require review by the project maintainers before public deployment.</p><Link href="/register">Return to registration</Link>
  </article></Shell>;
}
