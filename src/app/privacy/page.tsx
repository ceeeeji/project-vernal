import { Shell } from "../../components/vernal/Shell";

export const metadata = { title: "Registration privacy notice | vernal" };
export default function PrivacyPage() {
  return <Shell section="register"><article className="vn-auth-panel">
    <h1>Registration privacy notice<em>.</em></h1>
    <p>Your first name, optional middle initial and last name identify your account profile. Your birthdate is used to check that you are at least 18. Your username identifies your login, and your email address receives verification codes.</p>
    <p>Your password is used for sign-in. The three questions and answers support account recovery. The registration service also receives your consent choice and a Cloudflare Turnstile token to check for automated submissions.</p>
    <p>While you complete this form, vernal keeps your password and security answers in page memory. After submission, this tab retains the pending challenge identifier and timing information so you can refresh the verification screen. The code you enter stays in page memory.</p>
  </article></Shell>;
}
