export type Fields = Record<string, string>;
export type Challenge = { challenge_id: string; expires_at: string; next_resend_at: string };
const challengeKey = "vernal.registration.challenge";
export function challengeFrom(value: Partial<Challenge> | null): Challenge {
  if (!value || typeof value.challenge_id !== "string" ||
      !/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(value.challenge_id) ||
      !Number.isFinite(Date.parse(value.expires_at || "")) || !Number.isFinite(Date.parse(value.next_resend_at || "")))
    throw new Error("The server returned an incomplete verification challenge.");
  return { challenge_id: value.challenge_id, expires_at: value.expires_at!, next_resend_at: value.next_resend_at! };
}
let memory: Challenge | null = null;
export function remember(value: Challenge | null) {
  memory = value;
  try {
    if (value) sessionStorage.setItem(challengeKey, JSON.stringify(value));
    else sessionStorage.removeItem(challengeKey);
  } catch { /* The current tab can continue in memory. */ }
}
export function recall() {
  if (memory) return memory;
  try { return challengeFrom(JSON.parse(sessionStorage.getItem(challengeKey) || "null")); }
  catch { return null; }
}
export class RegistrationError extends Error {
  fields: Fields;
  retryAfter: number;
  constructor(message: string, fields: Fields = {}, retryAfter = 0) {
    super(message);
    this.fields = fields;
    this.retryAfter = retryAfter;
  }
}
export async function submitRegistration(action: "register" | "verify-registration" | "resend-registration-otp", body: object) {
  const options = { cache: "no-store", credentials: "include" } as const;
  const csrf = await fetch("/api/auth/csrf", options);
  const token = csrf.ok && (await csrf.json()).csrf_token;
  if (typeof token !== "string" || !token) throw new Error("Could not start a secure request. Please try again.");
  const reply = await fetch("/api/auth/" + action, { ...options, method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify(body) });
  const data = await reply.json().catch(() => null);
  if (reply.status === (action === "register" ? 201 : 200) && typeof data?.message === "string") return data;
  const fields: Fields = {};
  const detail = data?.detail;
  let message = typeof detail === "string" ? detail : data?.message || "We could not complete your request. Please try again.";
  if (Array.isArray(detail)) {
    for (const issue of detail) {
      const key = issue.loc?.filter((part: unknown) => part !== "body").join(".");
      if (key) fields[key] = key === "name_extension" && issue.type === "extra_forbidden"
        ? "The registration service does not yet support saving a name extension." : issue.msg;
      else {
        const reason = String(issue.msg || "");
        if (/passwords? (?:do not|must) match/i.test(reason)) fields.password_confirmation = reason;
        else if (/privacy|consent/i.test(reason)) fields.privacy_consent = reason;
        else if (/three|distinct|different questions/i.test(reason)) fields.security_questions = reason;
        else message = reason;
      }
    }
  } else if (typeof detail?.field === "string") fields[detail.field] = detail.message;
  if (action === "register" && reply.status === 409) {
    message = "An account already uses this username or email address. Choose different details or log in.";
    if (!Object.keys(fields).length) {
      fields.username = "Check this username or email address.";
      fields.email = "Check this username or email address.";
    }
  }
  if (action === "register" && reply.status === 400) fields.captcha_token = message;
  throw new RegistrationError(message, fields, Number(reply.headers.get("Retry-After")) || 0);
}

export const questions = [
  "What was the name of your first pet?", "Who was your best friend in elementary school?",
  "Who was your favorite teacher in high school?", "What is your mother's maiden first name?",
  "What street did you live on in Grade 1?", "What was the first song you learned by heart?",
  "What was the name of your elementary school?", "What dish did you cook for the first time?",
];
export function ageOnManilaDate(birth: string, now = Date.now()) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(birth)) return null;
  const ms = Date.parse(birth);
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0,10) !== birth) return null;
  const today = new Date(now + 8 * 3600000).toISOString().slice(0,10);
  return Number(today.slice(0,4)) - Number(birth.slice(0,4)) - Number(today.slice(5) < birth.slice(5));
}
const symbol = /[\p{P}\p{S}]/u;
export function strength(password: string) {
  const length = Array.from(password).length;
  const count = [/\p{Lowercase}/u, /\p{Uppercase}/u, /\p{Nd}/u, symbol].filter(re => re.test(password)).length;
  if (!symbol.test(password) || length > 64 || length < 8 || (count < 3 && !(length >= 12 && count >= 2))) return "Weak";
  return count >= 3 && length >= 12 ? "Strong" : "Medium";
}

export const initialForm = {
  first_name: "", middle_initial: "", family_name: "", birthdate: "", username: "", email: "", password: "",
  password_confirmation: "", security_questions: Array.from({ length: 3 }, () => ({ question_number: 0, answer: "" })),
  privacy_consent: false, website: "",
};
export type FormData = typeof initialForm;
export function validate(step: number, form: FormData, token: string): Fields {
  const errors: Fields = {};
  if (step === 1) {
    for (const key of ["first_name", "family_name"] as const) {
      const name = form[key];
      if (Array.from(name).length < 2 || Array.from(name).length > 50) errors[key] = "Enter 2–50 characters.";
      else if (/\p{Nd}/u.test(name)) errors[key] = "Numbers are not allowed in this name.";
      else if (/[^\p{L} ]/u.test(name)) errors[key] = "Special characters are not allowed in this name.";
      else if (name.includes("  ") || name.trim() !== name) errors[key] = "Use single spaces between words and no surrounding spaces.";
      else if (/(.)\1\1/iu.test(name)) errors[key] = "Three consecutive identical letters are not allowed.";
      else if (name === name.toUpperCase()) errors[key] = "Do not use all capital letters.";
      else if (name.split(" ").some(word => word !== word[0].toUpperCase() + word.slice(1).toLowerCase()))
        errors[key] = "Capitalize only the first letter of each word.";
    }
    if (form.middle_initial && (!/^\p{L}$/u.test(form.middle_initial) || form.middle_initial.toUpperCase().length !== 1)) errors.middle_initial = "Enter one letter only.";
    const age = ageOnManilaDate(form.birthdate);
    if (age === null) errors.birthdate = "Enter a valid birthdate.";
    else if (age < 0) errors.birthdate = "Birthdate cannot be in the future.";
    else if (age < 18) errors.birthdate = "You must be at least 18 years old to register.";
  }
  if (step === 2) {
    if (!/^[A-Za-z][A-Za-z0-9]{5,19}$/.test(form.username)) errors.username = "Use 6–20 letters and digits, starting with a letter.";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email) || form.email.length > 100) errors.email = "Enter a valid email address of up to 100 characters.";
    const size = Array.from(form.password).length;
    if (size < 8 || size > 64) errors.password = "Use 8–64 characters.";
    else if (!symbol.test(form.password)) errors.password = "Include a symbol, such as !, #, or @.";
    else if (strength(form.password) === "Weak") errors.password = "Add another character type or use at least 12 characters.";
    if (form.password_confirmation !== form.password || !form.password_confirmation) errors.password_confirmation = "Passwords do not match.";
  }
  if (step === 3) {
    const selected = new Set<number>();
    form.security_questions.forEach((q, i) => {
      if (!questions[q.question_number - 1] || selected.has(q.question_number))
        errors["security_questions." + i + ".question_number"] = "Select a different question.";
      selected.add(q.question_number);
      if (!/^\p{L}+(?: \p{L}+)*$/u.test(q.answer) || Array.from(q.answer).length < 2 || Array.from(q.answer).length > 50)
        errors["security_questions." + i + ".answer"] = "Use 2–50 letters with single spaces between words.";
    });
    if (!form.privacy_consent) errors.privacy_consent = "Please read and agree to the Privacy Notice.";
    if (!token) errors.captcha_token = "Complete the security check.";
  }
  return errors;
}

export async function checkRegistrationAvailability(username: string, email: string, captcha_token: string) {
  const options = { cache: "no-store", credentials: "include" } as const;
  const csrf = await fetch("/api/auth/csrf", options);
  const token = csrf.ok && (await csrf.json()).csrf_token;
  if (!token) throw new Error("Could not start a secure request. Please try again.");
  const response = await fetch("/api/auth/registration-availability", { ...options, method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": token }, body: JSON.stringify({ username, email, captcha_token }) });
  const data = await response.json().catch(() => null);
  if (!response.ok || typeof data?.username !== "boolean" || typeof data?.email !== "boolean") {
    throw new RegistrationError(typeof data?.detail === "string" ? data.detail : "Could not check account availability. Please try again.", {}, Number(response.headers.get("Retry-After")) || 0);
  }
  const fields: Fields = {};
  if (data.username) fields.username = "This username is already registered. Choose another.";
  if (data.email) fields.email = "An account already uses this email address.";
  return fields;
}
