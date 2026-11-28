"use client";
import Link from "next/link";
import { useCountdown } from "../../lib/use-countdown";
import { useRouter } from "next/navigation";
import { useState, useRef, type FormEvent } from "react";
import { ageOnManilaDate, challengeFrom, checkRegistrationAvailability, initialForm, questions, RegistrationError, remember,
  strength, submitRegistration, validate, type Fields, type FormData } from "../../lib/registration";
import { PasswordField } from "./PasswordField";
import { RegistrationCaptcha } from "./RegistrationCaptcha";
import { AuthTour } from "./AuthTour";
import { Shell } from "./Shell";
import "./registration.css";

const examples = { first_name: "e.g. Maria", family_name: "e.g. Santos", username: "e.g. maria26", email: "name@example.com", birthdate: "YYYY-MM-DD" };
const titles = ["Personal information", "Account information", "Security & consent"];
function fieldStep(key: string) {
  if (["first_name", "family_name", "middle_initial", "name_extension", "birthdate"].includes(key)) return 1;
  if (["username", "email", "password", "password_confirmation"].includes(key)) return 2;
  return 3;
}
export function RegistrationPanel() {
  const router = useRouter();
  const [form, setForm] = useState(initialForm);
  const [step, setStep] = useState(1);
  const [errors, setErrors] = useState<Fields>({});
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const [retryAt, setRetryAt] = useState(0);
  const wait = useCountdown(retryAt);
  const [token, setToken] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [answerVisibility, setAnswerVisibility] = useState([false, false, false]);
  function change<K extends keyof FormData>(key: K, value: FormData[K]) {
    setForm(old => ({ ...old, [key]: value }));
  }
  function updateQuestion(index: number, patch: Partial<FormData["security_questions"][number]>) {
    change("security_questions", form.security_questions.map((q,i) => i === index ? { ...q, ...patch } : q));
  }
  function showErrors(fields: Fields) {
    setErrors(fields);
    const first = Object.keys(fields).sort((a,b) => fieldStep(a) - fieldStep(b))[0];
    if (first) {
      setStep(fieldStep(first));
      requestAnimationFrame(() => document.getElementById(first)?.focus());
    }
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (lock.current || (step >= 2 && Date.now() < retryAt)) return;
    setMessage("");
    const problems = validate(step, form, token);
    showErrors(problems);
    if (Object.keys(problems).length) return;
    if (step === 1) { setStep(2); return; }
    if (step === 2) {
      if (!token) { setMessage("Complete the security check before continuing."); return; }
      lock.current = true; setBusy(true);
      try {
        const fields = await checkRegistrationAvailability(form.username, form.email, token);
        showErrors(fields);
        if (Object.keys(fields).length) setMessage("An account already uses these registration details. Check the highlighted fields or log in.");
        else setStep(3);
      } catch (error) {
        if (error instanceof RegistrationError && error.retryAfter) setRetryAt(Date.now() + error.retryAfter * 1000);
        setMessage(error instanceof Error ? error.message : "Unable to check account availability.");
      } finally { setToken(""); setAttempt(n => n + 1); lock.current = false; setBusy(false); }
      return;
    }
    const submissionToken = token;
    setToken("");
    lock.current = true;
    setBusy(true);
    try {
      const reply = await submitRegistration("register", { ...form, captcha_token: submissionToken });
      remember(challengeFrom(reply));
      setForm(initialForm);
      router.replace("/verify/registration");
    } catch (error) {
      setToken(""); setAttempt(n => n + 1);
      if (error instanceof RegistrationError) {
        showErrors(error.fields);
        if (error.retryAfter > 0) setRetryAt(Date.now() + error.retryAfter * 1000);
      }
      setMessage(error instanceof Error ? error.message : "Registration could not be completed.");
      lock.current = false; setBusy(false);
    }
  }
  function feedback(key: string) {
    return errors[key] && <small role="alert" className="vn-error" id={key + "-error"}>{errors[key]}</small>;
  }
  function input(key: "first_name" | "family_name" | "username" | "birthdate" | "email", label: string, type: string, autoComplete: string) {
    return <div><label htmlFor={key}>{label} <em className="vr-mark">*</em></label><input placeholder={examples[key]} id={key} type={type} value={form[key]} required autoComplete={autoComplete}
      onChange={e => { const value = e.target.value; change(key,value); if (key === "first_name" || key === "family_name") { setErrors(old => { const next = {...old}; if (/[^\p{L} ]/u.test(value)) next[key] = "Use letters and spaces only."; else delete next[key]; return next; }); } }} aria-invalid={!!errors[key]} aria-describedby={errors[key] ? key + "-error" : undefined}/>{feedback(key)}</div>;
  }
  const age = ageOnManilaDate(form.birthdate);
  return <Shell section="register"><div className="vn-auth va-layout va-register">
    <AuthTour />
    <section className="vn-auth-panel"><h1>Create account<em>.</em></h1>
    <p className="vn-muted" aria-live="polite">Step {step} of 3 · {titles[step-1]}</p>
    <form noValidate onSubmit={submit}>
      {message && <div className="vn-feedback" role="alert"><strong>Registration needs attention</strong><span>{message}</span></div>}
      <fieldset disabled={busy} className="vr-fields" data-step={step}>
      {step === 1 && <><div className="vr-pair">{input("first_name","First name","text","given-name")}<div><label htmlFor="middle_initial">Middle initial <span className="vn-muted">(optional)</span></label><input id="middle_initial" autoComplete="additional-name" placeholder="e.g. A" maxLength={1} value={form.middle_initial} onChange={e => change("middle_initial",e.target.value.toUpperCase())} aria-invalid={!!errors.middle_initial}/>{feedback("middle_initial")}</div></div>
        {input("family_name","Last name","text","family-name")}
        <div className="vr-pair">{input("birthdate","Birthdate","date","bday")}<div><label htmlFor="age">Age</label><input id="age" placeholder="Calculated from birthdate" value={age !== null && age >= 0 ? age : ""} readOnly /></div></div></>}
      {step === 2 && <><div className="vr-pair">{input("username","Username","text","username")}{input("email","Email address","email","email")}</div>
        <div className="vr-pair"><div><PasswordField id="password" label="Password *" autoComplete="new-password" value={form.password} onChange={v => change("password",v)} error={errors.password}/>
        <small className="vn-muted">8–64 characters, including a symbol.</small>
        {form.password && <small className="vr-strength" data-strength={strength(form.password)}>Password strength · {strength(form.password)}</small>}</div>
        <div><PasswordField id="password_confirmation" label="Confirm password *" autoComplete="new-password" value={form.password_confirmation} onChange={v => change("password_confirmation",v)} error={errors.password_confirmation}/></div></div>
        <div><p className="vn-muted">Complete the security check to verify that your username and email are available.</p><RegistrationCaptcha key={attempt} action="registration_availability" onToken={setToken}/></div></>}
      {step === 3 && <>{form.security_questions.map((q,i) => {
        const prefix = "security_questions." + i;
        return <div key={i} className="vr-question"><div><label htmlFor={prefix+".question_number"}>Security question {i+1} <em className="vr-mark">*</em></label>
          <select id={prefix+".question_number"} value={q.question_number} required onChange={e => updateQuestion(i,{question_number:Number(e.target.value), answer:""})}>
            <option value={0}>Choose a question</option>{questions.map((text,index) => <option key={index} value={index+1}
              disabled={form.security_questions.some((s,j) => j !== i && s.question_number === index+1)}>{text}</option>)}</select>
          {feedback(prefix+".question_number")}</div><div><label htmlFor={prefix+".answer"}>Answer {i+1} <em className="vr-mark">*</em></label>
          <div className="vn-password"><input id={prefix+".answer"} type={answerVisibility[i] ? "text" : "password"} autoComplete="off" placeholder={["e.g. Milo","e.g. Ana","e.g. Reyes","e.g. Elena","e.g. Mabini","e.g. Lullaby","e.g. Central Elementary","e.g. Adobo"][q.question_number-1] || "Enter your answer"} required value={q.answer} onChange={e => updateQuestion(i,{answer:e.target.value})}/><button type="button" className="vn-eye" aria-label={`${answerVisibility[i] ? "Hide" : "Show"} answer ${i+1}`} aria-pressed={answerVisibility[i]} onClick={() => setAnswerVisibility(old => old.map((v,j) => j===i ? !v : v))}>{answerVisibility[i] ? "Hide" : "Show"}</button></div>{feedback(prefix+".answer")}</div></div>;
      })}{feedback("security_questions")}

      <label className="vr-consent"><input id="privacy_consent" type="checkbox" checked={form.privacy_consent} onChange={e => change("privacy_consent",e.target.checked)}/> <span><em className="vr-mark" aria-hidden="true">*</em> I have read the <a href="/privacy" target="_blank" rel="noopener noreferrer">Privacy Notice</a> and agree to the collection and processing of my personal data in accordance with the Data Privacy Act of 2012 (RA 10173).</span></label>{feedback("privacy_consent")}
      <p className="vr-terms">Please also review the <a href="/terms" target="_blank" rel="noopener noreferrer">Terms of Service</a>.</p>
      <div hidden><label>Website<input tabIndex={-1} autoComplete="off" name="website" value={form.website} onChange={e => change("website",e.target.value)}/></label></div>
      <div id="captcha_token" tabIndex={-1}><RegistrationCaptcha action="registration" key={attempt} onToken={setToken}/>{feedback("captcha_token")}</div></>}
    </fieldset><div className="vn-auth-actions vr-actions">
      <button className="vn-btn vn-primary" disabled={busy || (step >= 2 && wait > 0) || (step === 2 && !token)}>{busy ? (step === 2 ? "Checking availability…" : "Creating account…") : wait && step >= 2 ? `Try again in ${wait}s` : step < 3 ? "Continue" : "Create account"}</button>
      {step > 1 && <button type="button" className="vn-btn vn-secondary vr-back" disabled={busy} onClick={() => { setToken(""); setStep(step-1); setErrors({}); setMessage(""); }}>Back</button>}
    </div></form><div className="vn-alternate">Already have an account? <Link href="/login">Log in</Link></div></section></div></Shell>;
}
