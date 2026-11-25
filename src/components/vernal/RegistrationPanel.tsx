"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, useRef, type FormEvent } from "react";
import { ageOnManilaDate, challengeFrom, initialForm, questions, RegistrationError, remember,
  strength, submitRegistration, validate, type Fields, type FormData } from "../../lib/registration";
import { PasswordField } from "./PasswordField";
import { RegistrationCaptcha } from "./RegistrationCaptcha";
import { AuthTour } from "./AuthTour";
import { Shell } from "./Shell";
import "./registration.css";

const examples = { first_name: "e.g. Maria", family_name: "e.g. Santos", username: "e.g. maria26", email: "e.g. maria@csucc.edu.ph", birthdate: "YYYY-MM-DD" };
const titles = ["Personal information", "Account information", "Security & consent"];
function fieldStep(key: string) {
  if (["first_name", "family_name", "name_extension", "birthdate"].includes(key)) return 1;
  if (["username", "email", "password", "password_confirmation"].includes(key)) return 2;
  return 3;
}
export function RegistrationPanel() {
  const router = useRouter();
  const [form, setForm] = useState(initialForm);
  const [extension, setExtension] = useState("");
  const [otherExtension, setOtherExtension] = useState("");
  const suffix = extension === "Other" ? otherExtension : extension;
  const [step, setStep] = useState(1);
  const [errors, setErrors] = useState<Fields>({});
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const [token, setToken] = useState("");
  const [attempt, setAttempt] = useState(0);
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
    if (lock.current) return;
    setMessage("");
    const problems = validate(step, form, token);
    if (step === 1 && extension === "Other" && !["I","II","III","IV","IX","X"].includes(otherExtension))
      problems.name_extension = "Enter I, II, III, IV, IX, or X.";
    showErrors(problems);
    if (Object.keys(problems).length) return;
    if (step < 3) { setStep(step + 1); return; }
    const submissionToken = token;
    setToken("");
    lock.current = true;
    setBusy(true);
    try {
      const reply = await submitRegistration("register", { ...form, ...(suffix ? { name_extension: suffix } : {}), captcha_token: submissionToken });
      remember(challengeFrom(reply));
      setForm(initialForm);
      router.replace("/verify/registration");
    } catch (error) {
      setToken(""); setAttempt(n => n + 1);
      if (error instanceof RegistrationError) showErrors(error.fields);
      setMessage(error instanceof Error ? error.message : "Registration could not be completed.");
      lock.current = false; setBusy(false);
    }
  }
  function feedback(key: string) {
    return errors[key] && <small role="alert" className="vn-error" id={key + "-error"}>{errors[key]}</small>;
  }
  function input(key: "first_name" | "family_name" | "username" | "birthdate" | "email", label: string, type: string, autoComplete: string) {
    return <div><label htmlFor={key}>{label} <em className="vr-mark">*</em></label><input placeholder={examples[key]} id={key} type={type} value={form[key]} required autoComplete={autoComplete}
      onChange={e => change(key,e.target.value)} aria-invalid={!!errors[key]} aria-describedby={errors[key] ? key + "-error" : undefined}/>{feedback(key)}</div>;
  }
  const age = ageOnManilaDate(form.birthdate);
  return <Shell section="register"><div className="vn-auth va-layout va-register">
    <AuthTour />
    <section className="vn-auth-panel"><h1>Create account<em>.</em></h1>
    <p className="vn-muted" aria-live="polite">Step {step} of 3 · {titles[step-1]}</p>
    <form noValidate onSubmit={submit}><fieldset disabled={busy} className="vr-fields" data-step={step}>
      {step === 1 && <><div className="vr-pair">{input("first_name","First name","text","given-name")}{input("family_name","Family name","text","family-name")}</div>
        <div className="vr-pair"><div><label htmlFor="name_extension">Name extension <em className="vr-mark">optional</em></label>
          <select id="name_extension" value={extension} autoComplete="honorific-suffix" onChange={e => setExtension(e.target.value)}>
            <option value="">None</option>{["Jr.","Sr.","Other"].map(x => <option key={x}>{x}</option>)}
          </select>{feedback("name_extension")}</div>
          {extension === "Other" && <div><label htmlFor="other-extension">Extension <em className="vr-mark">*</em></label>
            <input required id="other-extension" placeholder="e.g. III" value={otherExtension} onChange={e => setOtherExtension(e.target.value)}/></div>}</div>
        <div className="vr-pair">{input("birthdate","Birthdate","date","bday")}<div><label htmlFor="age">Age</label><input id="age" placeholder="Calculated from birthdate" value={age !== null && age >= 0 ? age : ""} readOnly /></div></div></>}
      {step === 2 && <><div className="vr-pair">{input("username","Username","text","username")}{input("email","Email address","email","email")}</div>
        <div className="vr-pair"><div><PasswordField id="password" label="Password *" autoComplete="new-password" value={form.password} onChange={v => change("password",v)} error={errors.password}/>
        {form.password && <small className="vr-strength" data-strength={strength(form.password)}>Password strength · {strength(form.password)}</small>}</div>
        <div><PasswordField id="password_confirmation" label="Confirm password *" autoComplete="new-password" value={form.password_confirmation} onChange={v => change("password_confirmation",v)} error={errors.password_confirmation}/></div></div></>}
      {step === 3 && <>{form.security_questions.map((q,i) => {
        const prefix = "security_questions." + i;
        return <div key={i} className="vr-question"><div><label htmlFor={prefix+".question_number"}>Security question {i+1} <em className="vr-mark">*</em></label>
          <select id={prefix+".question_number"} value={q.question_number} required onChange={e => updateQuestion(i,{question_number:Number(e.target.value), answer:""})}>
            <option value={0}>Choose a question</option>{questions.map((text,index) => <option key={index} value={index+1}
              disabled={form.security_questions.some((s,j) => j !== i && s.question_number === index+1)}>{text}</option>)}</select>
          {feedback(prefix+".question_number")}</div><div><label htmlFor={prefix+".answer"}>Answer {i+1} <em className="vr-mark">*</em></label>
          <input id={prefix+".answer"} type="password" autoComplete="off" placeholder={["e.g. Milo","e.g. Ana","e.g. Reyes","e.g. Elena","e.g. Mabini","e.g. Lullaby","e.g. Central Elementary","e.g. Adobo"][q.question_number-1] || "Enter your answer"} required value={q.answer} onChange={e => updateQuestion(i,{answer:e.target.value})}/>{feedback(prefix+".answer")}</div></div>;
      })}{feedback("security_questions")}
      
      <label className="vr-consent"><input id="privacy_consent" type="checkbox" checked={form.privacy_consent} onChange={e => change("privacy_consent",e.target.checked)}/> <span><em className="vr-mark" aria-hidden="true">*</em> I have read the <a href="/privacy" target="_blank" rel="noopener noreferrer">Privacy Notice</a> and agree to the collection and processing of my personal data in accordance with the Data Privacy Act of 2012 (RA 10173).</span></label>{feedback("privacy_consent")}
      <div hidden><label>Website<input tabIndex={-1} autoComplete="off" name="website" value={form.website} onChange={e => change("website",e.target.value)}/></label></div>
      <div id="captcha_token" tabIndex={-1}><RegistrationCaptcha action="registration" key={attempt} onToken={setToken}/>{feedback("captcha_token")}</div></>}
    </fieldset><div className="vn-auth-actions vr-actions">
      {message && <small role="alert">{message}</small>}
      <button className="vn-btn vn-primary" disabled={busy}>{step < 3 ? "Continue" : busy ? "Creating account…" : "Create account"}</button>
      {step > 1 && <button type="button" className="vn-resend" disabled={busy} onClick={() => { setToken(""); setStep(step-1); setErrors({}); setMessage(""); }}>Back</button>}
    </div></form><div className="vn-alternate">Already have an account? <Link href="/login">Log in</Link></div></section></div></Shell>;
}
