"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  AuthError,
  errorText,
  grantStatus,
  notifySessionChange,
  postAuth,
  saveLogin,
} from "../../lib/auth-flow";
import { challengeFrom, strength, type Challenge } from "../../lib/registration";
import { answerError, passwordError } from "../../lib/password-recovery";
import { useCountdown } from "../../lib/use-countdown";
import { PasswordField } from "./PasswordField";
import { RegistrationCaptcha } from "./RegistrationCaptcha";
import { Shell } from "./Shell";
import { AuthTour } from "./AuthTour";
import "./registration.css";

type Ticket = {
  recovery_id: string;
  expires_at: string;
  questions: { question_number: number; question: string }[];
};
function clock(s: number) {
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
}

export function RecoveryPanel({ reset = false }: { reset?: boolean }) {
  return (
    <Shell section="recovery">
      <div className="vn-auth va-layout">
        <AuthTour />
        <section className="vn-auth-panel">
          {reset ? <ChangePassword /> : <Recover />}
          <div className="vn-alternate">
            <Link href="/login">Back to login</Link>
          </div>
        </section>
      </div>
    </Shell>
  );
}

function Recover() {
  const [username, setUsername] = useState("");
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [question, setQuestion] = useState(0);
  const [answer, setAnswer] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [code, setCode] = useState("");
  const [resend, setResend] = useState(false);
  const [failures, setFailures] = useState(0);
  const [token, setToken] = useState("");
  const [generation, setGeneration] = useState(0);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [retryAt, setRetryAt] = useState(0);
  const lock = useRef(false);
  const router = useRouter();
  const expires = Date.parse(challenge?.expires_at || ticket?.expires_at || "") || 0;
  const next = Date.parse(challenge?.next_resend_at || "") || 0;
  const remaining = useCountdown(expires);
  const wait = useCountdown(next);
  const blocked = useCountdown(retryAt);
  const expired = !!expires && !remaining;
  const captcha = (!ticket && !challenge) || resend;

  function clearProof() {
    setToken("");
    setGeneration((n) => n + 1);
  }
  function restart() {
    setTicket(null);
    setChallenge(null);
    setCode("");
    setAnswer("");
    setConfirmation("");
    setResend(false);
    setQuestion(0);
    setFailures(0);
    clearProof();
    setStatus("");
    setError("");
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (
      lock.current ||
      Date.now() < retryAt ||
      (expires && Date.now() >= expires) ||
      (captcha && !token) ||
      (resend && Date.now() < next)
    )
      return;
    setError("");
    setStatus("");
    if (ticket) {
      const problem = answerError(answer, confirmation);
      if (problem) {
        setError(problem);
        return;
      }
    }
    lock.current = true;
    setBusy(true);
    if (captcha) clearProof();
    try {
      if (ticket) {
        const reply = await postAuth("recovery/answer", {
          recovery_id: ticket.recovery_id,
          question_number: question,
          answer,
          answer_confirmation: confirmation,
        });
        setChallenge(challengeFrom(reply));
        setTicket(null);
        setAnswer("");
        setConfirmation("");
      } else if (!challenge) {
        const reply: Ticket = await postAuth("forgot-password", { username, captcha_token: token });
        if (
          !reply?.recovery_id ||
          !Number.isFinite(Date.parse(reply.expires_at)) ||
          !reply.questions?.length
        )
          throw new Error("Incomplete recovery response");
        setTicket(reply);
        setQuestion(reply.questions[0].question_number);
      } else if (resend) {
        const reply = await postAuth("recovery/resend", {
          challenge_id: challenge.challenge_id,
          captcha_token: token,
        });
        setChallenge(challengeFrom(reply));
        setCode("");
        setResend(false);
        setFailures(0);
        setStatus("Use the code in your latest email.");
      } else {
        if (!/^\d{6}$/.test(code)) return;
        const reply = await postAuth("recovery/verify", {
          challenge_id: challenge.challenge_id,
          otp: code,
        });
        if (!Number.isFinite(Date.parse(reply?.expires_at))) throw new Error("Incomplete grant");
        setCode("");
        router.replace("/reset-password");
      }
    } catch (e) {
      if (e instanceof AuthError) {
        if (e.status === 429) {
          if (resend && challenge && e.retryAt && /requesting another code/i.test(e.message)) {
            setChallenge({
              ...challenge,
              next_resend_at: new Date(Math.max(next, e.retryAt)).toISOString(),
            });
          } else setRetryAt(e.retryAt);
        }
        if (ticket && (e.status === 401 || e.status === 429)) restart();
        if (challenge && e.status === 400 && !/captcha/i.test(e.message)) {
          setCode("");
          setFailures(failures + 1);
          if (resend || failures >= 2) restart();
        }
      }
      setError(errorText(e));
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  return (
    <>
      <h1>{ticket ? "Security question" : challenge ? "Verify your email" : "Forgot password?"}</h1>
      <p className="vn-muted">
        {expired
          ? "This verification has expired. Start recovery again."
          : ticket
            ? "Select one question and confirm your answer."
            : challenge
              ? "Enter your six-digit email code."
              : "Enter your vernal username to recover your account."}
      </p>
      {expired ? (
        <button className="vn-btn vn-primary" onClick={restart}>
          Restart recovery
        </button>
      ) : (
        <form onSubmit={submit}>
          {!ticket && !challenge && (
            <>
              <label htmlFor="recovery-user">Username</label>
              <input
                id="recovery-user"
                autoComplete="username"
                maxLength={255}
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter your username"
              />
            </>
          )}
          {ticket && (
            <>
              <label htmlFor="question">Security question</label>
              <select
                id="question"
                value={question}
                onChange={(e) => {
                  setQuestion(Number(e.target.value));
                  setAnswer("");
                  setConfirmation("");
                }}
              >
                {ticket.questions.map((q) => (
                  <option key={q.question_number} value={q.question_number}>
                    {q.question}
                  </option>
                ))}
              </select>
              <label htmlFor="answer">Answer</label>
              <input
                id="answer"
                placeholder="Enter your answer"
                required
                type="password"
                autoComplete="off"
                value={answer}
                onChange={(e) => setAnswer(e.target.value)}
              />
              <label htmlFor="answer-again">Confirm answer</label>
              <input
                id="answer-again"
                placeholder="Re-enter your answer"
                required
                type="password"
                autoComplete="off"
                value={confirmation}
                onChange={(e) => setConfirmation(e.target.value)}
              />
            </>
          )}
          {challenge && !resend && (
            <>
              <label htmlFor="recovery-otp">Verification code</label>
              <input
                id="recovery-otp"
                className="vn-code"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                required
                placeholder="000000"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              />
            </>
          )}
          {captcha && (
            <RegistrationCaptcha
              key={generation}
              action={resend ? "password_reset_resend" : "password_reset"}
              onToken={setToken}
            />
          )}
          {expires > 0 && <small>Expires in {clock(remaining)}</small>}
          <div className="vn-auth-actions">
            <button
              className="vn-btn vn-primary"
              disabled={busy || !!blocked || (captcha && !token) || (resend && !!wait)}
            >
              {busy
                ? "Please wait…"
                : blocked
                  ? `Try again in ${blocked}s`
                  : resend
                    ? "Send new code"
                    : challenge
                      ? "Verify code"
                      : "Continue"}
            </button>
            {challenge && (
              <button
                type="button"
                className="vn-resend"
                disabled={busy || (!resend && !!wait)}
                onClick={() => {
                  setResend(!resend);
                  clearProof();
                  setError("");
                }}
              >
                {resend ? "Back to verification" : wait ? `Resend in ${wait}s` : "Resend code"}
              </button>
            )}
          </div>
        </form>
      )}
      {error && <p role="alert">{error}</p>}
      {status && <p role="status">{status}</p>}
    </>
  );
}

function ChangePassword() {
  const [deadline, setDeadline] = useState(0);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [retryAt, setRetryAt] = useState(0);
  const [revision, setRevision] = useState(0);
  const lock = useRef(false);
  const router = useRouter();
  const remaining = useCountdown(deadline);
  const wait = useCountdown(retryAt);

  useEffect(() => {
    if (saved) return;
    let active = true;
    let sequence = 0;
    async function check() {
      const id = ++sequence;
      try {
        const grant = await grantStatus();
        if (!active || sequence !== id) return;
        const end = Date.parse(grant?.expires_at);
        if (grant?.authorized !== true || !(end > Date.now())) {
          router.replace("/forgot-password");
          return;
        }
        setDeadline(end);
        setError("");
      } catch (e) {
        if (!active || sequence !== id) return;
        setDeadline(0);
        if (e instanceof AuthError && e.status === 401) router.replace("/forgot-password");
        else {
          setError(errorText(e));
          if (e instanceof AuthError) setRetryAt(e.retryAt);
        }
      }
    }
    function hide() {
      ++sequence;
      setDeadline(0);
      setPassword("");
      setConfirm("");
    }
    function restore(e: PageTransitionEvent) {
      if (e.persisted) void check();
    }
    void check();
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", restore);
    return () => {
      active = false;
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", restore);
    };
  }, [revision, router, saved]);
  useEffect(() => {
    if (!saved && !deadline) return;
    const time = saved ? 3500 : Math.max(0, deadline - Date.now());
    const id = setTimeout(() => router.replace(saved ? "/login" : "/forgot-password"), time);
    return () => clearTimeout(id);
  }, [saved, deadline, router]);
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (lock.current || Date.now() >= deadline || Date.now() < retryAt) return;
    const issue = passwordError(password, confirm);
    if (issue) {
      setError(issue);
      return;
    }
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      const reply = await postAuth("recovery/change-password", {
        password,
        password_confirmation: confirm,
      });
      if (typeof reply?.message !== "string") throw new Error("Incomplete response");
      setPassword("");
      setConfirm("");
      saveLogin(null);
      notifySessionChange();
      setSaved(true);
    } catch (e) {
      if (e instanceof AuthError && e.status === 401) router.replace("/forgot-password");
      else {
        setError(errorText(e));
        if (e instanceof AuthError) setRetryAt(e.retryAt);
      }
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  if (saved)
    return (
      <>
        <h1>Password changed</h1>
        <p role="status">Your sessions have been signed out. Returning to login…</p>
      </>
    );
  return (
    <>
      <h1>Set a new password</h1>
      {deadline && remaining ? (
        <form onSubmit={submit}>
          <small>
            Use 8–64 characters, include a symbol, and choose a password different from your last three.
          </small>
          <PasswordField
            id="new-password"
            label="New password"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
          />
          {password && (
            <small className="vr-strength" data-strength={strength(password)}>
              Password strength · {strength(password)}
            </small>
          )}
          <PasswordField
            id="confirm"
            label="Confirm new password"
            autoComplete="new-password"
            value={confirm}
            onChange={setConfirm}
          />
          <small>Authorization expires in {clock(remaining)}</small>
          <button className="vn-btn vn-primary" disabled={!password || !confirm || busy || !!wait}>
            {wait ? `Try again in ${wait}s` : "Save new password"}
          </button>
        </form>
      ) : error ? (
        <button className="vn-btn" disabled={!!wait} onClick={() => setRevision((n) => n + 1)}>
          Retry verification
        </button>
      ) : (
        <p>Checking recovery authorization…</p>
      )}
      {error && <p role="alert">{error}</p>}
    </>
  );
}
