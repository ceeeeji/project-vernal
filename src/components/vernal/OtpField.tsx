"use client";
import "./otp-field.css";

/** One real text input for paste, autofill, selection, screen readers and mobile keyboards. */
export function OtpField({ id, value, onChange, disabled = false }: { id: string; value: string; onChange: (value: string) => void; disabled?: boolean }) {
  return <div className="vn-otp" data-disabled={disabled}>
    <div className="vn-otp-slots" aria-hidden="true">{Array.from({length: 6}, (_, i) => <span key={i} data-current={i === Math.min(value.length, 5)} data-filled={!!value[i]}>{value[i] || "·"}</span>)}</div>
    <input id={id} className="vn-otp-input" type="text" inputMode="numeric" autoComplete="one-time-code" spellCheck={false} pattern="[0-9]{6}" required aria-label="Six-digit verification code" disabled={disabled} value={value} onChange={e => onChange(e.target.value.replace(/[^0-9]/g, "").slice(0, 6))}/>
  </div>;
}
