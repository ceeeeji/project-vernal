"use client";

import { useState } from "react";

type Props = {
  id: string;
  label: string;
  autoComplete: "current-password" | "new-password";
  value: string;
  onChange: (value: string) => void;
  error?: string;
};

export function PasswordField({ id, label, autoComplete, value, onChange, error }: Props) {
  const [visible, setVisible] = useState(false);
  const action = visible ? "Hide" : "Show";

  return (
    <>
      <label htmlFor={id}>{label.endsWith(" *") ? <>{label.slice(0,-2)} <em className="vr-mark">*</em></> : label}</label>
      <div className="vn-password">
        <input
          id={id}
          type={visible ? "text" : "password"}
          placeholder={label.toLowerCase().includes("confirm") ? "Re-enter your password" : autoComplete === "current-password" ? "Enter your password" : id === "password" ? "8–64 characters, including a symbol" : "Enter your new password"}
          autoComplete={autoComplete}
          value={value}
          onChange={event => onChange(event.target.value)}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? `${id}-error` : undefined}
        />
        <button
          type="button"
          className="vn-eye"
          aria-label={`${action} ${id === "confirm" ? "password confirmation" : "password"}`}
          aria-controls={id}
          title={`${action} password`}
          onClick={() => setVisible(previous => !previous)}
        >
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            {visible ? (
              <>
                <path d="M3 3l18 18M10.6 5.5c.5-.1.9-.1 1.4-.1 4.1 0 7.5 2.7 10 6.6a18 18 0 0 1-3 3.6M6.2 6.9A19 19 0 0 0 2 12c2.5 3.9 5.9 6.6 10 6.6 1.8 0 3.4-.5 4.8-1.3"/>
              </>
            ) : (
              <>
                <path d="M2 12s3.5-6.6 10-6.6S22 12 22 12s-3.5 6.6-10 6.6S2 12 2 12Z"/>
                <circle cx="12" cy="12" r="2.7"/>
              </>
            )}
          </svg>
        </button>
      </div>
      {error && <small id={`${id}-error`} className="vn-error">{error}</small>}
    </>
  );
}
