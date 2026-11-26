"use client";
import { useEffect, useRef, useState } from "react";
import { AuthError, errorText, privateNote } from "../../lib/auth-flow";
import { useCountdown } from "../../lib/use-countdown";

type Note = { note: string; updated_at: string | null };
function readNote(data: Note | null) {
  if (
    !data ||
    typeof data.note !== "string" ||
    (data.updated_at !== null && !Number.isFinite(Date.parse(data.updated_at)))
  )
    throw new Error("Incomplete note response");
  return data;
}
export function PrivateNote() {
  const [saved, setSaved] = useState<Note | null>(null);
  const [text, setText] = useState("");
  const [clearing, setClearing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [revision, setRevision] = useState(0);
  const [retryAt, setRetryAt] = useState(0);
  const wait = useCountdown(retryAt);
  const lock = useRef(false);
  function apply(note: Note) {
    setSaved(note);
    setText(note.note);
  }
  function fail(e: unknown) {
    if (e instanceof AuthError) {
      if (e.status === 401) {
        setSaved(null);
        setText("");
        window.location.replace("/login");
        return;
      }
      if (e.status === 403) {
        setSaved(null);
        setText("");
      }
      setRetryAt(e.retryAt);
    }
    setError(errorText(e));
  }
  useEffect(() => {
    let active = true;
    privateNote()
      .then((data) => {
        if (active) {
          apply(readNote(data));
          setError("");
        }
      })
      .catch((e) => {
        if (active) fail(e);
      });
    return () => {
      active = false;
    };
  }, [revision]);
  async function save(value: string) {
    if (!saved || lock.current || Date.now() < retryAt || Array.from(value).length > 1000) return;
    lock.current = true;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      apply(readNote(await privateNote(value)));
      setClearing(false);
      setMessage(value ? "Note saved." : "Note cleared.");
    } catch (e) {
      fail(e);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  const length = Array.from(text).length;
  return (
    <div className="vd-account-links">
      {saved ? (
        <>
          <label htmlFor="private-note">Note contents</label>
          <textarea
            id="private-note"
            rows={6}
            autoComplete="off"
            spellCheck={false}
            disabled={busy || clearing}
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setMessage("");
            }}
          />
          <small>
            {length} / 1000 characters
            {saved.updated_at && " · Saved " + new Date(saved.updated_at).toLocaleString()}
          </small>
          {clearing ? (
            <>
              <p>Clear the saved contents of this private note?</p>
              <button disabled={busy || !!wait} onClick={() => void save("")}>
                Confirm clear
              </button>
              <button disabled={busy} onClick={() => setClearing(false)}>
                Cancel
              </button>
            </>
          ) : (
            <>
              <button
                className="vd-primary"
                disabled={busy || !!wait || text === saved.note || length > 1000}
                onClick={() => void save(text)}
              >
                Save note
              </button>
              {!!saved.note && (
                <button disabled={busy || !!wait} onClick={() => setClearing(true)}>
                  Clear saved note
                </button>
              )}
            </>
          )}
        </>
      ) : error ? (
        <button disabled={!!wait} onClick={() => setRevision((n) => n + 1)}>
          Retry loading note
        </button>
      ) : (
        <p>Loading private note…</p>
      )}
      {error && <p role="alert">{error}</p>}
      {!!wait && <small>Try again in {wait}s.</small>}
      {message && <p role="status">{message}</p>}
    </div>
  );
}
