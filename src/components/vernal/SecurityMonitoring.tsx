"use client";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import Link from "next/link";
import { AuthError, errorText, monitoringData } from "../../lib/auth-flow";
import { useCountdown } from "../../lib/use-countdown";
import "./monitoring.css";

const labels = {
  successful_logins: "Successful logins",
  failed_logins: "Failed logins",
  accounts_locked_now: "Accounts locked now",
  ips_blocked_now: "IPs blocked now",
  otps_sent: "Codes sent",
  otps_failed: "Failed code checks",
  alert_emails_sent: "Alert emails sent",
};
type Details = Record<string, unknown>;
type Dashboard = {
  generated_at: string;
  summary: Record<keyof typeof labels, number>;
  failed_logins_per_hour: { start: string; failures: number }[];
  top_ips: { ip_address: string; failures: number; blocked: boolean }[];
  flags: {
    id: number;
    pattern: string;
    severity: string;
    target: string;
    details: Details;
    flag_date: string;
    created_at: string;
  }[];
  recent_events: {
    id: number;
    created_at: string;
    event_type: string;
    username: string | null;
    username_typed: string | null;
    user_id: string | null;
    ip_address: string | null;
    user_agent: string | null;
    details: Details;
  }[];
};
const formatter = new Intl.DateTimeFormat("en-PH", {
  timeZone: "Asia/Manila",
  dateStyle: "medium",
  timeStyle: "short",
});
const hourFormat = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Manila", hour: "2-digit" });
const empty = { date_from: "", date_to: "", username: "", event_type: "", ip: "" };
function Detail({ value }: { value: Details }) {
  return Object.keys(value).length ? (
    <details>
      <summary>Details</summary>
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </details>
  ) : null;
}
function Table({ columns, children }: { columns: string[]; children: ReactNode }) {
  return (
    <div className="sm-scroll">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c} scope="col">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
export function SecurityMonitoring() {
  const [draft, setDraft] = useState(empty);
  const [query, setQuery] = useState({ search: "" });
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState("");
  const [filterError, setFilterError] = useState("");
  const [denied, setDenied] = useState(false);
  const [retryAt, setRetryAt] = useState(0);
  const retry = useRef(0);
  const wait = useCountdown(retryAt);
  useEffect(() => {
    if (denied) return;
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      let delay = 60_000;
      try {
        const result: Dashboard = await monitoringData(query.search, abort.signal);
        if (abort.signal.aborted) return;
        if (
          !result ||
          !Number.isFinite(Date.parse(result.generated_at)) ||
          !result.summary ||
          !Object.keys(labels).every((k) =>
            Number.isInteger(result.summary[k as keyof typeof labels]),
          ) ||
          ![result.top_ips, result.flags, result.recent_events, result.failed_logins_per_hour].every(
            Array.isArray,
          )
        )
          throw new Error("Incomplete monitoring response");
        setData(result);
        setError("");
      } catch (e) {
        if (abort.signal.aborted) return;
        setData(null);
        setError(errorText(e));
        if (e instanceof AuthError) {
          if (e.status === 401) {
            window.location.replace("/login");
            return;
          }
          if (e.status === 403) {
            setDenied(true);
            return;
          }
          if (e.status === 422) return;
          if (e.status === 429) {
            retry.current = e.retryAt;
            setRetryAt(e.retryAt);
            delay = Math.max(delay, e.retryAt - Date.now());
          }
        }
      }
      if (!abort.signal.aborted) timer = setTimeout(read, delay);
    }
    void read();
    return () => {
      abort.abort();
      clearTimeout(timer);
    };
  }, [query, denied]);
  function filter(e: FormEvent) {
    e.preventDefault();
    if (denied || Date.now() < retry.current) return;
    if (draft.date_from && draft.date_to && draft.date_to < draft.date_from) {
      setFilterError("The end date must follow the start date.");
      return;
    }
    const params = new URLSearchParams();
    if (draft.date_from) params.set("date_from", draft.date_from + "T00:00:00+08:00");
    if (draft.date_to) params.set("date_to", draft.date_to + "T23:59:59.999999+08:00");
    for (const k of ["event_type", "username", "ip"] as const)
      if (draft[k].trim()) params.set(k, draft[k].trim());
    setFilterError("");
    setError("");
    setData(null);
    setQuery({ search: params.toString() });
  }

  const hours = data?.failed_logins_per_hour ?? [];
  const max = Math.max(1, ...hours.map((h) => h.failures));
  return (
    <section className="sm-page">
      <header>
        <h1>Security monitoring</h1>
        <p className="vn-muted">
          Manila time · Refreshes every 60 seconds
          {data && " · Updated " + formatter.format(new Date(data.generated_at))}
        </p>
        <Link href="/admin/security-configuration">Security Configuration</Link>
      </header>
      {error && <p role="alert">{error}</p>}
      {wait > 0 && <p>Try again in {wait}s.</p>}
      {data && (
        <>
          <section>
            <h2>Today’s security summary</h2>
            <dl className="sm-cards">
              {(Object.keys(labels) as (keyof typeof labels)[]).map((k) => (
                <div key={k}>
                  <dt>{labels[k]}</dt>
                  <dd>{data.summary[k]}</dd>
                </div>
              ))}
            </dl>
          </section>
          <section>
            <h2>Failed logins per hour</h2>
            <div className="sm-scroll">
              <ol className="sm-hours">
                {hours.map((h) => (
                  <li key={h.start}>
                    <span>{h.failures}</span>
                    <i aria-hidden="true" style={{ height: Math.round((h.failures / max) * 64) }} />
                    <time dateTime={h.start} title={formatter.format(new Date(h.start))}>
                      {hourFormat.format(new Date(h.start))}h
                    </time>
                  </li>
                ))}
              </ol>
            </div>
          </section>
          <section>
            <h2>Top five IPs by failures</h2>
            {data.top_ips.length ? (
              <Table columns={["IP address", "Failures", "Status"]}>
                {data.top_ips.map((row) => (
                  <tr key={row.ip_address}>
                    <td>{row.ip_address}</td>
                    <td>{row.failures}</td>
                    <td>{row.blocked ? "Blocked" : "Unblocked"}</td>
                  </tr>
                ))}
              </Table>
            ) : (
              <p>No IP failures in the reporting window.</p>
            )}
          </section>
          <section>
            <h2>Security flags</h2>
            {data.flags.length ? (
              <Table columns={["Time", "Pattern", "Severity", "Target", "Details"]}>
                {data.flags.map((f) => (
                  <tr key={f.id}>
                    <td>{formatter.format(new Date(f.created_at))}</td>
                    <td>{f.pattern}</td>
                    <td>{f.severity}</td>
                    <td>{f.target}</td>
                    <td>
                      <Detail value={f.details} />
                    </td>
                  </tr>
                ))}
              </Table>
            ) : (
              <p>No flags reported.</p>
            )}
          </section>
        </>
      )}
      {!denied && (
        <section>
          <h2>Recent activity</h2>
          <p>Filter the latest 50 matching events.</p>
          <form className="sm-filters" onSubmit={filter}>
            {(["date_from", "date_to", "username", "event_type", "ip"] as const).map((k, i) => (
              <label key={k}>
                {["From date", "Through date", "Username", "Event type", "IP address"][i]}
                <input
                  type={i < 2 ? "date" : "text"}
                  value={draft[k]}
                  maxLength={
                    k === "username" ? 255 : k === "event_type" ? 50 : k === "ip" ? 45 : undefined
                  }
                  onChange={(e) => setDraft({ ...draft, [k]: e.target.value })}
                />
              </label>
            ))}
            <button className="vn-btn vn-primary" disabled={!!wait}>
              Apply filters
            </button>
          </form>
          {filterError && <p role="alert">{filterError}</p>}
          {data ? (
            data.recent_events.length ? (
              <Table columns={["Time", "Event", "Username", "IP address", "Details"]}>
                {data.recent_events.map((row) => (
                  <tr key={row.id}>
                    <td>{formatter.format(new Date(row.created_at))}</td>
                    <td>{row.event_type}</td>
                    <td>{row.username ?? row.username_typed ?? "—"}</td>
                    <td>{row.ip_address ?? "—"}</td>
                    <td>
                      <Detail
                        value={{
                          ...row.details,
                          username_typed: row.username_typed,
                          user_agent: row.user_agent,
                          user_id: row.user_id,
                        }}
                      />
                    </td>
                  </tr>
                ))}
              </Table>
            ) : (
              <p>No matching events.</p>
            )
          ) : (
            !error && <p role="status">Loading activity…</p>
          )}
        </section>
      )}
    </section>
  );
}
