"use client";

import Link from "next/link";
import { useState } from "react";
import { ChangePasswordPanel } from "./ChangePasswordPanel";
import type { VaultSession } from "../../../lib/auth-flow";
import { Dialog } from "./Panels";
import { Icon } from "./Icons";

export function AccountPanel({ session, pending, logout, close }: {
  session: VaultSession; pending: boolean; logout: () => void; close: () => void;
}) {
  const admin = session.role === "admin";
  const [changing, setChanging] = useState(false);
  if (changing) return <ChangePasswordPanel close={() => setChanging(false)}/>;
  return <Dialog title="Account" className="vd-account-dialog" close={close}>
    <div className="vd-account-body" data-session-control>
      <p className="vd-account-intro">Manage your profile, account security and session.</p>
      <section className="vd-profile-card" aria-label="Account profile">
        <span className="vd-avatar vd-avatar-large" aria-hidden="true">{session.username.slice(0, 2).toUpperCase()}</span>
        <div className="vd-profile-identity"><strong>{session.username}</strong><small>Signed in to Vernal</small></div>
        <span className="vd-role">{admin ? "Administrator" : "Personal"}</span>
      </section>
      <dl className="vd-profile-facts"><div><dt>Username</dt><dd>{session.username}</dd></div><div><dt>Account role</dt><dd>{admin ? "Administrator" : "User"}</dd></div></dl>
      <section className="vd-account-section" aria-labelledby="vd-security-heading">
        <h3 id="vd-security-heading">Security</h3>
        <button type="button" className="vd-account-action vd-change-action" onClick={() => setChanging(true)}><span className="vd-action-icon"><Icon name="key"/></span><span><strong>Change password</strong><small>Verify your current password and email code.</small></span><Icon name="chevron"/></button>
      </section>
      {admin && <section className="vd-account-section" aria-labelledby="vd-admin-heading">
        <h3 id="vd-admin-heading">Administration</h3>
        <Link className="vd-account-action" href="/admin/monitoring"><span className="vd-action-icon"><Icon name="activity"/></span><span><strong>Security monitoring</strong><small>Review account activity and security events.</small></span><Icon name="chevron"/></Link>
        <Link className="vd-account-action" href="/admin/security-configuration"><span className="vd-action-icon"><Icon name="shield"/></span><span><strong>Security configuration</strong><small>Manage available demonstration settings.</small></span><Icon name="chevron"/></Link>
      </section>}
      <div className="vd-account-bottom"><div><strong>Current session</strong><small>Sign out of this account on this device.</small></div><button type="button" className="vd-logout" disabled={pending} onClick={logout}><Icon name="logout"/>Log out</button></div>
    </div>
  </Dialog>;
}
