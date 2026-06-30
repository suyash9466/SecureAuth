/**
 * dashboard.js — Renders the dashboard pages and handles user interactions.
 * This file contains the logic for displaying different tabs in the dashboard,
 * rendering user information, and managing admin actions.
 */

// Tab definitions with role-based access

function renderHome() {
  const features = [
    { icon: "🔐", name: "JWT Tokens",      desc: "Short-lived (15 min) HS256-signed access tokens with minimal claims." },
    { icon: "🔁", name: "Token Rotation",  desc: "Refresh tokens rotate on every use and are revoked on logout." },
    { icon: "📲", name: "TOTP MFA",        desc: "RFC 6238 Time-based OTP — compatible with Google Authenticator." },
    { icon: "🛡️", name: "RBAC",            desc: "Server-side role enforcement: admin > manager > user." },
    { icon: "🔒", name: "PBKDF2 Hashing",  desc: "260 000 iterations, random salt, constant-time comparison." },
    { icon: "📋", name: "Audit Logging",   desc: "JSON audit trail: logins, MFA events, RBAC denials, token events." },
    { icon: "⏱️", name: "Rate Limiting",   desc: "Account lockout after 5 failures — 5-minute cooldown." },
    { icon: "🚫", name: "Attack Defences", desc: "JWT tampering detection, replay prevention, role escalation blocks." },
  ];

  const user = window._state.user;

  document.getElementById("page-home").innerHTML = `
    <h1 class="page-title">
      Welcome, <span style="color:#60a5fa">${user.username}</span>
      &nbsp;${renderBadge(user.role)}
    </h1>
    <div class="feature-grid">
      ${features.map(f => `
        <div class="feature-card">
          <div class="feature-icon">${f.icon}</div>
          <div class="feature-name">${f.name}</div>
          <div class="feature-desc">${f.desc}</div>
        </div>
      `).join("")}
    </div>
  `;
}

// Profile & MFA management

async function renderProfile() {
  document.getElementById("page-profile").innerHTML =
    `<h1 class="page-title">Profile & Security</h1>
     <p style="color:#475569">Loading…</p>`;

  const [{ data: profile }, { data: mfa }] = await Promise.all([
    apiProfile(),
    apiMfaSetup(),
  ]);

  const rows = [
    ["Username", profile.username],
    ["Email",    profile.email],
    ["Role",     null],
    ["User ID",  profile.id],
    ["Joined",   new Date(profile.created_at).toLocaleDateString()],
  ];

  document.getElementById("page-profile").innerHTML = `
    <h1 class="page-title">Profile & Security</h1>
    <div id="profile-alert"></div>

    <div class="card">
      <div class="card-title">Account Info</div>
      <div style="margin-top:16px">
        ${rows.map(([label, value]) => `
          <div class="info-row">
            <span class="info-label">${label}</span>
            ${label === "Role"
              ? renderBadge(profile.role)
              : `<span class="info-val">${value}</span>`}
          </div>
        `).join("")}
      </div>
    </div>

    <div class="card" style="border-color:${mfa.mfa_enabled ? "#22c55e44" : "#f59e0b44"}">
      <div class="card-title">Multi-Factor Authentication</div>
      <div class="card-sub">
        ${mfa.mfa_enabled
          ? "✓ MFA is ENABLED on your account"
          : "MFA is not yet enabled — scan the QR code below to set it up"}
      </div>

      ${mfa.mfa_enabled
        ? `<p style="color:#22c55e;font-size:13px">
             Your account is protected with TOTP two-factor authentication.
           </p>`
        : `<div class="mfa-secret-box" style="margin-bottom:16px">
             <p class="mfa-label">Scan with your authenticator app</p>
             <div id="profile-qr" style="display:flex;justify-content:center;margin:12px 0;background:#e2e8f0;padding:12px;border-radius:8px;width:fit-content;margin-left:auto;margin-right:auto"></div>
             <p class="mfa-hint" style="margin-top:8px">
               Or enter the key manually in Google Authenticator:
             </p>
             <code>${mfa.mfa_secret}</code>
           </div>
           <div class="field">
             <label>ENTER 6-DIGIT CODE TO CONFIRM</label>
             <input type="text" id="mfa-enable-code"
                    placeholder="000000" maxlength="6" />
           </div>
           <button class="btn btn-primary" onclick="doEnableMfa()">
             Enable MFA
           </button>`
      }
    </div>
  `;

  // If MFA is not enabled but we have the provisioning URI, render the QR code for setup
  if (!mfa.mfa_enabled && mfa.mfa_uri) {
    const qrEl = document.getElementById("profile-qr");
    if (qrEl && window.QRCode) {
      new QRCode(qrEl, {
        text:         mfa.mfa_uri,
        width:        160,
        height:       160,
        colorDark:    "#0f172a",
        colorLight:   "#e2e8f0",
        correctLevel: QRCode.CorrectLevel.M,
      });
    }
  }
}

async function doEnableMfa() {
  const code = document.getElementById("mfa-enable-code").value.trim();
  const { ok, data } = await apiMfaEnable(code);
  setAlert("profile-alert", ok ? "success" : "error", data.message || data.error);
  if (ok) renderProfile();
}

// Reports & Admin

async function renderReports() {
  document.getElementById("page-reports").innerHTML =
    `<h1 class="page-title">Security Reports</h1>
     <p style="color:#475569">Loading…</p>`;

  const { ok, data } = await apiReports();

  if (!ok) {
    document.getElementById("page-reports").innerHTML = `
      <h1 class="page-title">Security Reports</h1>
      <div class="alert alert-error">${data.error}</div>
    `;
    return;
  }

  document.getElementById("page-reports").innerHTML = `
    <h1 class="page-title">Security Reports</h1>
    ${data.reports.map(r => `
      <div class="card" style="cursor:pointer"
           onmouseover="this.style.borderColor='#3b82f644'"
           onmouseout="this.style.borderColor='#1e3a5f'">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <div>
            <div style="color:#e2e8f0;font-weight:700;font-size:15px">◫ ${r.title}</div>
            <div style="color:#475569;font-size:12px;margin-top:4px">${r.date}</div>
          </div>
          <span style="color:#3b82f6;font-size:12px;font-weight:700">${r.status}</span>
        </div>
      </div>
    `).join("")}
  `;
}


// Admin user management

async function renderAdmin() {
  document.getElementById("page-admin").innerHTML =
    `<h1 class="page-title">User Management</h1>
     <p style="color:#475569">Loading…</p>`;

  const { ok, data } = await apiAdminUsers();

  if (!ok) {
    document.getElementById("page-admin").innerHTML = `
      <h1 class="page-title">User Management</h1>
      <div class="alert alert-error">${data.error}</div>
    `;
    return;
  }

  const me = window._state.user.username;

  document.getElementById("page-admin").innerHTML = `
    <h1 class="page-title">User Management</h1>
    <div id="admin-alert"></div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Username</th>
            <th>Email</th>
            <th>Role</th>
            <th>MFA</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${data.users.map(u => `
            <tr>
              <td>${u.username}</td>
              <td style="color:#64748b">${u.email}</td>
              <td>${renderBadge(u.role)}</td>
              <td style="color:${u.mfa_enabled ? "#22c55e" : "#ef4444"};font-weight:700">
                ${u.mfa_enabled ? "ON" : "OFF"}
              </td>
              <td style="color:${u.is_active ? "#22c55e" : "#ef4444"};font-weight:700">
                ${u.is_active ? "Active" : "Disabled"}
              </td>
              <td style="display:flex;gap:6px">
                ${u.username !== me
                  ? `<button
                       class="btn ${u.is_active ? "btn-danger" : "btn-ghost"} btn-sm"
                       onclick="doToggleUser('${u.id}', '${u.username}', ${u.is_active})">
                       ${u.is_active ? "Disable" : "Enable"}
                     </button>
                     <button
                       class="btn btn-delete btn-sm"
                       onclick="doDeleteUser('${u.id}', '${u.username}')">
                       Delete
                     </button>`
                  : "<span style='color:#475569;font-size:12px'>— you —</span>"}
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

async function doToggleUser(userId, username, isActive) {
  const { ok, data } = await apiToggleUser(userId);
  setAlert(
    "admin-alert",
    ok ? "success" : "error",
    ok
      ? `User "${username}" ${data.is_active ? "activated" : "deactivated"}`
      : data.error
  );
  if (ok) renderAdmin();
}

async function doDeleteUser(userId, username) {
  if (!confirm(`Permanently delete user "${username}"? This cannot be undone.`)) return;

  const { ok, data } = await apiDeleteUser(userId);
  setAlert(
    "admin-alert",
    ok ? "success" : "error",
    ok ? `User "${username}" has been deleted` : data.error
  );
  if (ok) renderAdmin();
}


// Audit Logs

const LOG_COLORS = {
  login_success:     "#22c55e",
  login_success_mfa: "#22c55e",
  login_failed:      "#ef4444",
  mfa_failed:        "#f59e0b",
  login_locked:      "#ef4444",
  access_denied:     "#f59e0b",
  user_registered:   "#60a5fa",
  mfa_enabled:       "#60a5fa",
  logout:            "#94a3b8",
  token_refreshed:   "#7c3aed",
  user_toggled:      "#f59e0b",
  user_deleted:      "#ef4444",
};

async function renderLogs() {
  document.getElementById("page-logs").innerHTML =
    `<h1 class="page-title">Audit Logs</h1>
     <p style="color:#475569">Loading…</p>`;

  const { ok, data } = await apiAuditLogs();

  if (!ok) {
    document.getElementById("page-logs").innerHTML = `
      <h1 class="page-title">Audit Logs</h1>
      <div class="alert alert-error">${data.error}</div>
    `;
    return;
  }

  document.getElementById("page-logs").innerHTML = `
    <h1 class="page-title">Audit Logs</h1>
    ${data.logs.length === 0
      ? `<p style="color:#475569">No log entries yet.</p>`
      : data.logs.map(l => `
          <div class="log-row">
            <span class="log-event" style="color:${LOG_COLORS[l.event] || "#94a3b8"}">
              ${l.event}
            </span>
            <span class="log-user">${l.user}</span>
            <span class="log-ip">${l.ip}</span>
            <span class="log-time">${new Date(l.timestamp).toLocaleString()}</span>
          </div>
        `).join("")}
  `;
}
