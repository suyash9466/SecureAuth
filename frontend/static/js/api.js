const BASE = "/api";

async function apiFetch(path, options = {}) {
  const token = window._state?.accessToken;
  const res = await fetch(BASE + path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: "Bearer " + token } : {}),
      ...(options.headers || {}),
    },
  });
  const data = await res.json();
  return { ok: res.ok, status: res.status, data };
}

// Authentication 

async function apiRegister(username, email, password, role) {
  return apiFetch("/auth/register", {
    method: "POST",
    body: JSON.stringify({ username, email, password, role }),
  });
}

async function apiLogin(username, password) {
  return apiFetch("/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
}

async function apiMfaVerify(mfaToken, totpCode) {
  return apiFetch("/auth/mfa/verify", {
    method: "POST",
    body: JSON.stringify({ mfa_token: mfaToken, totp_code: totpCode }),
  });
}

async function apiMfaSetup() {
  return apiFetch("/auth/mfa/setup");
}

async function apiMfaEnable(totpCode) {
  return apiFetch("/auth/mfa/enable", {
    method: "POST",
    body: JSON.stringify({ totp_code: totpCode }),
  });
}

async function apiLogout(refreshToken) {
  return apiFetch("/auth/logout", {
    method: "POST",
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
}

// Protected endpoints

async function apiProfile() {
  return apiFetch("/profile");
}

async function apiReports() {
  return apiFetch("/reports");
}

async function apiAdminUsers() {
  return apiFetch("/admin/users");
}

async function apiToggleUser(userId) {
  return apiFetch(`/admin/users/${userId}/toggle`, { method: "POST" });
}

async function apiAuditLogs() {
  return apiFetch("/admin/logs");
}

async function apiDeleteUser(userId) {
  return apiFetch(`/admin/users/${userId}`, { method: "DELETE" });
}
