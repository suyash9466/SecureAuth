function showAuthMode(mode) {
  document.getElementById("login-form").classList.add("hidden");
  document.getElementById("register-form").classList.add("hidden");
  document.getElementById("mfa-form").classList.add("hidden");
  document.getElementById("auth-tabs").classList.remove("hidden");
  setAlert("auth-alert", "", "");

  const [loginTab, registerTab] = document.querySelectorAll(".tab-btn");

  if (mode === "login") {
    document.getElementById("login-form").classList.remove("hidden");
    loginTab.classList.add("active");
    registerTab.classList.remove("active");

  } else if (mode === "register") {
    document.getElementById("register-form").classList.remove("hidden");
    loginTab.classList.remove("active");
    registerTab.classList.add("active");

  } else if (mode === "mfa") {
    document.getElementById("mfa-form").classList.remove("hidden");
    document.getElementById("auth-tabs").classList.add("hidden");
  }
}

/** Login: step 1 */
async function doLogin() {
  const username = document.getElementById("l-user").value.trim();
  const password = document.getElementById("l-pass").value;
  setAlert("auth-alert", "", "");

  const { ok, data } = await apiLogin(username, password);

  if (!ok) {
    setAlert("auth-alert", "error", data.error);
    return;
  }

  // If MFA is required, store the MFA token and show the MFA form
  if (data.mfa_required) {
    window._state.mfaToken = data.mfa_token;
    showAuthMode("mfa");
    return;
  }

  storeSession(data);
}

/** Verify the MFA code */
async function doMfaVerify() {
  const code = document.getElementById("mfa-code").value.trim();
  const { ok, data } = await apiMfaVerify(window._state.mfaToken, code);

  if (!ok) {
    setAlert("auth-alert", "error", data.error);
    return;
  }

  storeSession(data);
}

/** Register a new account — shows QR code + secret, then lets user log in */
async function doRegister() {
  const username = document.getElementById("r-user").value.trim();
  const email    = document.getElementById("r-email").value.trim();
  const password = document.getElementById("r-pass").value;
  const role     = document.getElementById("r-role").value;
  setAlert("auth-alert", "", "");

  const { ok, data } = await apiRegister(username, email, password, role);

  if (!ok) {
    setAlert("auth-alert", "error", data.error);
    return;
  }

  // Show the QR code and secret for MFA setup
  const qrCanvas = document.getElementById("mfa-qr-canvas");
  if (qrCanvas && data.mfa_uri) {
    qrCanvas.innerHTML = "";
    // eslint-disable-next-line no-unused-vars QRCode is loaded globally from CDN
    new QRCode(qrCanvas, {
      text:          data.mfa_uri,
      width:         160,
      height:        160,
      colorDark:     "#0f172a",
      colorLight:    "#e2e8f0",
      correctLevel:  QRCode.CorrectLevel.M,
    });
  }

  document.getElementById("mfa-secret-text").textContent = data.mfa_secret;
  document.getElementById("mfa-reveal").classList.remove("hidden");

  // Disable the register button to prevent multiple submissions while user sets up MFA
  const btn = document.querySelector("#register-form .btn-primary");
  if (btn) btn.disabled = true;

  setAlert("auth-alert", "success",
    "Account created! Scan the QR code with your authenticator app, then log in.");
}

/** Called after a successful login from the registration flow */
function afterRegisterLogin() {
  // Re-enable the register button for future use and hide the MFA setup elements
  const btn = document.querySelector("#register-form .btn-primary");
  if (btn) btn.disabled = false;
  document.getElementById("mfa-reveal").classList.add("hidden");
  showAuthMode("login");
}

/** Logout */
async function doLogout() {
  await apiLogout(window._state.refreshToken);
  clearSession();
}

/** Store the session data in sessionStorage and flip to the dashboard */
function storeSession(data) {
  window._state.user         = data.user;
  window._state.accessToken  = data.access_token;
  window._state.refreshToken = data.refresh_token;
  sessionStorage.setItem("sa_user", JSON.stringify(data.user));
  sessionStorage.setItem("sa_at",   data.access_token);
  sessionStorage.setItem("sa_rt",   data.refresh_token);
  showDashboard();
}

/** Clear the session data from sessionStorage and return to the login page */
function clearSession() {
  window._state = { user: null, accessToken: null, refreshToken: null, mfaToken: null };
  sessionStorage.clear();
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("auth-page").classList.remove("hidden");
  showAuthMode("login");
}
