/**
 * main.js — Application entry point and global state management.
 * This file initializes the application, manages global state, and handles session persistence.
 */

// Global application state
window._state = {
  user:         null,
  accessToken:  null,
  refreshToken: null,
  mfaToken:     null,
};

// Attempt to resume an existing session from sessionStorage, if available
(function resumeSession() {
  const raw = sessionStorage.getItem("sa_user");
  if (!raw) return;

  try {
    window._state.user         = JSON.parse(raw);
    window._state.accessToken  = sessionStorage.getItem("sa_at");
    window._state.refreshToken = sessionStorage.getItem("sa_rt");
    showDashboard();
  } catch (_) {
    sessionStorage.clear();
  }
})();
