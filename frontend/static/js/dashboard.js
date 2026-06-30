/**
 * dashboard.js — Dashboard sidebar navigation and tab switching logic.
 */

const TABS = [
  { id: "home",    label: "Home",          icon: "⬡", roles: ["user", "manager", "admin"] },
  { id: "profile", label: "Profile & MFA", icon: "◈", roles: ["user", "manager", "admin"] },
  { id: "reports", label: "Reports",       icon: "◫", roles: ["manager", "admin"]         },
  { id: "admin",   label: "Admin Panel",   icon: "◉", roles: ["admin"]                    },
  { id: "logs",    label: "Audit Logs",    icon: "◳", roles: ["admin"]                    },
];

let _currentTab = "home";

/** Show the dashboard and initialize the sidebar. */
function showDashboard() {
  document.getElementById("auth-page").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");

  const user = window._state.user;
  document.getElementById("sidebar-username").textContent = user.username;
  document.getElementById("sidebar-badge").innerHTML = renderBadge(user.role);

  // Render sidebar buttons based on user role
  const nav = document.getElementById("sidebar-nav");
  nav.innerHTML = "";
  TABS
    .filter(t => t.roles.includes(user.role))
    .forEach(t => {
      const btn = document.createElement("button");
      btn.className = "nav-btn";
      btn.dataset.tabId = t.id;
      btn.innerHTML = `<span>${t.icon}</span>${t.label}`;
      btn.addEventListener("click", () => switchTab(t.id));
      nav.appendChild(btn);
    });

  switchTab("home");
}

/** Switch to a different tab in the dashboard. */
function switchTab(id) {
  _currentTab = id;

  // Highlight active tab button 
  document.querySelectorAll(".nav-btn").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.tabId === id);
  });

  // Show the selected page and hide others
  ["home", "profile", "reports", "admin", "logs"].forEach(pageId => {
    document.getElementById("page-" + pageId)
            .classList.toggle("hidden", pageId !== id);
  });

  // Call the renderer for the selected tab to load any dynamic content
  const renderers = {
    home:    renderHome,
    profile: renderProfile,
    reports: renderReports,
    admin:   renderAdmin,
    logs:    renderLogs,
  };
  if (renderers[id]) renderers[id]();
}

// Tab renderers

/** Return a coloured role badge HTML string. */
function renderBadge(role) {
  return `<span class="badge badge-${role}">${role}</span>`;
}

/** Set or clear an alert div by id. */
function setAlert(divId, type, message) {
  const el = document.getElementById(divId);
  if (!el) return;
  el.innerHTML = message
    ? `<div class="alert alert-${type}">${message}</div>`
    : "";
}
