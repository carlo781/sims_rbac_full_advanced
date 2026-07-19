/* ============================================================
   sims-render.js — RENDER PIPELINE
   Loads 5th: needs `state`, `can`/`canAny` from sims-auth.js, and the
   page functions from sims-pages.js (called inside renderPage()).
   ============================================================ */

// [KISS] render() just rebuilds the entire visible page from state every
// time anything changes, instead of tracking which specific DOM nodes
// need updating (no virtual DOM, no diffing). It's more work for the
// browser than a targeted update, but it's dramatically easier to reason
// about — there's exactly one place where "what does the screen look
// like" is decided, and it's always in sync with state.
function render() {
  document.getElementById('app').innerHTML = state.user ? renderShell() : renderLogin();
  wireEvents();
  updateSessionClock();
}

function renderLogin() {
  if (state._pendingMfaUserId) return renderMfa();

  return `
    <div class="login-wrap">
      <div class="login-card">
        <div class="login-head">
          <div>
            <h1>Student Information<br>Management System</h1>
            <div class="tag-line">Advanced RBAC &middot; MFA &middot; access requests &middot; academics &middot; audit</div>
          </div>
          <span class="badge purple">Front-end security demo</span>
        </div>
        <div class="login-body">
          <div class="card compact" style="margin-bottom:0">
            <h2>Sign in</h2>
            <label>Email</label>
            <input id="loginEmail" autocomplete="username" placeholder="e.g. admin@school.edu" value="${escapeHtml(state._loginEmail)}">
            <div style="height:10px"></div>
            <label>Password</label>
            <input id="loginPassword" type="password" autocomplete="current-password" placeholder="Enter password" value="${escapeHtml(state._loginPassword)}">
            <div class="flex-end">
              <button class="btn-primary" id="loginBtn" style="width:100%">Sign in securely</button>
            </div>
            ${state._loginError ? `<div class="error-box">${escapeHtml(state._loginError)}</div>` : ''}
            <div class="hint">
              Users are assigned roles by the system. Privileged demo accounts require MFA code <strong>${DEMO_OTP}</strong>.
              After ${MAX_FAILED_ATTEMPTS} failed attempts, the account is locked for ${LOCK_MINUTES} minutes.
            </div>
          </div>
          <div class="card compact" style="margin-bottom:0">
            <div class="flex-between">
              <h2>Demo accounts</h2>
              <button class="btn-small btn-muted" id="resetDemoBtn">Reset demo data</button>
            </div>
            <div class="quick-grid">
              ${state.users.map(u => `
                <div class="quick-card" data-fill-user="${u.id}">
                  <div class="t">${escapeHtml(u.role)}</div>
                  <div class="d">${escapeHtml(u.name)} ${u.mfa ? '&middot; MFA' : ''} ${u.status === 'Disabled' ? '&middot; Disabled' : ''}</div>
                  <div class="e">${escapeHtml(u.email)}</div>
                </div>`).join('')}
            </div>
            <div class="hint">Click any card to fill the demo email and password automatically.</div>
          </div>
        </div>
      </div>
    </div>`;
}

function renderMfa() {
  const pending = state.users.find(u => u.id === state._pendingMfaUserId);
  return `
    <div class="login-wrap">
      <div class="login-card" style="width:460px">
        <h1>Multi-Factor Verification</h1>
        <div class="tag-line">${escapeHtml(pending?.name || 'User')} &middot; ${escapeHtml(pending?.role || '')}</div>
        <div class="card compact" style="margin-bottom:0">
          <label>One-time code</label>
          <input id="mfaCode" placeholder="Enter ${DEMO_OTP}" value="${escapeHtml(state._mfaCode)}">
          <div class="flex-end">
            <button class="btn-muted" id="cancelMfaBtn">Cancel</button>
            <button class="btn-primary" id="verifyMfaBtn">Verify</button>
          </div>
          ${state._mfaError ? `<div class="error-box">${escapeHtml(state._mfaError)}</div>` : ''}
          <div class="hint">Demo MFA code: <strong>${DEMO_OTP}</strong>. In a real system, this would come from an authenticator app, SMS, or school email.</div>
        </div>
      </div>
    </div>`;
}

function renderShell() {
  const nav = NAV.filter(n => canAny(n.any));
  return `
    <header class="top">
      <div class="brand">
        <span class="mark">SIMS</span>
        <span class="sub">Advanced SIMS + RBAC</span>
      </div>
      <div class="who">
        <span class="role-pill">${escapeHtml(state.user.role)}</span>
        ${state.user.mfa ? '<span class="status-pill">MFA verified</span>' : ''}
        <span id="sessionClock" class="timer-pill">Session</span>
        <span>${escapeHtml(state.user.name)}</span>
        <button class="btn-ghost btn-small" id="logoutBtn">Sign out</button>
      </div>
    </header>
    <div class="layout">
      <nav class="side">
        ${nav.map((n) => `
          <div class="item ${state.page === n.id ? 'active' : ''}" data-page="${n.id}" title="${escapeHtml(n.desc || '')}">
            <span class="nav-icon">${navIconSvg(n.id)}</span>
            ${escapeHtml(n.label)}
          </div>`).join('')}
      </nav>
      <main>${renderPage()}</main>
    </div>`;
}

function renderPage() {
  const navItem = NAV.find(n => n.id === state.page) || NAV[0];
  if (!guardAny(navItem.any, `open ${navItem.label}`)) {
    return pageDenied(navItem.label);
  }
  switch (state.page) {
    case 'dashboard':  return pageDashboard();
    case 'students':   return pageStudents();
    case 'enroll':     return pageEnroll();
    case 'attendance': return pageAttendance();
    case 'grades':     return pageGrades();
    case 'academics':  return pageAcademics();
    case 'reports':    return pageReports();
    case 'requests':   return pageAccessRequests();
    case 'users':      return pageUsers();
    case 'account':    return pageAccount();
    case 'security':   return pageSecurity();
    case 'policies':   return pagePolicies();
    default: return pageDashboard();
  }
}

function pageDenied(label) {
  return `
    <h1 class="page-title">Access Denied</h1>
    <div class="card access-denied">
      <h2>${escapeHtml(label)}</h2>
      <p class="page-desc">Your current role does not have permission to open this module.</p>
      <div class="hint">This is expected RBAC behavior: hidden menus are not enough, so the page itself also checks authorization.</div>
    </div>`;
}

