/* ============================================================
   sims-auth.js — SECURITY HELPERS
   Loads 4th: needs `state` from sims-state.js.
   ============================================================ */

function rolePermissions(roleName) {
  return state.rolePermissions?.[roleName] || ROLE_DEFINITIONS[roleName]?.permissions || [];
}

function overridesForUser(userId) {
  const key = String(userId);
  if (!state.userPermissionOverrides[key]) state.userPermissionOverrides[key] = { grants: [], denies: [] };
  return state.userPermissionOverrides[key];
}

function effectivePermissionsForUser(user) {
  if (!user) return [];
  const base = new Set(rolePermissions(user.role));
  const overrides = state.userPermissionOverrides?.[String(user.id)] || { grants: [], denies: [] };
  (overrides.grants || []).forEach(key => { if (PERMISSIONS[key]) base.add(key); });
  (overrides.denies || []).forEach(key => base.delete(key));
  return [...base].filter(key => PERMISSIONS[key]);
}

// [DRY] can() is the single place that decides "is this allowed right now".
// Every page, button, and event handler calls can()/canAny()/guard() instead
// of re-checking state.user.role or re-reading permission arrays itself —
// so the access rules only need to be correct in one place, not in every
// button's onclick handler.
function can(permissionKey) {
  if (!state.user) return false;
  const liveUser = state.users.find(u => u.id === state.user.id);
  if (liveUser && liveUser.status !== 'Active') return false;
  return effectivePermissionsForUser(state.user).includes(permissionKey);
}

function canAny(permissionKeys) {
  return permissionKeys.some(permissionKey => can(permissionKey));
}

function guardAny(permissionKeys, actionLabel) {
  if (canAny(permissionKeys)) return true;
  logDenied(actionLabel || permissionKeys.join(', '));
  toast('Access denied. Your role is not allowed to perform that action.');
  return false;
}

function guard(permissionKey, actionLabel) {
  return guardAny([permissionKey], actionLabel || permissionKey);
}

function logDenied(action) {
  log(state.user?.name || 'Guest', state.user?.role || 'Guest', 'ACCESS_DENIED', `Access denied: ${action}`, 'bad');
}

function safeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    studentId: user.studentId,
    mfa: !!user.mfa,
  };
}

function isPrivilegedRole(role) {
  return ROLE_DEFINITIONS[role]?.type === 'Privileged';
}

function isLocked(user) {
  return user.lockedUntil && new Date(user.lockedUntil).getTime() > Date.now();
}

function lockRemaining(user) {
  if (!isLocked(user)) return 'Not locked';
  const seconds = Math.ceil((new Date(user.lockedUntil).getTime() - Date.now()) / 1000);
  const min = Math.floor(seconds / 60);
  const sec = seconds % 60;
  return `${min}m ${String(sec).padStart(2, '0')}s`;
}

function completeLogin(user, method) {
  const stored = state.users.find(u => u.id === user.id);
  if (stored) {
    stored.failedAttempts = 0;
    stored.lockedUntil = null;
    stored.lastLogin = new Date().toISOString();
  }

  state.user = safeUser(stored || user);
  state.sessionExpiresAt = Date.now() + (SESSION_SECONDS * 1000);
  state.page = 'dashboard';
  state._loginEmail = '';
  state._loginPassword = '';
  state._loginError = null;
  state._pendingMfaUserId = null;
  state._mfaCode = '';
  state._mfaError = null;

  log(state.user.name, state.user.role, 'LOGIN_SUCCESS', `Signed in successfully${method ? ` using ${method}` : ''}.`, 'ok');
  saveState();
  render();
}

function logout(reason) {
  if (state.user) {
    log(state.user.name, state.user.role, 'LOGOUT', reason || 'Signed out.', 'ok');
  }
  // [Phase 3] End the real server-side session too, not just the local
  // one — otherwise the PHP session would just sit there active until it
  // naturally expires. Fire-and-forget on purpose: if the network call
  // fails (e.g. MySQL/Apache momentarily down), the user should still be
  // able to log out locally — a network hiccup should never trap someone
  // in a "can't sign out" state.
  fetch('api/logout.php', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
  state.user = null;
  state.sessionExpiresAt = null;
  state.page = 'dashboard';
  state._pendingMfaUserId = null;
  state._mfaCode = '';
  state._mfaError = null;
  saveState();
  render();
}

function resetSessionTimer() {
  if (!state.user) return;
  state.sessionExpiresAt = Date.now() + (SESSION_SECONDS * 1000);
  saveState();
  updateSessionClock();
}

function updateSessionClock() {
  if (!state.user || !state.sessionExpiresAt) return;
  const left = Math.max(0, Math.ceil((state.sessionExpiresAt - Date.now()) / 1000));
  const el = document.getElementById('sessionClock');
  if (el) {
    const m = Math.floor(left / 60);
    const s = left % 60;
    el.textContent = `Session ${m}:${String(s).padStart(2, '0')}`;
  }
  if (left <= 0) {
    logout('Session timed out because of inactivity.');
    toast('Session timed out. Please sign in again.');
  }
}

let lastActivityTick = 0;
['click', 'keydown', 'mousemove'].forEach(evt => {
  window.addEventListener(evt, () => {
    const now = Date.now();
    if (now - lastActivityTick > 8000) {
      lastActivityTick = now;
      resetSessionTimer();
    }
  }, { passive: true });
});
setInterval(updateSessionClock, 1000);