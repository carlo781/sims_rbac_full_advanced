/* ============================================================
   sims-utils.js — GENERAL UTILITIES
   Small, stateless helper functions used across the app.
   Loads 2nd: sims-state.js needs todayISO()/makeAudit() from here
   as soon as it starts.
   ============================================================ */

function todayISO() {
  return new Date().toISOString().slice(0, 10);
}

function formatDateTime(value) {
  if (!value) return 'Never';
  try {
    return new Date(value).toLocaleString('en-PH', {
      year: 'numeric', month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit',
    });
  } catch (e) {
    return value;
  }
}

function makeAudit(actor, role, action, event, level) {
  return {
    time: new Date().toLocaleString('en-PH', {
      year: 'numeric', month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    }),
    actor,
    role,
    action,
    event,
    level: level || 'ok',
    userAgent: navigator.userAgent.split(')')[0] + ')',
  };
}

function log(actor, role, action, event, level) {
  state.auditLog.unshift(makeAudit(actor, role, action, event, level));
  state.auditLog = state.auditLog.slice(0, 150);
  saveState();
}

function toast(msg) {
  const t = document.createElement('div');
  t.className = 'toast';
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 2600);
}

// [DRY] Every page-render function funnels user-supplied text through this
// one sanitizer before putting it in HTML. Without it, we'd need to repeat
// (and remember to repeat) escaping logic in every single page function —
// and forgetting even once would open an XSS hole.
function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function studentFullName(student) {
  return `${student.first} ${student.last}`;
}

function currentStudentRecord() {
  if (!state.user?.studentId) return null;
  return state.students.find(s => s.id === state.user.studentId) || null;
}

// Aggregates every attendance record ever marked for a student, not just
// today — this is what answers "what's my total attendance," which the
// old Attendance page never actually showed anywhere.
function attendanceSummaryFor(studentId) {
  const records = state.attendance.filter(a => a.studentId === studentId);
  const present = records.filter(a => a.status === 'Present').length;
  const absent = records.filter(a => a.status === 'Absent').length;
  const total = records.length;
  const rate = total ? Math.round((present / total) * 100) : null;
  const dates = records.map(a => a.date).sort();
  return { present, absent, total, rate, firstDate: dates[0] || null, lastDate: dates[dates.length - 1] || null };
}

function allowedStudentsForViewing() {
  if (can('students.read.all')) return state.students;
  if (can('students.read.own')) {
    const own = currentStudentRecord();
    return own ? [own] : [];
  }
  return [];
}

function allowedStudentIdsForOwnScope() {
  const own = currentStudentRecord();
  return own ? [own.id] : [];
}

function nextStudentId() {
  const year = new Date().getFullYear();
  const count = state.students.filter(s => s.id.startsWith(String(year))).length + 1;
  return `${year}-${String(count).padStart(4, '0')}`;
}

// Grade IDs use their own small counter (g1, g2, ...) rather than the
// year-based student ID scheme, since grades aren't tied to an enrollment
// year the way student records are. Based on the highest existing number
// rather than array length, so it stays unique even after records are
// deleted (length alone would eventually collide with an older id).
function nextGradeId() {
  const nums = state.grades
    .map(g => parseInt(String(g.id || '').replace('g', ''), 10))
    .filter(n => !Number.isNaN(n));
  const next = (nums.length ? Math.max(...nums) : 0) + 1;
  return `g${next}`;
}

function downloadText(filename, content, mime) {
  const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function csvEscape(value) {
  return '"' + String(value ?? '').replace(/"/g, '""') + '"';
}

function permissionGroups() {
  return [...new Set(Object.values(PERMISSIONS).map(p => p.group))];
}

function countPermissionsByGroup(roleName, group) {
  return rolePermissions(roleName).filter(key => PERMISSIONS[key]?.group === group).length;
}

function roleHasPermission(roleName, permissionKey) {
  return rolePermissions(roleName).includes(permissionKey);
}

function ensurePermissionArray(roleName) {
  if (!state.rolePermissions) state.rolePermissions = normalizeRolePermissions();
  if (!state.rolePermissions[roleName]) state.rolePermissions[roleName] = [];
  return state.rolePermissions[roleName];
}

function toggleArrayValue(array, value, enabled) {
  const set = new Set(array);
  if (enabled) set.add(value);
  else set.delete(value);
  return [...set].filter(key => PERMISSIONS[key]);
}

/* [DRY] Plain-language capability summary, grouped by module, so a
   non-technical reader (like an instructor grading the RBAC) can see at a
   glance whether a role can only look at something or can also add/edit
   it. Written once here and called from both the Dashboard page and the
   My Account page instead of building this table twice. */
function classifyPermissionKey(key) {
  return /\.read(\.|$)/.test(key) ? 'view' : 'edit';
}

function moduleCapabilities(permKeys) {
  const have = new Set(permKeys);
  return permissionGroups()
    .map(group => {
      const keysInGroup = Object.keys(PERMISSIONS).filter(k => PERMISSIONS[k].group === group);
      const owned = keysInGroup.filter(k => have.has(k));
      let level = 'none';
      if (owned.some(k => classifyPermissionKey(k) === 'edit')) level = 'edit';
      else if (owned.length) level = 'view';
      return { group, level, owned: owned.length, total: keysInGroup.length };
    })
    .filter(row => row.total > 0);
}

function capabilityBadge(level) {
  if (level === 'edit') return '<span class="badge ok">Full access</span>';
  if (level === 'view') return '<span class="badge info">View only</span>';
  return '<span class="badge bad">No access</span>';
}

function selectedOverrideUser() {
  const allowed = state.users.filter(u => !state.user || u.id !== state.user.id);
  const selected = allowed.find(u => u.id === Number(state._permUserId));
  return selected || allowed[0] || null;
}