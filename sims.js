/* ============================================================
   SIMS — Student Information Management System
   Advanced Front-End RBAC Demo

   SECURITY NOTE:
   This is still HTML/CSS/JS only. A real deployment must enforce
   authentication, authorization, password hashing, session control,
   and audit logging on the server/API and database too.
   ============================================================ */

/* ============================================================
   1. ADVANCED RBAC MODEL
   Flow: users -> roles -> permissions.
   Users never choose their own role during login.
   ============================================================ */

const STORAGE_KEY = 'sims_advanced_rbac_v4_full_system';
const DEMO_OTP = '123456';
const MAX_FAILED_ATTEMPTS = 3;
const LOCK_MINUTES = 15;
const SESSION_SECONDS = 180; // Demo value. Use a policy-based value in production.

const PERMISSIONS = {
  'dashboard.read':       { group: 'Dashboard',  label: 'View dashboard' },

  'account.read.self':   { group: 'Account',    label: 'View own account profile' },
  'account.password.change': { group: 'Account', label: 'Change own password' },

  'subjects.read':       { group: 'Academics',  label: 'View subject catalog' },
  'subjects.manage':     { group: 'Academics',  label: 'Create and update subjects' },
  'sections.read':       { group: 'Academics',  label: 'View class sections' },
  'sections.manage':     { group: 'Academics',  label: 'Create and update sections' },

  'students.read.all':    { group: 'Students',   label: 'View all student records' },
  'students.read.own':    { group: 'Students',   label: 'View own student record' },
  'students.create':      { group: 'Students',   label: 'Enroll student' },
  'students.update':      { group: 'Students',   label: 'Update student status' },
  'students.delete':      { group: 'Students',   label: 'Delete student record' },

  'attendance.read.all':  { group: 'Attendance', label: 'View all attendance' },
  'attendance.read.own':  { group: 'Attendance', label: 'View own attendance' },
  'attendance.mark.all':  { group: 'Attendance', label: 'Mark attendance' },

  'grades.read.all':      { group: 'Grades',     label: 'View all grades' },
  'grades.read.own':      { group: 'Grades',     label: 'View own grades' },
  'grades.write.all':     { group: 'Grades',     label: 'Record grades' },

  'reports.read':         { group: 'Reports',    label: 'View reports' },
  'reports.export':       { group: 'Reports',    label: 'Export report CSV' },

  'users.read':           { group: 'IAM',        label: 'View user accounts' },
  'users.manage':         { group: 'IAM',        label: 'Manage user accounts' },
  'roles.read':           { group: 'IAM',        label: 'View roles and permissions' },
  'roles.manage':         { group: 'IAM',        label: 'Change role assignments' },
  'permissions.manage':   { group: 'IAM',        label: 'Turn role/user permissions on or off' },
  'requests.create':      { group: 'IAM',        label: 'Request additional access' },
  'requests.review':      { group: 'IAM',        label: 'Approve or deny access requests' },

  'audit.read':           { group: 'Security',   label: 'View audit trail' },
  'audit.export':         { group: 'Security',   label: 'Export audit log' },
  'backup.run':           { group: 'Security',   label: 'Run backup snapshot' },
  'policy.read':          { group: 'Security',   label: 'View security policies' },
  'policy.manage':        { group: 'Security',   label: 'Manage security policy notes' },
};

const ROLE_DEFINITIONS = {
  Administrator: {
    rank: 100,
    desc: 'Full system owner with all RBAC, user, audit, and data permissions',
    type: 'Privileged',
    permissions: Object.keys(PERMISSIONS),
  },
  'Security Officer': {
    rank: 80,
    desc: 'Security monitoring, audit review, backup, and policy oversight',
    type: 'Privileged',
    permissions: [
      'dashboard.read',
      'users.read',
      'roles.read',
      'audit.read',
      'audit.export',
      'backup.run',
      'policy.read',
      'policy.manage',
      'requests.review',
      'account.read.self',
      'account.password.change',
    ],
  },
  Registrar: {
    rank: 60,
    desc: 'Enrollment and student profile management',
    type: 'Operational',
    permissions: [
      'dashboard.read',
      'students.read.all',
      'students.create',
      'students.update',
      'attendance.read.all',
      'grades.read.all',
      'reports.read',
      'reports.export',
      'subjects.read',
      'subjects.manage',
      'sections.read',
      'sections.manage',
      'requests.create',
      'account.read.self',
      'account.password.change',
    ],
  },
  Teacher: {
    rank: 50,
    desc: 'Class attendance and grade recording',
    type: 'Operational',
    permissions: [
      'dashboard.read',
      'students.read.all',
      'attendance.read.all',
      'attendance.mark.all',
      'grades.read.all',
      'grades.write.all',
      'subjects.read',
      'sections.read',
      'requests.create',
      'account.read.self',
      'account.password.change',
    ],
  },
  Student: {
    rank: 10,
    desc: 'Read-only access limited to own school records',
    type: 'Self-service',
    permissions: [
      'dashboard.read',
      'students.read.own',
      'attendance.read.own',
      'grades.read.own',
      'requests.create',
      'account.read.self',
      'account.password.change',
    ],
  },
};


const PROTECTED_ROLE_PERMISSIONS = {
  Administrator: [
    'dashboard.read',
    'users.read',
    'users.manage',
    'roles.read',
    'roles.manage',
    'permissions.manage',
    'audit.read',
  ],
};

function makeDefaultRolePermissions() {
  return Object.fromEntries(
    Object.keys(ROLE_DEFINITIONS).map(roleName => [
      roleName,
      [...new Set(ROLE_DEFINITIONS[roleName].permissions.filter(key => PERMISSIONS[key]))],
    ])
  );
}

function normalizeRolePermissions(existing) {
  const defaults = makeDefaultRolePermissions();
  const normalized = {};
  Object.keys(ROLE_DEFINITIONS).forEach(roleName => {
    const source = Array.isArray(existing?.[roleName]) ? existing[roleName] : defaults[roleName];
    normalized[roleName] = [...new Set(source.filter(key => PERMISSIONS[key]))];
    (PROTECTED_ROLE_PERMISSIONS[roleName] || []).forEach(key => {
      if (PERMISSIONS[key] && !normalized[roleName].includes(key)) normalized[roleName].push(key);
    });
  });
  return normalized;
}

function normalizeUserPermissionOverrides(existing) {
  const normalized = {};
  Object.keys(existing || {}).forEach(userId => {
    normalized[userId] = {
      grants: [...new Set((existing[userId]?.grants || []).filter(key => PERMISSIONS[key]))],
      denies: [...new Set((existing[userId]?.denies || []).filter(key => PERMISSIONS[key]))],
    };
  });
  return normalized;
}

function protectedRolePermission(roleName, permissionKey) {
  return (PROTECTED_ROLE_PERMISSIONS[roleName] || []).includes(permissionKey);
}

const NAV = [
  { id: 'dashboard',  label: 'Dashboard',       any: ['dashboard.read'] },
  { id: 'students',   label: 'Student Records', any: ['students.read.all', 'students.read.own'] },
  { id: 'enroll',     label: 'Enrollment',      any: ['students.create'] },
  { id: 'attendance', label: 'Attendance',      any: ['attendance.read.all', 'attendance.read.own'] },
  { id: 'grades',     label: 'Grades',          any: ['grades.read.all', 'grades.read.own'] },
  { id: 'academics',  label: 'Academics',       any: ['subjects.read', 'subjects.manage', 'sections.read', 'sections.manage'] },
  { id: 'reports',    label: 'Reports',         any: ['reports.read'] },
  { id: 'requests',   label: 'Access Requests', any: ['requests.create', 'requests.review'] },
  { id: 'users',      label: 'Users & Roles',   any: ['users.read', 'users.manage', 'roles.read'] },
  { id: 'account',    label: 'My Account',      any: ['account.read.self', 'account.password.change'] },
  { id: 'security',   label: 'Security Audit',  any: ['audit.read', 'backup.run'] },
  { id: 'policies',   label: 'Security Policy', any: ['policy.read'] },
];

const SEED_STUDENTS = [
  { id: '2026-0001', first: 'Racky',       last: 'Nombre',   course: 'BSIT',  year: '3', status: 'Active',   email: 'racky.nombre@school.edu'   },
  { id: '2026-0002', first: 'Luke',        last: 'Egarta',   course: 'BSCS',  year: '2', status: 'Active',   email: 'luke.egarta@school.edu'    },
  { id: '2026-0003', first: 'Jerome',      last: 'Dador',    course: 'BSIT',  year: '4', status: 'Active',   email: 'jerome.dador@school.edu'   },
  { id: '2026-0004', first: 'Jeanny Rose', last: 'Limpin',   course: 'BSCpE', year: '1', status: 'Inactive', email: 'jeanny.limpin@school.edu'  },
  { id: '2026-0005', first: 'Aldwin',      last: 'Vitualla', course: 'BSIT',  year: '2', status: 'Active',   email: 'aldwin.vitualla@school.edu' },
  { id: '2026-0006', first: 'John Carlo',  last: 'Reyes',    course: 'BSCS',  year: '3', status: 'Active',   email: 'johncarlo.reyes@school.edu' },
];

const SEED_USERS = [
  { id: 1, name: 'System Administrator', email: 'admin@school.edu', password: 'admin123', role: 'Administrator', status: 'Active', studentId: null, mfa: true, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
  { id: 2, name: 'Security Officer', email: 'security@school.edu', password: 'security123', role: 'Security Officer', status: 'Active', studentId: null, mfa: true, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
  { id: 3, name: 'Maria Santos', email: 'registrar@school.edu', password: 'registrar123', role: 'Registrar', status: 'Active', studentId: null, mfa: false, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
  { id: 4, name: 'Jose Reyes', email: 'teacher@school.edu', password: 'teacher123', role: 'Teacher', status: 'Active', studentId: null, mfa: false, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
  { id: 5, name: 'Racky Nombre', email: 'student.racky@school.edu', password: 'student123', role: 'Student', status: 'Active', studentId: '2026-0001', mfa: false, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
  { id: 6, name: 'Luke Egarta', email: 'student.luke@school.edu', password: 'student123', role: 'Student', status: 'Active', studentId: '2026-0002', mfa: false, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
  { id: 7, name: 'Disabled Sample User', email: 'disabled@school.edu', password: 'disabled123', role: 'Teacher', status: 'Disabled', studentId: null, mfa: false, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: '2026-07-02T08:00:00+08:00' },
];

const SEED_GRADES = [
  { studentId: '2026-0001', subject: 'ITP-331L', grade: '1.50', term: '1st Sem 2025-2026', encodedBy: 'Jose Reyes' },
  { studentId: '2026-0002', subject: 'ITP-331L', grade: '1.75', term: '1st Sem 2025-2026', encodedBy: 'Jose Reyes' },
  { studentId: '2026-0003', subject: 'ITP-331L', grade: '1.25', term: '1st Sem 2025-2026', encodedBy: 'Jose Reyes' },
];

const SEED_SUBJECTS = [
  { code: 'ITP-331L', title: 'Web Systems and Technologies Lab', units: 3, course: 'BSIT', year: '3', semester: '1st Sem', status: 'Active' },
  { code: 'ITP-322',  title: 'Information Assurance and Security', units: 3, course: 'BSIT', year: '3', semester: '1st Sem', status: 'Active' },
  { code: 'CCS-101',  title: 'Introduction to Computing', units: 3, course: 'BSCS', year: '1', semester: '1st Sem', status: 'Active' },
  { code: 'CPE-201',  title: 'Computer Engineering Drafting', units: 3, course: 'BSCpE', year: '2', semester: '2nd Sem', status: 'Active' },
];

const SEED_SECTIONS = [
  { id: 'BSIT-3A', name: 'BSIT 3A', course: 'BSIT', year: '3', adviser: 'Jose Reyes', capacity: 45, status: 'Open' },
  { id: 'BSCS-2A', name: 'BSCS 2A', course: 'BSCS', year: '2', adviser: 'Maria Santos', capacity: 40, status: 'Open' },
  { id: 'BSCPE-1A', name: 'BSCpE 1A', course: 'BSCpE', year: '1', adviser: 'Security Officer', capacity: 35, status: 'Closed' },
];

const SEED_ACCESS_REQUESTS = [
  { id: 1, requesterId: 4, permissionKey: 'reports.read', reason: 'Need temporary access to view grade summary for class advising.', status: 'Pending', createdAt: '2026-07-02T09:00:00+08:00', decidedAt: null, decidedBy: null, decisionNote: null },
];

const SEED_POLICIES = [
  { key: 'Least privilege', detail: 'Each role receives only the minimum permissions needed for school tasks.' },
  { key: 'Separation of duties', detail: 'Registrar manages enrollment; Teacher records grades; Security Officer reviews audit logs.' },
  { key: 'Account lockout', detail: `Accounts lock after ${MAX_FAILED_ATTEMPTS} failed login attempts for ${LOCK_MINUTES} minutes.` },
  { key: 'MFA for privileged roles', detail: 'Administrator and Security Officer require a second verification step in this demo.' },
  { key: 'Auditability', detail: 'Login attempts, denied access, data changes, backup, and exports are recorded in the audit trail.' },
  { key: 'Access request workflow', detail: 'Users can request extra permissions; approvers can approve or deny and the decision is audited.' },
  { key: 'Academic separation', detail: 'Subjects and sections are managed through separate Academic permissions instead of giving every registrar full admin access.' },
];

/* ============================================================
   2. STATE AND PERSISTENCE
   ============================================================ */

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function initialState() {
  return {
    user: null,
    sessionExpiresAt: null,
    page: 'dashboard',
    users: clone(SEED_USERS),
    rolePermissions: normalizeRolePermissions(),
    userPermissionOverrides: {},
    students: clone(SEED_STUDENTS),
    subjects: clone(SEED_SUBJECTS),
    sections: clone(SEED_SECTIONS),
    accessRequests: clone(SEED_ACCESS_REQUESTS),
    attendance: [
      { studentId: '2026-0001', date: todayISO(), status: 'Present', markedBy: 'Jose Reyes' },
      { studentId: '2026-0002', date: todayISO(), status: 'Absent', markedBy: 'Jose Reyes' },
    ],
    grades: clone(SEED_GRADES),
    auditLog: [
      makeAudit('System', 'System', 'SYSTEM_READY', 'Advanced RBAC policy loaded.', 'ok'),
    ],
    backupTime: null,
    policies: clone(SEED_POLICIES),
    _loginEmail: '',
    _loginPassword: '',
    _loginError: null,
    _pendingMfaUserId: null,
    _mfaCode: '',
    _mfaError: null,
    _permUserId: null,
    _studentSearch: '',
    _studentCourseFilter: 'All',
    _requestPermission: '',
    _requestReason: '',
    _accountMessage: null,
    _accountError: null,
  };
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return initialState();
    const parsed = JSON.parse(raw);
    const merged = {
      ...initialState(),
      ...parsed,
      _loginPassword: '',
      _loginError: null,
      _mfaCode: '',
      _mfaError: null,
    };
    merged.rolePermissions = normalizeRolePermissions(merged.rolePermissions);
    merged.userPermissionOverrides = normalizeUserPermissionOverrides(merged.userPermissionOverrides);
    merged.subjects = Array.isArray(merged.subjects) ? merged.subjects : clone(SEED_SUBJECTS);
    merged.sections = Array.isArray(merged.sections) ? merged.sections : clone(SEED_SECTIONS);
    merged.accessRequests = Array.isArray(merged.accessRequests) ? merged.accessRequests : clone(SEED_ACCESS_REQUESTS);
    merged._studentSearch = merged._studentSearch || '';
    merged._studentCourseFilter = merged._studentCourseFilter || 'All';
    return merged;
  } catch (err) {
    return initialState();
  }
}

let state = loadState();

function saveState() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
}

function resetDemoData() {
  localStorage.removeItem(STORAGE_KEY);
  state = initialState();
  toast('Demo data reset.');
  render();
}

/* ============================================================
   3. SECURITY HELPERS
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

/* ============================================================
   4. GENERAL UTILITIES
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

function selectedOverrideUser() {
  const allowed = state.users.filter(u => !state.user || u.id !== state.user.id);
  const selected = allowed.find(u => u.id === Number(state._permUserId));
  return selected || allowed[0] || null;
}

/* ============================================================
   5. RENDER PIPELINE
   ============================================================ */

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
        ${nav.map((n, i) => `
          <div class="item ${state.page === n.id ? 'active' : ''}" data-page="${n.id}">
            <span class="num">${String(i + 1).padStart(2, '0')}</span>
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

/* ============================================================
   6. PAGES
   ============================================================ */

function pageDashboard() {
  const active = state.students.filter(s => s.status === 'Active').length;
  const inactive = state.students.length - active;
  const lockedUsers = state.users.filter(isLocked).length;
  const privilegedUsers = state.users.filter(u => isPrivilegedRole(u.role)).length;
  const visiblePerms = effectivePermissionsForUser(state.user).length;
  const deniedToday = state.auditLog.filter(a => a.action === 'ACCESS_DENIED').length;
  const pendingRequests = state.accessRequests.filter(r => r.status === 'Pending').length;
  const openSections = state.sections.filter(s => s.status === 'Open').length;

  return `
    <h1 class="page-title">Welcome, ${escapeHtml(state.user.name.split(' ')[0])}</h1>
    <p class="page-desc">${escapeHtml(ROLE_DEFINITIONS[state.user.role].desc)}. Permissions are applied at both menu and action level.</p>
    <div class="stat-row">
      <div class="stat"><div class="n">${state.students.length}</div><div class="l">Total Students</div><div class="s">${active} active, ${inactive} inactive</div></div>
      <div class="stat"><div class="n">${state.subjects.length}</div><div class="l">Subjects</div><div class="s">${openSections} open sections</div></div>
      <div class="stat"><div class="n">${pendingRequests}</div><div class="l">Pending Requests</div><div class="s">Access workflow</div></div>
      <div class="stat"><div class="n">${visiblePerms}</div><div class="l">Your Permissions</div><div class="s">${lockedUsers} locked, ${deniedToday} denied</div></div>
    </div>
    <div class="grid2">
      <div class="card">
        <h2>Current RBAC Scope</h2>
        <p class="page-desc">Your role: <strong>${escapeHtml(state.user.role)}</strong></p>
        ${effectivePermissionsForUser(state.user).map(p => `<span class="permission-chip">${escapeHtml(p)}</span>`).join('')}
      </div>
      <div class="card">
        <h2>Security Posture</h2>
        <table>
          <tr><th>Control</th><th>Status</th></tr>
          <tr><td>Fixed role assignment</td><td><span class="tag ok">Enabled</span></td></tr>
          <tr><td>MFA for privileged roles</td><td><span class="tag ok">${privilegedUsers} accounts</span></td></tr>
          <tr><td>Failed login lockout</td><td><span class="tag ok">${MAX_FAILED_ATTEMPTS} attempts</span></td></tr>
          <tr><td>Session timeout</td><td><span class="tag info">${SESSION_SECONDS / 60} minutes demo</span></td></tr>
        </table>
      </div>
    </div>
    <div class="card">
      <h2>Recent Activity</h2>
      <div class="table-wrap">
        <table>
          <tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Event</th><th>Level</th></tr>
          ${state.auditLog.slice(0, 7).map(a => auditRow(a)).join('')}
        </table>
      </div>
    </div>`;
}

function pageStudents() {
  let rows = allowedStudentsForViewing();
  const canUpdate = can('students.update');
  const canDelete = can('students.delete');
  const search = (state._studentSearch || '').trim().toLowerCase();
  const courseFilter = state._studentCourseFilter || 'All';
  const courses = ['All', ...new Set(state.students.map(s => s.course))];

  if (courseFilter !== 'All') rows = rows.filter(s => s.course === courseFilter);
  if (search) {
    rows = rows.filter(s => [s.id, s.first, s.last, s.course, s.year, s.status, s.email]
      .join(' ')
      .toLowerCase()
      .includes(search));
  }

  return `
    <h1 class="page-title">Student Records</h1>
    <p class="page-desc">Student data is filtered by scope: all records for authorized staff, own record only for students.</p>
    <div class="card compact">
      <div class="grid3">
        <div><label>Search student</label><input id="studentSearch" placeholder="Search name, ID, course, email" value="${escapeHtml(state._studentSearch || '')}"></div>
        <div><label>Course filter</label><select id="studentCourseFilter">${courses.map(c => `<option value="${escapeHtml(c)}" ${c === courseFilter ? 'selected' : ''}>${escapeHtml(c)}</option>`).join('')}</select></div>
        <div><label>Visible records</label><input value="${rows.length} record(s) in your RBAC scope" disabled></div>
      </div>
      <div class="flex-end"><button class="btn-secondary" id="applyStudentFilterBtn">Apply filter</button><button class="btn-muted" id="clearStudentFilterBtn">Clear filter</button></div>
    </div>
    <div class="card">
      <div class="table-wrap">
        <table>
          <tr>
            <th>Student No.</th><th>Name</th><th>Course</th><th>Year</th><th>Status</th><th>Email</th>
            ${(canUpdate || canDelete) ? '<th>Actions</th>' : ''}
          </tr>
          ${rows.map(s => `
            <tr>
              <td>${escapeHtml(s.id)}</td>
              <td>${escapeHtml(s.last)}, ${escapeHtml(s.first)}</td>
              <td>${escapeHtml(s.course)}</td>
              <td>${escapeHtml(s.year)}</td>
              <td><span class="tag ${s.status === 'Active' ? 'ok' : 'warn'}">${escapeHtml(s.status)}</span></td>
              <td class="muted">${escapeHtml(s.email)}</td>
              ${(canUpdate || canDelete) ? `
                <td>
                  ${canUpdate ? `<button class="btn-small btn-muted" data-toggle-student="${escapeHtml(s.id)}">Toggle status</button>` : ''}
                  ${canDelete ? `<button class="btn-small btn-danger" data-del-student="${escapeHtml(s.id)}">Delete</button>` : ''}
                </td>` : ''}
            </tr>`).join('') || `<tr><td colspan="7" class="empty">No records found for your role scope or filter.</td></tr>`}
        </table>
      </div>
    </div>`;
}

function pageEnroll() {
  if (!can('students.create')) return pageDenied('Enrollment');

  return `
    <h1 class="page-title">Student Registration & Enrollment</h1>
    <p class="page-desc">Registrar/Admin only. Input validation prevents incomplete or duplicate records.</p>
    <div class="card">
      <div class="grid3">
        <div><label>First name</label><input id="efirst" placeholder="e.g. Maria"></div>
        <div><label>Last name</label><input id="elast" placeholder="e.g. Santos"></div>
        <div><label>Email</label><input id="eemail" placeholder="e.g. maria@school.edu"></div>
        <div><label>Course</label><select id="ecourse"><option>BSIT</option><option>BSCS</option><option>BSCpE</option><option>BSBA</option></select></div>
        <div><label>Year level</label><select id="eyear"><option value="1">1st Year</option><option value="2">2nd Year</option><option value="3">3rd Year</option><option value="4">4th Year</option></select></div>
        <div><label>Status</label><select id="estatus"><option>Active</option><option>Inactive</option></select></div>
      </div>
      <div class="flex-end"><button class="btn-primary" id="enrollBtn">Enroll student</button></div>
    </div>`;
}

function pageAttendance() {
  const canEdit = can('attendance.mark.all');
  const today = todayISO();
  let students = can('attendance.read.all') ? state.students.filter(s => s.status === 'Active') : state.students.filter(s => allowedStudentIdsForOwnScope().includes(s.id));

  return `
    <h1 class="page-title">Attendance Monitoring</h1>
    <p class="page-desc">Marking date: <strong>${today}</strong>. Student role can only view its own attendance.</p>
    <div class="card">
      <div class="table-wrap">
        <table>
          <tr><th>Student No.</th><th>Student</th><th>Course</th><th>Today's Status</th>${canEdit ? '<th>Mark</th>' : ''}</tr>
          ${students.map(s => {
            const rec = state.attendance.find(a => a.studentId === s.id && a.date === today);
            return `
              <tr>
                <td class="muted">${escapeHtml(s.id)}</td>
                <td>${escapeHtml(s.last)}, ${escapeHtml(s.first)}</td>
                <td>${escapeHtml(s.course)}</td>
                <td>${rec ? `<span class="tag ${rec.status === 'Present' ? 'ok' : 'bad'}">${escapeHtml(rec.status)}</span>` : '<span class="muted">Not marked</span>'}</td>
                ${canEdit ? `<td><button class="btn-small btn-primary" data-att="${s.id}|Present">Present</button> <button class="btn-small btn-danger" data-att="${s.id}|Absent">Absent</button></td>` : ''}
              </tr>`;
          }).join('') || `<tr><td colspan="5" class="empty">No attendance records available for your scope.</td></tr>`}
        </table>
      </div>
    </div>`;
}

function pageGrades() {
  const canEdit = can('grades.write.all');
  let students = can('grades.read.all') ? state.students : state.students.filter(s => allowedStudentIdsForOwnScope().includes(s.id));

  return `
    <h1 class="page-title">Grade Recording</h1>
    <p class="page-desc">Teachers can encode grades. Students only see their own grades.</p>
    ${canEdit ? `
      <div class="card">
        <h2>Record a grade</h2>
        <div class="grid3">
          <div><label>Student</label><select id="gstudent">${state.students.map(s => `<option value="${s.id}">${escapeHtml(s.last)}, ${escapeHtml(s.first)}</option>`).join('')}</select></div>
          <div><label>Subject code</label><input id="gsubject" placeholder="e.g. ITP-331L"></div>
          <div><label>Grade numeric</label><input id="ggrade" placeholder="e.g. 1.50"></div>
        </div>
        <div class="flex-end"><button class="btn-primary" id="gradeBtn">Save grade</button></div>
      </div>` : ''}
    <div class="card">
      <div class="table-wrap">
        <table>
          <tr><th>Student No.</th><th>Student</th><th>Subject</th><th>Term</th><th>Grade</th><th>Encoded By</th></tr>
          ${state.grades.filter(g => students.find(s => s.id === g.studentId)).map(g => {
            const s = state.students.find(st => st.id === g.studentId);
            return `<tr><td class="muted">${escapeHtml(g.studentId)}</td><td>${escapeHtml(s ? s.last + ', ' + s.first : g.studentId)}</td><td>${escapeHtml(g.subject)}</td><td>${escapeHtml(g.term)}</td><td><strong>${escapeHtml(g.grade)}</strong></td><td class="muted">${escapeHtml(g.encodedBy || 'System')}</td></tr>`;
          }).join('') || `<tr><td colspan="6" class="empty">No grades available for your scope.</td></tr>`}
        </table>
      </div>
    </div>`;
}

function pageReports() {
  if (!can('reports.read')) return pageDenied('Reports');
  const courses = [...new Set(state.students.map(s => s.course))];
  const subjects = [...new Set(state.grades.map(g => g.subject))];
  const today = todayISO();
  const present = state.attendance.filter(a => a.date === today && a.status === 'Present').length;
  const absent = state.attendance.filter(a => a.date === today && a.status === 'Absent').length;
  const total = state.students.filter(s => s.status === 'Active').length;

  return `
    <h1 class="page-title">Reports</h1>
    <p class="page-desc">Generated summaries for institutional decision-making. Export is controlled by a separate RBAC permission.</p>
    <div class="flex-end" style="margin-top:-8px;margin-bottom:14px">
      ${can('reports.export') ? '<button class="btn-secondary" id="reportExportBtn">Export reports CSV</button>' : '<span class="tag warn">Report export not allowed</span>'}
    </div>
    <div class="grid2">
      <div class="card">
        <h2>Enrollment Summary by Course</h2>
        <table>
          <tr><th>Course</th><th>Active</th><th>Inactive</th><th>Total</th></tr>
          ${courses.map(c => {
            const a = state.students.filter(s => s.course === c && s.status === 'Active').length;
            const i = state.students.filter(s => s.course === c && s.status === 'Inactive').length;
            return `<tr><td>${escapeHtml(c)}</td><td>${a}</td><td>${i}</td><td><strong>${a + i}</strong></td></tr>`;
          }).join('')}
        </table>
      </div>
      <div class="card">
        <h2>Grade Distribution</h2>
        <table>
          <tr><th>Subject</th><th>Records</th><th>Highest</th><th>Lowest</th><th>Average</th></tr>
          ${subjects.map(sub => {
            const recs = state.grades.filter(g => g.subject === sub);
            const vals = recs.map(g => parseFloat(g.grade));
            const avg = (vals.reduce((a, v) => a + v, 0) / vals.length).toFixed(2);
            return `<tr><td>${escapeHtml(sub)}</td><td>${recs.length}</td><td>${Math.min(...vals).toFixed(2)}</td><td>${Math.max(...vals).toFixed(2)}</td><td><strong>${avg}</strong></td></tr>`;
          }).join('') || `<tr><td colspan="5" class="empty">No grade data yet.</td></tr>`}
        </table>
      </div>
    </div>
    <div class="grid2">
      <div class="card">
        <h2>Today Attendance Summary</h2>
        <table><tr><th>Date</th><th>Present</th><th>Absent</th><th>Not Marked</th><th>Active Students</th></tr><tr><td>${today}</td><td>${present}</td><td>${absent}</td><td>${total - present - absent}</td><td>${total}</td></tr></table>
      </div>
      <div class="card">
        <h2>Academic Setup Summary</h2>
        <table><tr><th>Metric</th><th>Count</th></tr><tr><td>Subjects</td><td>${state.subjects.length}</td></tr><tr><td>Sections</td><td>${state.sections.length}</td></tr><tr><td>Open Sections</td><td>${state.sections.filter(s => s.status === 'Open').length}</td></tr></table>
      </div>
    </div>`;
}

function pageUsers() {
  if (!canAny(['users.read', 'users.manage', 'roles.read'])) return pageDenied('Users & Roles');
  const canManage = can('users.manage');
  const roles = Object.keys(ROLE_DEFINITIONS);

  return `
    <h1 class="page-title">Users & Roles</h1>
    <p class="page-desc">Identity and Access Management. Enable/disable users, change roles, and turn permissions on/off from the matrix.</p>
    ${can('users.read') || canManage ? `
      <div class="card">
        <div class="flex-between">
          <h2>User Accounts</h2>
          <span class="badge info">${state.users.length} accounts</span>
        </div>
        <div class="table-wrap">
          <table>
            <tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Failed</th><th>Locked</th><th>MFA</th><th>Last Login</th>${canManage ? '<th>Actions</th>' : ''}</tr>
            ${state.users.map(u => `
              <tr>
                <td>${escapeHtml(u.name)}</td>
                <td class="muted">${escapeHtml(u.email)}</td>
                <td>${canManage && u.id !== state.user.id ? `<select data-role-change="${u.id}" ${can('roles.manage') ? '' : 'disabled'}>${roles.map(r => `<option value="${r}" ${r === u.role ? 'selected' : ''}>${escapeHtml(r)}</option>`).join('')}</select>` : `<span class="tag ${isPrivilegedRole(u.role) ? 'purple' : 'info'}">${escapeHtml(u.role)}</span>`}</td>
                <td><span class="tag ${u.status === 'Active' ? 'ok' : 'bad'}">${escapeHtml(u.status)}</span></td>
                <td>${u.failedAttempts}</td>
                <td>${isLocked(u) ? `<span class="tag bad">${escapeHtml(lockRemaining(u))}</span>` : '<span class="muted">No</span>'}</td>
                <td>${u.mfa ? '<span class="tag ok">Required</span>' : '<span class="muted">No</span>'}</td>
                <td class="muted">${escapeHtml(formatDateTime(u.lastLogin))}</td>
                ${canManage ? `<td>
                  ${u.id !== state.user.id ? `<button class="btn-small ${u.status === 'Active' ? 'btn-danger' : 'btn-primary'}" data-toggle-user="${u.id}">${u.status === 'Active' ? 'Disable' : 'Enable'}</button>` : '<span class="muted">Current user</span>'}
                  <button class="btn-small btn-muted" data-reset-lock="${u.id}">Reset lock</button>
                  ${u.id !== state.user.id ? `<button class="btn-small btn-secondary" data-mfa-toggle="${u.id}">${u.mfa ? 'MFA Off' : 'MFA On'}</button>` : ''}
                </td>` : ''}
              </tr>`).join('')}
          </table>
        </div>
      </div>` : ''}
    ${canManage ? `
      <div class="card">
        <h2>Create Demo User</h2>
        <div class="grid3">
          <div><label>Full name</label><input id="uname" placeholder="e.g. Ana Cruz"></div>
          <div><label>Email</label><input id="uemail" placeholder="e.g. ana@school.edu"></div>
          <div><label>Temporary Password</label><input id="upassword" placeholder="e.g. Password123"></div>
          <div><label>Role</label><select id="urole">${roles.map(r => `<option>${escapeHtml(r)}</option>`).join('')}</select></div>
          <div><label>Link Student ID</label><select id="ustudent"><option value="">None</option>${state.students.map(s => `<option value="${s.id}">${s.id} — ${escapeHtml(studentFullName(s))}</option>`).join('')}</select></div>
          <div><label>MFA</label><select id="umfa"><option value="false">Not required</option><option value="true">Required</option></select></div>
        </div>
        <div class="flex-end"><button class="btn-primary" id="createUserBtn">Create user</button></div>
      </div>` : ''}
    ${can('roles.read') ? renderPermissionMatrix() : ''}`;
}

function renderPermissionMatrix() {
  const roleNames = Object.keys(ROLE_DEFINITIONS);
  const permKeys = Object.keys(PERMISSIONS);
  const editable = can('permissions.manage');
  return `
    <div class="card">
      <div class="flex-between">
        <div>
          <h2>Editable RBAC Permission Matrix</h2>
          <p class="page-desc">Turn permissions on/off per role. These checkboxes control the menus and the action guards.</p>
        </div>
        ${editable ? `<button class="btn-small btn-muted" id="resetRolePermissionsBtn">Reset default permissions</button>` : `<span class="tag warn">Read-only</span>`}
      </div>
      <div class="warning-box">
        Protected Administrator permissions cannot be turned off here to prevent locking the system owner out of RBAC management.
      </div>
      <div class="table-wrap matrix-wrap">
        <table class="matrix-table">
          <tr>
            <th>Permission</th><th>Group</th>
            ${roleNames.map(r => `<th>${escapeHtml(r)}<br><span class="muted">${rolePermissions(r).length} perms</span></th>`).join('')}
          </tr>
          ${permKeys.map(p => `
            <tr>
              <td><code>${escapeHtml(p)}</code><br><span class="muted">${escapeHtml(PERMISSIONS[p].label)}</span></td>
              <td>${escapeHtml(PERMISSIONS[p].group)}</td>
              ${roleNames.map(r => {
                const checked = roleHasPermission(r, p);
                const protectedCell = protectedRolePermission(r, p);
                return `<td class="matrix-cell">
                  <label class="switch-check ${protectedCell ? 'locked' : ''}" title="${protectedCell ? 'Protected permission' : 'Toggle permission'}">
                    <input type="checkbox" data-role-permission-role="${escapeHtml(r)}" data-role-permission-key="${escapeHtml(p)}" ${checked ? 'checked' : ''} ${(!editable || protectedCell) ? 'disabled' : ''}>
                    <span>${checked ? 'On' : 'Off'}</span>
                  </label>
                </td>`;
              }).join('')}
            </tr>`).join('')}
        </table>
      </div>
    </div>
    <div class="card">
      <h2>Permission Count by Role</h2>
      <div class="table-wrap">
        <table>
          <tr><th>Role</th><th>Type</th>${permissionGroups().map(g => `<th>${escapeHtml(g)}</th>`).join('')}<th>Total</th></tr>
          ${roleNames.map(r => `<tr><td>${escapeHtml(r)}</td><td>${escapeHtml(ROLE_DEFINITIONS[r].type)}</td>${permissionGroups().map(g => `<td>${countPermissionsByGroup(r, g)}</td>`).join('')}<td><strong>${rolePermissions(r).length}</strong></td></tr>`).join('')}
        </table>
      </div>
    </div>
    ${editable ? renderUserPermissionOverrides() : ''}`;
}

function renderUserPermissionOverrides() {
  const target = selectedOverrideUser();
  if (!target) {
    return `<div class="card"><h2>User Permission Overrides</h2><div class="empty">No other users available.</div></div>`;
  }
  const overrides = state.userPermissionOverrides?.[String(target.id)] || { grants: [], denies: [] };
  const rolePerms = rolePermissions(target.role);
  const effective = effectivePermissionsForUser(target);
  const permKeys = Object.keys(PERMISSIONS);
  return `
    <div class="card">
      <div class="flex-between">
        <div>
          <h2>User Permission Overrides</h2>
          <p class="page-desc">Optional advanced control: grant or deny a permission for a specific user without changing the whole role.</p>
        </div>
        <span class="badge purple">Selected: ${escapeHtml(target.name)}</span>
      </div>
      <div class="grid3">
        <div>
          <label>Select user</label>
          <select id="permUserSelect">
            ${state.users.filter(u => u.id !== state.user.id).map(u => `<option value="${u.id}" ${u.id === target.id ? 'selected' : ''}>${escapeHtml(u.name)} — ${escapeHtml(u.role)}</option>`).join('')}
          </select>
        </div>
        <div><label>Base role</label><input value="${escapeHtml(target.role)}" disabled></div>
        <div><label>Effective permissions</label><input value="${effective.length} permissions" disabled></div>
      </div>
      <div class="hint">
        <strong>Grant</strong> adds an extra permission to this user. <strong>Deny</strong> removes a permission from this user even if the role has it. Deny wins over grant.
      </div>
      <div class="flex-end"><button class="btn-small btn-muted" data-clear-overrides="${target.id}">Clear overrides for this user</button></div>
      <div class="table-wrap matrix-wrap" style="margin-top:14px">
        <table class="matrix-table">
          <tr><th>Permission</th><th>Group</th><th>Role Default</th><th>Grant User</th><th>Deny User</th><th>Effective Result</th></tr>
          ${permKeys.map(p => {
            const base = rolePerms.includes(p);
            const granted = overrides.grants.includes(p);
            const denied = overrides.denies.includes(p);
            const allowed = effective.includes(p);
            return `<tr>
              <td><code>${escapeHtml(p)}</code><br><span class="muted">${escapeHtml(PERMISSIONS[p].label)}</span></td>
              <td>${escapeHtml(PERMISSIONS[p].group)}</td>
              <td>${base ? '<span class="permission-yes">On</span>' : '<span class="permission-no">Off</span>'}</td>
              <td class="matrix-cell"><input type="checkbox" data-user-perm-grant="${target.id}|${escapeHtml(p)}" ${granted ? 'checked' : ''} ${base ? 'disabled' : ''}></td>
              <td class="matrix-cell"><input type="checkbox" data-user-perm-deny="${target.id}|${escapeHtml(p)}" ${denied ? 'checked' : ''} ${(!base && !granted) ? 'disabled' : ''}></td>
              <td>${allowed ? '<span class="tag ok">Allowed</span>' : '<span class="tag bad">Blocked</span>'}</td>
            </tr>`;
          }).join('')}
        </table>
      </div>
    </div>`;
}


function pageAcademics() {
  if (!canAny(['subjects.read', 'subjects.manage', 'sections.read', 'sections.manage'])) return pageDenied('Academics');
  const canSubjectManage = can('subjects.manage');
  const canSectionManage = can('sections.manage');
  return `
    <h1 class="page-title">Academics</h1>
    <p class="page-desc">Manage subjects and class sections. These are separated from enrollment so permissions stay least-privilege.</p>
    <div class="grid2">
      <div class="card">
        <div class="flex-between"><h2>Subject Catalog</h2>${canSubjectManage ? '<span class="badge ok">Editable</span>' : '<span class="badge warn">Read-only</span>'}</div>
        ${canSubjectManage ? `
          <div class="grid2">
            <div><label>Subject Code</label><input id="subCode" placeholder="e.g. ITP-331L"></div>
            <div><label>Units</label><input id="subUnits" placeholder="3"></div>
            <div><label>Title</label><input id="subTitle" placeholder="Subject title"></div>
            <div><label>Course</label><select id="subCourse"><option>BSIT</option><option>BSCS</option><option>BSCpE</option><option>BSBA</option></select></div>
            <div><label>Year</label><select id="subYear"><option value="1">1st Year</option><option value="2">2nd Year</option><option value="3">3rd Year</option><option value="4">4th Year</option></select></div>
            <div><label>Semester</label><select id="subSem"><option>1st Sem</option><option>2nd Sem</option><option>Summer</option></select></div>
          </div>
          <div class="flex-end"><button class="btn-primary" id="addSubjectBtn">Add subject</button></div>` : ''}
        <div class="table-wrap" style="margin-top:14px">
          <table>
            <tr><th>Code</th><th>Title</th><th>Units</th><th>Course</th><th>Year</th><th>Status</th>${canSubjectManage ? '<th>Action</th>' : ''}</tr>
            ${state.subjects.map(s => `<tr><td><strong>${escapeHtml(s.code)}</strong></td><td>${escapeHtml(s.title)}</td><td>${escapeHtml(s.units)}</td><td>${escapeHtml(s.course)}</td><td>${escapeHtml(s.year)}</td><td><span class="tag ${s.status === 'Active' ? 'ok' : 'warn'}">${escapeHtml(s.status)}</span></td>${canSubjectManage ? `<td><button class="btn-small btn-muted" data-toggle-subject="${escapeHtml(s.code)}">Toggle</button></td>` : ''}</tr>`).join('')}
          </table>
        </div>
      </div>
      <div class="card">
        <div class="flex-between"><h2>Class Sections</h2>${canSectionManage ? '<span class="badge ok">Editable</span>' : '<span class="badge warn">Read-only</span>'}</div>
        ${canSectionManage ? `
          <div class="grid2">
            <div><label>Section ID</label><input id="secId" placeholder="e.g. BSIT-3B"></div>
            <div><label>Section Name</label><input id="secName" placeholder="e.g. BSIT 3B"></div>
            <div><label>Course</label><select id="secCourse"><option>BSIT</option><option>BSCS</option><option>BSCpE</option><option>BSBA</option></select></div>
            <div><label>Year</label><select id="secYear"><option value="1">1st Year</option><option value="2">2nd Year</option><option value="3">3rd Year</option><option value="4">4th Year</option></select></div>
            <div><label>Adviser</label><input id="secAdviser" placeholder="Adviser name"></div>
            <div><label>Capacity</label><input id="secCapacity" placeholder="40"></div>
          </div>
          <div class="flex-end"><button class="btn-primary" id="addSectionBtn">Add section</button></div>` : ''}
        <div class="table-wrap" style="margin-top:14px">
          <table>
            <tr><th>ID</th><th>Name</th><th>Course</th><th>Year</th><th>Adviser</th><th>Capacity</th><th>Status</th>${canSectionManage ? '<th>Action</th>' : ''}</tr>
            ${state.sections.map(s => `<tr><td><strong>${escapeHtml(s.id)}</strong></td><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.course)}</td><td>${escapeHtml(s.year)}</td><td>${escapeHtml(s.adviser)}</td><td>${escapeHtml(s.capacity)}</td><td><span class="tag ${s.status === 'Open' ? 'ok' : 'warn'}">${escapeHtml(s.status)}</span></td>${canSectionManage ? `<td><button class="btn-small btn-muted" data-toggle-section="${escapeHtml(s.id)}">Toggle</button></td>` : ''}</tr>`).join('')}
          </table>
        </div>
      </div>
    </div>`;
}

function pageAccessRequests() {
  if (!canAny(['requests.create', 'requests.review'])) return pageDenied('Access Requests');
  const mine = state.accessRequests.filter(r => r.requesterId === state.user.id);
  const canReview = can('requests.review');
  const requestable = Object.keys(PERMISSIONS).filter(p => !effectivePermissionsForUser(state.user).includes(p));
  const rows = canReview ? state.accessRequests : mine;
  return `
    <h1 class="page-title">Access Requests</h1>
    <p class="page-desc">Users can request extra permissions. Approvers can approve a request, which creates a user-specific permission grant.</p>
    ${can('requests.create') ? `
      <div class="card">
        <h2>Request Additional Permission</h2>
        <div class="grid2">
          <div><label>Permission</label><select id="requestPermission">${requestable.map(p => `<option value="${escapeHtml(p)}" ${state._requestPermission === p ? 'selected' : ''}>${escapeHtml(p)} — ${escapeHtml(PERMISSIONS[p].label)}</option>`).join('')}</select></div>
          <div><label>Reason</label><input id="requestReason" placeholder="Explain why this access is needed" value="${escapeHtml(state._requestReason || '')}"></div>
        </div>
        <div class="flex-end"><button class="btn-primary" id="submitAccessRequestBtn" ${requestable.length ? '' : 'disabled'}>Submit request</button></div>
        ${requestable.length ? '' : '<div class="success-box">Your current account already has all available demo permissions.</div>'}
      </div>` : ''}
    <div class="card">
      <div class="flex-between"><h2>${canReview ? 'All Requests' : 'My Requests'}</h2><span class="badge info">${rows.filter(r => r.status === 'Pending').length} pending</span></div>
      <div class="table-wrap">
        <table>
          <tr><th>ID</th><th>Requester</th><th>Permission</th><th>Reason</th><th>Status</th><th>Created</th>${canReview ? '<th>Decision</th>' : ''}</tr>
          ${rows.map(r => {
            const requester = state.users.find(u => u.id === r.requesterId);
            const tag = r.status === 'Approved' ? 'ok' : r.status === 'Denied' ? 'bad' : 'warn';
            return `<tr><td>${r.id}</td><td>${escapeHtml(requester ? requester.name : 'Unknown')}</td><td><code>${escapeHtml(r.permissionKey)}</code><br><span class="muted">${escapeHtml(PERMISSIONS[r.permissionKey]?.label || '')}</span></td><td>${escapeHtml(r.reason)}</td><td><span class="tag ${tag}">${escapeHtml(r.status)}</span></td><td class="muted">${formatDateTime(r.createdAt)}</td>${canReview ? `<td>${r.status === 'Pending' ? `<button class="btn-small btn-primary" data-approve-request="${r.id}">Approve</button> <button class="btn-small btn-danger" data-deny-request="${r.id}">Deny</button>` : `<span class="muted">${escapeHtml(r.decisionNote || r.status)}</span>`}</td>` : ''}</tr>`;
          }).join('') || `<tr><td colspan="7" class="empty">No access requests yet.</td></tr>`}
        </table>
      </div>
    </div>`;
}

function pageAccount() {
  if (!canAny(['account.read.self', 'account.password.change'])) return pageDenied('My Account');
  const live = state.users.find(u => u.id === state.user.id) || state.user;
  const perms = effectivePermissionsForUser(live);
  return `
    <h1 class="page-title">My Account</h1>
    <p class="page-desc">Self-service account details and password change. This page is also controlled by RBAC.</p>
    <div class="grid2">
      <div class="card">
        <h2>Account Details</h2>
        <table>
          <tr><th>Field</th><th>Value</th></tr>
          <tr><td>Name</td><td>${escapeHtml(live.name)}</td></tr>
          <tr><td>Email</td><td>${escapeHtml(live.email)}</td></tr>
          <tr><td>Role</td><td><span class="tag info">${escapeHtml(live.role)}</span></td></tr>
          <tr><td>Status</td><td><span class="tag ${live.status === 'Active' ? 'ok' : 'bad'}">${escapeHtml(live.status || 'Active')}</span></td></tr>
          <tr><td>MFA</td><td>${live.mfa ? '<span class="tag ok">Required</span>' : '<span class="tag warn">Not required</span>'}</td></tr>
          <tr><td>Last Login</td><td>${formatDateTime(live.lastLogin)}</td></tr>
        </table>
      </div>
      <div class="card">
        <h2>Change Password</h2>
        ${can('account.password.change') ? `
          <div><label>Current Password</label><input id="currentPassword" type="password" autocomplete="current-password"></div>
          <div style="height:10px"></div>
          <div><label>New Password</label><input id="newPassword" type="password" autocomplete="new-password" placeholder="At least 8 characters"></div>
          <div style="height:10px"></div>
          <div><label>Confirm New Password</label><input id="confirmPassword" type="password" autocomplete="new-password"></div>
          <div class="flex-end"><button class="btn-primary" id="changePasswordBtn">Update password</button></div>` : '<div class="warning-box">Your role cannot change passwords.</div>'}
        ${state._accountError ? `<div class="error-box">${escapeHtml(state._accountError)}</div>` : ''}
        ${state._accountMessage ? `<div class="success-box">${escapeHtml(state._accountMessage)}</div>` : ''}
        <div class="hint">For a real system, passwords must be hashed on the server and never stored as plain text.</div>
      </div>
    </div>
    <div class="card">
      <h2>My Effective Permissions</h2>
      ${perms.map(p => `<span class="permission-chip">${escapeHtml(p)}</span>`).join('') || '<div class="empty">No permissions available.</div>'}
    </div>`;
}

function pageSecurity() {
  if (!canAny(['audit.read', 'backup.run'])) return pageDenied('Security Audit');
  return `
    <h1 class="page-title">Security & Audit Log</h1>
    <p class="page-desc">Detect, respond, and recover controls: audit review, denied access tracking, and backup snapshots.</p>
    <div class="grid2">
      <div class="card">
        <h2>System Backup</h2>
        <p class="muted">Last backup: ${escapeHtml(state.backupTime || 'No backup has been run yet')}</p>
        ${can('backup.run') ? '<button class="btn-primary" id="backupBtn">Run backup snapshot</button>' : '<span class="tag bad">No backup permission</span>'}
      </div>
      <div class="card">
        <h2>Audit Export</h2>
        <p class="muted">Export audit records for review, compliance, or incident response documentation.</p>
        ${can('audit.export') ? '<button class="btn-secondary" id="auditExportBtn">Export audit CSV</button>' : '<span class="tag bad">No export permission</span>'}
      </div>
    </div>
    ${can('audit.read') ? `
    <div class="card">
      <h2>Audit Trail</h2>
      <div class="table-wrap">
        <table>
          <tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Event</th><th>Level</th><th>Client</th></tr>
          ${state.auditLog.map(a => auditRow(a, true)).join('')}
        </table>
      </div>
    </div>` : ''}`;
}

function auditRow(a, showClient) {
  return `
    <tr class="audit-${escapeHtml(a.level)}">
      <td class="muted">${escapeHtml(a.time)}</td>
      <td>${escapeHtml(a.actor)}</td>
      <td>${escapeHtml(a.role)}</td>
      <td><code>${escapeHtml(a.action)}</code></td>
      <td>${escapeHtml(a.event)}</td>
      <td><span class="tag ${a.level === 'bad' ? 'bad' : a.level === 'warn' ? 'warn' : 'ok'}">${escapeHtml(a.level.toUpperCase())}</span></td>
      ${showClient ? `<td class="muted">${escapeHtml(a.userAgent || 'Browser')}</td>` : ''}
    </tr>`;
}

function pagePolicies() {
  if (!can('policy.read')) return pageDenied('Security Policy');
  return `
    <h1 class="page-title">Security Policy Center</h1>
    <p class="page-desc">Advanced RBAC is strongest when paired with clear rules for access, monitoring, and accountability.</p>
    <div class="grid2">
      <div class="card">
        <h2>Access Control Rules</h2>
        ${state.policies.map((p, i) => `
          <div class="policy-item">
            <strong>${escapeHtml(p.key)}</strong>
            <p>${escapeHtml(p.detail)}</p>
            ${can('policy.manage') ? `<div class="flex-end"><button class="btn-small btn-muted" data-policy-edit="${i}">Edit</button></div>` : ''}
          </div>`).join('')}
      </div>
      <div class="card">
        <h2>Why this is more proper RBAC</h2>
        <table>
          <tr><th>Weak Design</th><th>Advanced Design</th></tr>
          <tr><td>User chooses role during login</td><td>Role is assigned to a user account</td></tr>
          <tr><td>Only hides menu buttons</td><td>Checks page and action permissions</td></tr>
          <tr><td>No account lockout</td><td>Locks accounts after failed login attempts</td></tr>
          <tr><td>No evidence trail</td><td>Logs sign-in, denied access, changes, exports</td></tr>
          <tr><td>One admin does everything</td><td>Separation of duties with Security Officer</td></tr>
        </table>
      </div>
    </div>`;
}

/* ============================================================
   7. EVENT WIRING
   ============================================================ */

function wireEvents() {
  if (!state.user) {
    wireLoginEvents();
    return;
  }

  const logoutBtn = document.getElementById('logoutBtn');
  if (logoutBtn) logoutBtn.onclick = () => logout('Signed out manually.');

  document.querySelectorAll('[data-page]').forEach(el => {
    el.onclick = () => {
      state.page = el.dataset.page;
      saveState();
      render();
    };
  });

  wireStudentEvents();
  wireEnrollmentEvents();
  wireAttendanceEvents();
  wireGradeEvents();
  wireAcademicEvents();
  wireReportEvents();
  wireAccessRequestEvents();
  wireUserEvents();
  wirePermissionMatrixEvents();
  wireAccountEvents();
  wireSecurityEvents();
  wirePolicyEvents();
}

function wireLoginEvents() {
  const emailInput = document.getElementById('loginEmail');
  const passwordInput = document.getElementById('loginPassword');
  const loginBtn = document.getElementById('loginBtn');
  const resetDemoBtn = document.getElementById('resetDemoBtn');

  if (emailInput) emailInput.oninput = e => { state._loginEmail = e.target.value; saveState(); };
  if (passwordInput) passwordInput.oninput = e => { state._loginPassword = e.target.value; saveState(); };
  if (resetDemoBtn) resetDemoBtn.onclick = resetDemoData;

  document.querySelectorAll('[data-fill-user]').forEach(el => {
    el.onclick = () => {
      const user = state.users.find(u => u.id === Number(el.dataset.fillUser));
      if (!user) return;
      state._loginEmail = user.email;
      state._loginPassword = user.password;
      state._loginError = null;
      saveState();
      render();
    };
  });

  if (loginBtn) {
    loginBtn.onclick = () => {
      const email = (document.getElementById('loginEmail').value || '').trim().toLowerCase();
      const password = document.getElementById('loginPassword').value || '';
      const user = state.users.find(u => u.email.toLowerCase() === email);

      if (!email || !password) {
        state._loginError = 'Enter both email and password.';
        render();
        return;
      }

      if (!user) {
        log('Unknown', 'Guest', 'LOGIN_FAILED', `Failed login for unknown email: ${email}`, 'bad');
        state._loginError = 'Invalid email or password.';
        render();
        return;
      }

      if (user.status !== 'Active') {
        log(user.name, user.role, 'LOGIN_BLOCKED', 'Login blocked because account is disabled.', 'bad');
        state._loginError = 'This account is disabled. Contact the system administrator.';
        render();
        return;
      }

      if (isLocked(user)) {
        log(user.name, user.role, 'LOGIN_LOCKED', `Login blocked. Account locked for ${lockRemaining(user)}.`, 'bad');
        state._loginError = `Account locked. Try again in ${lockRemaining(user)}.`;
        render();
        return;
      }

      if (password !== user.password) {
        user.failedAttempts += 1;
        let message = `Invalid password. Attempt ${user.failedAttempts}/${MAX_FAILED_ATTEMPTS}.`;
        if (user.failedAttempts >= MAX_FAILED_ATTEMPTS) {
          user.lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString();
          message = `Too many failed attempts. Account locked for ${LOCK_MINUTES} minutes.`;
          log(user.name, user.role, 'ACCOUNT_LOCKED', message, 'bad');
        } else {
          log(user.name, user.role, 'LOGIN_FAILED', message, 'warn');
        }
        state._loginError = message;
        saveState();
        render();
        return;
      }

      if (user.mfa) {
        state._pendingMfaUserId = user.id;
        state._mfaCode = '';
        state._mfaError = null;
        state._loginError = null;
        log(user.name, user.role, 'MFA_REQUIRED', 'Password accepted; MFA verification required.', 'ok');
        saveState();
        render();
        return;
      }

      completeLogin(user, 'password');
    };
  }

  const mfaCode = document.getElementById('mfaCode');
  const verifyMfaBtn = document.getElementById('verifyMfaBtn');
  const cancelMfaBtn = document.getElementById('cancelMfaBtn');

  if (mfaCode) mfaCode.oninput = e => { state._mfaCode = e.target.value; saveState(); };
  if (cancelMfaBtn) cancelMfaBtn.onclick = () => {
    const pending = state.users.find(u => u.id === state._pendingMfaUserId);
    if (pending) log(pending.name, pending.role, 'MFA_CANCELLED', 'User cancelled MFA verification.', 'warn');
    state._pendingMfaUserId = null;
    state._mfaCode = '';
    state._mfaError = null;
    saveState();
    render();
  };
  if (verifyMfaBtn) verifyMfaBtn.onclick = () => {
    const pending = state.users.find(u => u.id === state._pendingMfaUserId);
    if (!pending) return;
    if ((document.getElementById('mfaCode').value || '').trim() !== DEMO_OTP) {
      state._mfaError = 'Invalid MFA code.';
      log(pending.name, pending.role, 'MFA_FAILED', 'Invalid MFA code entered.', 'bad');
      saveState();
      render();
      return;
    }
    log(pending.name, pending.role, 'MFA_SUCCESS', 'MFA verification completed.', 'ok');
    completeLogin(pending, 'password + MFA');
  };
}

function wireStudentEvents() {
  const studentSearch = document.getElementById('studentSearch');
  const studentCourseFilter = document.getElementById('studentCourseFilter');
  const applyStudentFilterBtn = document.getElementById('applyStudentFilterBtn');
  const clearStudentFilterBtn = document.getElementById('clearStudentFilterBtn');
  if (studentSearch) studentSearch.oninput = e => { state._studentSearch = e.target.value; saveState(); };
  if (studentCourseFilter) studentCourseFilter.onchange = e => { state._studentCourseFilter = e.target.value; saveState(); render(); };
  if (applyStudentFilterBtn) applyStudentFilterBtn.onclick = () => { state._studentSearch = (document.getElementById('studentSearch').value || '').trim(); saveState(); render(); };
  if (clearStudentFilterBtn) clearStudentFilterBtn.onclick = () => { state._studentSearch = ''; state._studentCourseFilter = 'All'; saveState(); render(); };

  document.querySelectorAll('[data-toggle-student]').forEach(el => {
    el.onclick = () => {
      if (!guard('students.update', 'update student status')) return;
      const s = state.students.find(st => st.id === el.dataset.toggleStudent);
      if (!s) return;
      s.status = s.status === 'Active' ? 'Inactive' : 'Active';
      log(state.user.name, state.user.role, 'STUDENT_STATUS_UPDATE', `Changed ${studentFullName(s)} to ${s.status}.`, 'ok');
      toast('Student status updated.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-del-student]').forEach(el => {
    el.onclick = () => {
      if (!guard('students.delete', 'delete student record')) return;
      const s = state.students.find(st => st.id === el.dataset.delStudent);
      if (!s) return;
      if (!confirm(`Delete ${studentFullName(s)}? This removes related attendance and grade demo records.`)) return;
      state.students = state.students.filter(st => st.id !== s.id);
      state.attendance = state.attendance.filter(a => a.studentId !== s.id);
      state.grades = state.grades.filter(g => g.studentId !== s.id);
      state.users.forEach(u => { if (u.studentId === s.id) u.studentId = null; });
      log(state.user.name, state.user.role, 'STUDENT_DELETE', `Deleted student record ${studentFullName(s)} (${s.id}).`, 'warn');
      toast('Student deleted.');
      saveState();
      render();
    };
  });
}

function wireEnrollmentEvents() {
  const enrollBtn = document.getElementById('enrollBtn');
  if (!enrollBtn) return;
  enrollBtn.onclick = () => {
    if (!guard('students.create', 'enroll student')) return;
    const first = document.getElementById('efirst').value.trim();
    const last = document.getElementById('elast').value.trim();
    const email = document.getElementById('eemail').value.trim().toLowerCase();
    const course = document.getElementById('ecourse').value;
    const year = document.getElementById('eyear').value;
    const status = document.getElementById('estatus').value;

    if (!first || !last || !email) { toast('Please complete all required fields.'); return; }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { toast('Please enter a valid email address.'); return; }
    if (state.students.some(s => s.email.toLowerCase() === email)) { toast('A student with that email already exists.'); return; }

    const id = nextStudentId();
    state.students.push({ id, first, last, email, course, year, status });
    log(state.user.name, state.user.role, 'STUDENT_ENROLL', `Enrolled ${first} ${last} (${id}).`, 'ok');
    toast('Student enrolled successfully.');
    state.page = 'students';
    saveState();
    render();
  };
}

function wireAttendanceEvents() {
  document.querySelectorAll('[data-att]').forEach(el => {
    el.onclick = () => {
      if (!guard('attendance.mark.all', 'mark attendance')) return;
      const [sid, status] = el.dataset.att.split('|');
      const today = todayISO();
      state.attendance = state.attendance.filter(a => !(a.studentId === sid && a.date === today));
      state.attendance.push({ studentId: sid, date: today, status, markedBy: state.user.name });
      const s = state.students.find(st => st.id === sid);
      log(state.user.name, state.user.role, 'ATTENDANCE_MARK', `Marked ${s ? studentFullName(s) : sid} as ${status}.`, status === 'Absent' ? 'warn' : 'ok');
      saveState();
      render();
    };
  });
}

function wireGradeEvents() {
  const gradeBtn = document.getElementById('gradeBtn');
  if (!gradeBtn) return;
  gradeBtn.onclick = () => {
    if (!guard('grades.write.all', 'record grades')) return;
    const studentId = document.getElementById('gstudent').value;
    const subject = document.getElementById('gsubject').value.trim().toUpperCase();
    const grade = document.getElementById('ggrade').value.trim();
    if (!subject || !grade) { toast('Enter subject code and numeric grade.'); return; }
    const gradeVal = parseFloat(grade);
    if (Number.isNaN(gradeVal) || gradeVal < 1.0 || gradeVal > 5.0) {
      toast('Grade must be between 1.0 and 5.0.');
      return;
    }
    state.grades.push({ studentId, subject, grade: gradeVal.toFixed(2), term: '1st Sem 2025-2026', encodedBy: state.user.name });
    const s = state.students.find(st => st.id === studentId);
    log(state.user.name, state.user.role, 'GRADE_RECORD', `Recorded ${subject} grade for ${s ? studentFullName(s) : studentId}.`, 'ok');
    toast('Grade saved.');
    saveState();
    render();
  };
}


function wireAcademicEvents() {
  const addSubjectBtn = document.getElementById('addSubjectBtn');
  if (addSubjectBtn) {
    addSubjectBtn.onclick = () => {
      if (!guard('subjects.manage', 'add subject')) return;
      const code = (document.getElementById('subCode').value || '').trim().toUpperCase();
      const title = (document.getElementById('subTitle').value || '').trim();
      const units = parseInt((document.getElementById('subUnits').value || '').trim(), 10);
      const course = document.getElementById('subCourse').value;
      const year = document.getElementById('subYear').value;
      const semester = document.getElementById('subSem').value;
      if (!code || !title || Number.isNaN(units) || units < 1 || units > 6) { toast('Enter subject code, title, and valid units.'); return; }
      if (state.subjects.some(s => s.code.toLowerCase() === code.toLowerCase())) { toast('Subject code already exists.'); return; }
      state.subjects.push({ code, title, units, course, year, semester, status: 'Active' });
      log(state.user.name, state.user.role, 'SUBJECT_CREATE', `Added subject ${code}.`, 'ok');
      toast('Subject added.');
      saveState();
      render();
    };
  }
  document.querySelectorAll('[data-toggle-subject]').forEach(el => {
    el.onclick = () => {
      if (!guard('subjects.manage', 'toggle subject status')) return;
      const sub = state.subjects.find(s => s.code === el.dataset.toggleSubject);
      if (!sub) return;
      sub.status = sub.status === 'Active' ? 'Inactive' : 'Active';
      log(state.user.name, state.user.role, 'SUBJECT_STATUS_UPDATE', `Changed ${sub.code} to ${sub.status}.`, 'warn');
      toast('Subject status updated.');
      saveState();
      render();
    };
  });

  const addSectionBtn = document.getElementById('addSectionBtn');
  if (addSectionBtn) {
    addSectionBtn.onclick = () => {
      if (!guard('sections.manage', 'add section')) return;
      const id = (document.getElementById('secId').value || '').trim().toUpperCase();
      const name = (document.getElementById('secName').value || '').trim();
      const course = document.getElementById('secCourse').value;
      const year = document.getElementById('secYear').value;
      const adviser = (document.getElementById('secAdviser').value || '').trim();
      const capacity = parseInt((document.getElementById('secCapacity').value || '').trim(), 10);
      if (!id || !name || !adviser || Number.isNaN(capacity) || capacity < 1) { toast('Complete section ID, name, adviser, and capacity.'); return; }
      if (state.sections.some(s => s.id.toLowerCase() === id.toLowerCase())) { toast('Section ID already exists.'); return; }
      state.sections.push({ id, name, course, year, adviser, capacity, status: 'Open' });
      log(state.user.name, state.user.role, 'SECTION_CREATE', `Added section ${id}.`, 'ok');
      toast('Section added.');
      saveState();
      render();
    };
  }
  document.querySelectorAll('[data-toggle-section]').forEach(el => {
    el.onclick = () => {
      if (!guard('sections.manage', 'toggle section status')) return;
      const sec = state.sections.find(s => s.id === el.dataset.toggleSection);
      if (!sec) return;
      sec.status = sec.status === 'Open' ? 'Closed' : 'Open';
      log(state.user.name, state.user.role, 'SECTION_STATUS_UPDATE', `Changed ${sec.id} to ${sec.status}.`, 'warn');
      toast('Section status updated.');
      saveState();
      render();
    };
  });
}

function wireReportEvents() {
  const reportExportBtn = document.getElementById('reportExportBtn');
  if (!reportExportBtn) return;
  reportExportBtn.onclick = () => {
    if (!guard('reports.export', 'export reports')) return;
    const rows = [['Report', 'Key', 'Value']];
    [...new Set(state.students.map(s => s.course))].forEach(course => {
      rows.push(['Enrollment by course', course, state.students.filter(s => s.course === course).length]);
    });
    [...new Set(state.grades.map(g => g.subject))].forEach(subject => {
      const vals = state.grades.filter(g => g.subject === subject).map(g => parseFloat(g.grade));
      rows.push(['Average grade', subject, (vals.reduce((a, v) => a + v, 0) / vals.length).toFixed(2)]);
    });
    rows.push(['Attendance today', 'Present', state.attendance.filter(a => a.date === todayISO() && a.status === 'Present').length]);
    rows.push(['Attendance today', 'Absent', state.attendance.filter(a => a.date === todayISO() && a.status === 'Absent').length]);
    log(state.user.name, state.user.role, 'REPORT_EXPORT', 'Reports exported as CSV.', 'warn');
    downloadText(`sims-reports-${todayISO()}.csv`, rows.map(row => row.map(csvEscape).join(',')).join('\n'), 'text/csv;charset=utf-8');
    saveState();
  };
}

function wireAccessRequestEvents() {
  const requestPermission = document.getElementById('requestPermission');
  const requestReason = document.getElementById('requestReason');
  const submitAccessRequestBtn = document.getElementById('submitAccessRequestBtn');
  if (requestPermission) requestPermission.onchange = e => { state._requestPermission = e.target.value; saveState(); };
  if (requestReason) requestReason.oninput = e => { state._requestReason = e.target.value; saveState(); };
  if (submitAccessRequestBtn) {
    submitAccessRequestBtn.onclick = () => {
      if (!guard('requests.create', 'submit access request')) return;
      const permissionKey = document.getElementById('requestPermission').value;
      const reason = (document.getElementById('requestReason').value || '').trim();
      if (!permissionKey || !PERMISSIONS[permissionKey]) { toast('Select a valid permission.'); return; }
      if (effectivePermissionsForUser(state.user).includes(permissionKey)) { toast('You already have that permission.'); return; }
      if (!reason || reason.length < 8) { toast('Provide a clear reason for the request.'); return; }
      if (state.accessRequests.some(r => r.requesterId === state.user.id && r.permissionKey === permissionKey && r.status === 'Pending')) { toast('A pending request for that permission already exists.'); return; }
      const id = state.accessRequests.length ? Math.max(...state.accessRequests.map(r => r.id)) + 1 : 1;
      state.accessRequests.unshift({ id, requesterId: state.user.id, permissionKey, reason, status: 'Pending', createdAt: new Date().toISOString(), decidedAt: null, decidedBy: null, decisionNote: null });
      state._requestPermission = '';
      state._requestReason = '';
      log(state.user.name, state.user.role, 'ACCESS_REQUEST_CREATE', `Requested ${permissionKey}.`, 'ok');
      toast('Access request submitted.');
      saveState();
      render();
    };
  }

  document.querySelectorAll('[data-approve-request]').forEach(el => {
    el.onclick = () => {
      if (!guard('requests.review', 'approve access request')) return;
      const req = state.accessRequests.find(r => r.id === Number(el.dataset.approveRequest));
      if (!req || req.status !== 'Pending') return;
      const target = state.users.find(u => u.id === req.requesterId);
      if (!target || !PERMISSIONS[req.permissionKey]) return;
      const overrides = overridesForUser(target.id);
      overrides.grants = toggleArrayValue(overrides.grants, req.permissionKey, true);
      overrides.denies = toggleArrayValue(overrides.denies, req.permissionKey, false);
      req.status = 'Approved';
      req.decidedAt = new Date().toISOString();
      req.decidedBy = state.user.name;
      req.decisionNote = 'Approved and granted as user override.';
      log(state.user.name, state.user.role, 'ACCESS_REQUEST_APPROVE', `Approved ${req.permissionKey} for ${target.email}.`, 'warn');
      toast('Request approved and permission granted.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-deny-request]').forEach(el => {
    el.onclick = () => {
      if (!guard('requests.review', 'deny access request')) return;
      const req = state.accessRequests.find(r => r.id === Number(el.dataset.denyRequest));
      if (!req || req.status !== 'Pending') return;
      const note = prompt('Reason for denial:', 'Not needed for current duties.') || 'Denied.';
      req.status = 'Denied';
      req.decidedAt = new Date().toISOString();
      req.decidedBy = state.user.name;
      req.decisionNote = note;
      const target = state.users.find(u => u.id === req.requesterId);
      log(state.user.name, state.user.role, 'ACCESS_REQUEST_DENY', `Denied ${req.permissionKey} for ${target ? target.email : req.requesterId}.`, 'warn');
      toast('Request denied.');
      saveState();
      render();
    };
  });
}

function wireAccountEvents() {
  const changePasswordBtn = document.getElementById('changePasswordBtn');
  if (!changePasswordBtn) return;
  changePasswordBtn.onclick = () => {
    if (!guard('account.password.change', 'change own password')) return;
    const live = state.users.find(u => u.id === state.user.id);
    if (!live) return;
    const current = document.getElementById('currentPassword').value || '';
    const next = document.getElementById('newPassword').value || '';
    const confirmNext = document.getElementById('confirmPassword').value || '';
    state._accountMessage = null;
    state._accountError = null;
    if (current !== live.password) state._accountError = 'Current password is incorrect.';
    else if (next.length < 8) state._accountError = 'New password must be at least 8 characters.';
    else if (next !== confirmNext) state._accountError = 'New password and confirmation do not match.';
    else if (next === current) state._accountError = 'New password must be different from the current password.';
    if (state._accountError) { saveState(); render(); return; }
    live.password = next;
    state.user = safeUser(live);
    state._accountMessage = 'Password changed successfully.';
    log(state.user.name, state.user.role, 'PASSWORD_CHANGE', 'User changed own password.', 'warn');
    saveState();
    render();
  };
}

function wireUserEvents() {
  document.querySelectorAll('[data-toggle-user]').forEach(el => {
    el.onclick = () => {
      if (!guard('users.manage', 'enable or disable users')) return;
      const user = state.users.find(u => u.id === Number(el.dataset.toggleUser));
      if (!user || user.id === state.user.id) return;
      user.status = user.status === 'Active' ? 'Disabled' : 'Active';
      log(state.user.name, state.user.role, 'USER_STATUS_UPDATE', `${user.status === 'Active' ? 'Enabled' : 'Disabled'} account ${user.email}.`, 'warn');
      toast('User status updated.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-reset-lock]').forEach(el => {
    el.onclick = () => {
      if (!guard('users.manage', 'reset user lockout')) return;
      const user = state.users.find(u => u.id === Number(el.dataset.resetLock));
      if (!user) return;
      user.failedAttempts = 0;
      user.lockedUntil = null;
      log(state.user.name, state.user.role, 'USER_LOCK_RESET', `Reset lockout for ${user.email}.`, 'ok');
      toast('User lock reset.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-mfa-toggle]').forEach(el => {
    el.onclick = () => {
      if (!guard('users.manage', 'change MFA setting')) return;
      const user = state.users.find(u => u.id === Number(el.dataset.mfaToggle));
      if (!user || user.id === state.user.id) return;
      user.mfa = !user.mfa;
      log(state.user.name, state.user.role, 'MFA_SETTING_CHANGE', `${user.mfa ? 'Enabled' : 'Disabled'} MFA for ${user.email}.`, 'warn');
      toast('MFA setting changed.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-role-change]').forEach(el => {
    el.onchange = () => {
      if (!guard('roles.manage', 'change user role')) return;
      const user = state.users.find(u => u.id === Number(el.dataset.roleChange));
      if (!user || user.id === state.user.id) return;
      const oldRole = user.role;
      user.role = el.value;
      if (isPrivilegedRole(user.role)) user.mfa = true;
      log(state.user.name, state.user.role, 'ROLE_CHANGE', `Changed ${user.email} from ${oldRole} to ${user.role}.`, 'warn');
      toast('Role updated.');
      saveState();
      render();
    };
  });

  const createUserBtn = document.getElementById('createUserBtn');
  if (createUserBtn) {
    createUserBtn.onclick = () => {
      if (!guard('users.manage', 'create user account')) return;
      const name = document.getElementById('uname').value.trim();
      const email = document.getElementById('uemail').value.trim().toLowerCase();
      const password = document.getElementById('upassword').value.trim();
      const role = document.getElementById('urole').value;
      const studentId = document.getElementById('ustudent').value || null;
      const mfa = document.getElementById('umfa').value === 'true' || isPrivilegedRole(role);

      if (!name || !email || !password) { toast('Complete name, email, and temporary password.'); return; }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { toast('Enter a valid email.'); return; }
      if (password.length < 8) { toast('Temporary password must be at least 8 characters.'); return; }
      if (state.users.some(u => u.email.toLowerCase() === email)) { toast('Email already exists.'); return; }
      if (role === 'Student' && !studentId) { toast('Student role must be linked to a student record.'); return; }

      const id = Math.max(...state.users.map(u => u.id)) + 1;
      state.users.push({ id, name, email, password, role, status: 'Active', studentId, mfa, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: new Date().toISOString() });
      log(state.user.name, state.user.role, 'USER_CREATE', `Created account ${email} with role ${role}.`, 'warn');
      toast('User account created.');
      saveState();
      render();
    };
  }
}

function wirePermissionMatrixEvents() {
  document.querySelectorAll('[data-role-permission-key]').forEach(el => {
    el.onchange = () => {
      if (!guard('permissions.manage', 'change role permissions')) { render(); return; }
      const roleName = el.dataset.rolePermissionRole;
      const permissionKey = el.dataset.rolePermissionKey;
      const enabled = el.checked;
      if (!ROLE_DEFINITIONS[roleName] || !PERMISSIONS[permissionKey]) return;
      if (!enabled && protectedRolePermission(roleName, permissionKey)) {
        toast('This Administrator permission is protected to prevent lockout.');
        render();
        return;
      }
      const list = ensurePermissionArray(roleName);
      state.rolePermissions[roleName] = toggleArrayValue(list, permissionKey, enabled);
      log(state.user.name, state.user.role, enabled ? 'ROLE_PERMISSION_GRANT' : 'ROLE_PERMISSION_REVOKE', `${enabled ? 'Enabled' : 'Disabled'} ${permissionKey} for ${roleName}.`, 'warn');
      toast(`${permissionKey} ${enabled ? 'enabled' : 'disabled'} for ${roleName}.`);
      saveState();
      render();
    };
  });

  const resetBtn = document.getElementById('resetRolePermissionsBtn');
  if (resetBtn) {
    resetBtn.onclick = () => {
      if (!guard('permissions.manage', 'reset role permissions')) return;
      if (!confirm('Reset all role permissions to the secure default matrix? User-specific overrides will stay.')) return;
      state.rolePermissions = normalizeRolePermissions();
      log(state.user.name, state.user.role, 'ROLE_PERMISSION_RESET', 'Role permission matrix reset to defaults.', 'warn');
      toast('Role permission matrix reset.');
      saveState();
      render();
    };
  }

  const select = document.getElementById('permUserSelect');
  if (select) {
    select.onchange = () => {
      state._permUserId = Number(select.value);
      saveState();
      render();
    };
  }

  document.querySelectorAll('[data-user-perm-grant]').forEach(el => {
    el.onchange = () => {
      if (!guard('permissions.manage', 'grant user permission override')) { render(); return; }
      const [userIdRaw, permissionKey] = el.dataset.userPermGrant.split('|');
      const userId = Number(userIdRaw);
      const target = state.users.find(u => u.id === userId);
      if (!target || target.id === state.user.id || !PERMISSIONS[permissionKey]) return;
      const overrides = overridesForUser(userId);
      overrides.grants = toggleArrayValue(overrides.grants, permissionKey, el.checked);
      if (el.checked) overrides.denies = toggleArrayValue(overrides.denies, permissionKey, false);
      log(state.user.name, state.user.role, el.checked ? 'USER_PERMISSION_GRANT' : 'USER_PERMISSION_GRANT_REMOVE', `${el.checked ? 'Granted' : 'Removed grant for'} ${permissionKey} on ${target.email}.`, 'warn');
      toast('User permission override updated.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-user-perm-deny]').forEach(el => {
    el.onchange = () => {
      if (!guard('permissions.manage', 'deny user permission override')) { render(); return; }
      const [userIdRaw, permissionKey] = el.dataset.userPermDeny.split('|');
      const userId = Number(userIdRaw);
      const target = state.users.find(u => u.id === userId);
      if (!target || target.id === state.user.id || !PERMISSIONS[permissionKey]) return;
      const overrides = overridesForUser(userId);
      overrides.denies = toggleArrayValue(overrides.denies, permissionKey, el.checked);
      if (el.checked) overrides.grants = toggleArrayValue(overrides.grants, permissionKey, false);
      log(state.user.name, state.user.role, el.checked ? 'USER_PERMISSION_DENY' : 'USER_PERMISSION_DENY_REMOVE', `${el.checked ? 'Denied' : 'Removed deny for'} ${permissionKey} on ${target.email}.`, 'warn');
      toast('User permission override updated.');
      saveState();
      render();
    };
  });

  document.querySelectorAll('[data-clear-overrides]').forEach(el => {
    el.onclick = () => {
      if (!guard('permissions.manage', 'clear user permission overrides')) return;
      const userId = Number(el.dataset.clearOverrides);
      const target = state.users.find(u => u.id === userId);
      if (!target || target.id === state.user.id) return;
      state.userPermissionOverrides[String(userId)] = { grants: [], denies: [] };
      log(state.user.name, state.user.role, 'USER_PERMISSION_CLEAR', `Cleared permission overrides for ${target.email}.`, 'warn');
      toast('User overrides cleared.');
      saveState();
      render();
    };
  });
}

function wireSecurityEvents() {
  const backupBtn = document.getElementById('backupBtn');
  if (backupBtn) {
    backupBtn.onclick = () => {
      if (!guard('backup.run', 'run backup')) return;
      state.backupTime = new Date().toLocaleString('en-PH', {
        year: 'numeric', month: 'long', day: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit',
      });
      const snapshot = {
        exportedAt: new Date().toISOString(),
        exportedBy: state.user.email,
        users: state.users.map(u => ({ ...u, password: '[demo password hidden]' })),
        students: state.students,
        subjects: state.subjects,
        sections: state.sections,
        attendance: state.attendance,
        grades: state.grades,
        accessRequests: state.accessRequests,
        policies: state.policies,
        rolePermissions: state.rolePermissions,
        userPermissionOverrides: state.userPermissionOverrides,
      };
      log(state.user.name, state.user.role, 'BACKUP_RUN', 'Manual JSON backup snapshot created.', 'ok');
      saveState();
      downloadText(`sims-backup-${todayISO()}.json`, JSON.stringify(snapshot, null, 2), 'application/json;charset=utf-8');
      render();
    };
  }

  const auditExportBtn = document.getElementById('auditExportBtn');
  if (auditExportBtn) {
    auditExportBtn.onclick = () => {
      if (!guard('audit.export', 'export audit log')) return;
      const header = ['Time', 'Actor', 'Role', 'Action', 'Event', 'Level', 'Client'];
      const rows = state.auditLog.map(a => [a.time, a.actor, a.role, a.action, a.event, a.level, a.userAgent].map(csvEscape).join(','));
      log(state.user.name, state.user.role, 'AUDIT_EXPORT', 'Audit log exported as CSV.', 'warn');
      downloadText(`sims-audit-${todayISO()}.csv`, header.map(csvEscape).join(',') + '\n' + rows.join('\n'), 'text/csv;charset=utf-8');
      saveState();
      render();
    };
  }
}

function wirePolicyEvents() {
  document.querySelectorAll('[data-policy-edit]').forEach(el => {
    el.onclick = () => {
      if (!guard('policy.manage', 'edit policy notes')) return;
      const index = Number(el.dataset.policyEdit);
      const policy = state.policies[index];
      if (!policy) return;
      const updated = prompt(`Update policy note for: ${policy.key}`, policy.detail);
      if (updated === null) return;
      policy.detail = updated.trim() || policy.detail;
      log(state.user.name, state.user.role, 'POLICY_UPDATE', `Updated policy note: ${policy.key}.`, 'warn');
      toast('Policy note updated.');
      saveState();
      render();
    };
  });
}

/* ============================================================
   BOOT
   ============================================================ */

render();
