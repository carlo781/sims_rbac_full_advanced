/* ============================================================
   SIMS — Student Information Management System
   Advanced Front-End RBAC Demo

   SECURITY NOTE:
   This is still HTML/CSS/JS only. A real deployment must enforce
   authentication, authorization, password hashing, session control,
   and audit logging on the server/API and database too.

   FILE MAP (loaded in this order by index.html — order matters,
   these are classic scripts sharing one global scope, not modules):
     1. sims-data.js    - permissions, roles, nav, seed/demo data
     2. sims-utils.js   - small stateless helper functions
     3. sims-state.js   - app state shape + localStorage persistence
     4. sims-auth.js    - login, session, permission-check helpers
     5. sims-render.js  - the render pipeline (login/shell/page router)
     6. sims-pages.js   - HTML for each page, built from state
     7. sims-events.js  - wires up clicks/submits per page
     8. sims-app.js     - boot (starts the first render)
   (sims-utils.js loads before sims-state.js because initialState()
   calls todayISO() and makeAudit() as soon as the app starts.)

   DESIGN PRINCIPLES:
   This codebase intentionally applies three classic principles.
   Look for comments tagged [DRY], [KISS], and [YAGNI] near the
   functions that best demonstrate each one:
     [DRY]   sims-auth.js  -> can() / guard()          (permission checks live in one place)
             sims-utils.js -> escapeHtml()             (one sanitizer, used everywhere)
             sims-utils.js -> moduleCapabilities()      (one summary, reused by 2 pages)
     [KISS]  sims-state.js -> loadState()/saveState()   (one JSON blob, no sync engine)
             sims-render.js-> render()                  (re-render from state, no diffing)
     [YAGNI] sims-data.js  -> SEED_* data below          (plain arrays, no fake ORM/DB)
             sims-state.js -> resetDemoData()            (only exists because this is a demo)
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
  'requests.create':      { group: 'Access Requests', label: 'Request additional access' },
  'requests.review':      { group: 'Access Requests', label: 'Approve or deny access requests' },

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
  { id: 'dashboard',  label: 'Dashboard',       any: ['dashboard.read'], desc: 'Your overview and recent activity' },
  { id: 'students',   label: 'Student Records', any: ['students.read.all', 'students.read.own'], desc: 'Browse and search student profiles' },
  { id: 'enroll',     label: 'Enrollment',      any: ['students.create'], desc: 'Register a new student' },
  { id: 'attendance', label: 'Attendance',      any: ['attendance.read.all', 'attendance.read.own'], desc: 'Check or mark daily attendance' },
  { id: 'grades',     label: 'Grades',          any: ['grades.read.all', 'grades.read.own'], desc: 'View or record subject grades' },
  { id: 'academics',  label: 'Academics',       any: ['subjects.read', 'subjects.manage', 'sections.read', 'sections.manage'], desc: 'Subject catalog and class sections' },
  { id: 'reports',    label: 'Reports',         any: ['reports.read'], desc: 'Enrollment, grade, and attendance summaries' },
  { id: 'requests',   label: 'Access Requests', any: ['requests.create', 'requests.review'], desc: 'Ask for, or approve, extra access' },
  { id: 'users',      label: 'Users & Roles',   any: ['users.read', 'users.manage', 'roles.read'], desc: 'Manage accounts and the permission matrix' },
  { id: 'account',    label: 'My Account',      any: ['account.read.self', 'account.password.change'], desc: 'Your profile and password' },
  { id: 'security',   label: 'Security Audit',  any: ['audit.read', 'backup.run'], desc: 'Audit trail, exports, and backups' },
  { id: 'policies',   label: 'Security Policy', any: ['policy.read'], desc: 'Access control rules in plain language' },
];

/* Small line-icon set for the sidebar. Kept as bare <path>/<circle>/<rect>
   fragments so they can share one <svg> wrapper (see navIconSvg). Icons are
   decorative shorthand for the module, not a sequence, so no numbering. */
const NAV_ICONS = {
  dashboard:  '<rect x="3" y="3" width="7.5" height="7.5" rx="1.4"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.4"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.4"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.4"/>',
  students:   '<circle cx="12" cy="8" r="3.3"/><path d="M5 20c0-3.6 3.1-6.2 7-6.2s7 2.6 7 6.2"/>',
  enroll:     '<circle cx="9.5" cy="8" r="3.1"/><path d="M4 20c0-3.4 2.6-5.9 5.9-5.9"/><path d="M17 8.5v6M14 11.5h6"/>',
  attendance: '<rect x="3" y="5" width="18" height="15.5" rx="2"/><path d="M3 10h18"/><path d="M8 3.2v3.6M16 3.2v3.6"/><path d="M8.2 15l2.1 2 4-4"/>',
  grades:     '<path d="M12 4.2l8.5 3.9-8.5 3.9-8.5-3.9 8.5-3.9z"/><path d="M7 10.6v4.3c0 1.7 2.5 3.1 5 3.1s5-1.4 5-3.1v-4.3"/>',
  academics:  '<path d="M12 6.3c-2-1.3-4.6-2-7.2-2v13c2.6 0 5.2.7 7.2 2 2-1.3 4.6-2 7.2-2v-13c-2.6 0-5.2.7-7.2 2z"/><path d="M12 6.3v13"/>',
  reports:    '<path d="M4.5 20V11M10.5 20V4.5M16.5 20v-6.5M21 20H3"/>',
  requests:   '<path d="M12 3.2l7 3v5.8c0 4.8-2.9 7.7-7 8.8-4.1-1.1-7-4-7-8.8V6.2l7-3z"/><path d="M12 9.5v3.2"/><circle cx="12" cy="15.8" r="0.75" fill="currentColor" stroke="none"/>',
  users:      '<circle cx="9" cy="8.2" r="3"/><path d="M3.2 20c0-3.4 2.7-5.6 5.8-5.6s5.8 2.2 5.8 5.6"/><circle cx="17.3" cy="9.2" r="2.3"/><path d="M15.9 14.3c2.5.5 4.3 2.4 4.3 5.2"/>',
  account:    '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="10" r="3"/><path d="M6.3 18.6c1.2-2.4 3.3-3.7 5.7-3.7s4.5 1.3 5.7 3.7"/>',
  security:   '<path d="M12 3.2l7 3v5.8c0 4.8-2.9 7.7-7 8.8-4.1-1.1-7-4-7-8.8V6.2l7-3z"/><rect x="9.4" y="10.6" width="5.2" height="4.4" rx="1"/><path d="M10.4 10.6V9.1a1.6 1.6 0 013.2 0v1.5"/>',
  policies:   '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/><path d="M9.4 12h6M9.4 15h6M9.4 9h3"/>',
};

function navIconSvg(id) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${NAV_ICONS[id] || ''}</svg>`;
}

// [YAGNI] These are plain hardcoded arrays, not a real database/ORM layer.
// A classroom demo doesn't need seeding scripts, migrations, or a query
// layer yet — plain JS objects are enough to prove the RBAC logic works.
// If this ever becomes a real system, this is the layer that gets replaced
// by actual database rows (see sims_database.sql for that future shape).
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
  { id: 'g1', studentId: '2026-0001', subject: 'ITP-331L', grade: '1.50', term: '1st Sem 2025-2026', encodedBy: 'Jose Reyes' },
  { id: 'g2', studentId: '2026-0002', subject: 'ITP-331L', grade: '1.75', term: '1st Sem 2025-2026', encodedBy: 'Jose Reyes' },
  { id: 'g3', studentId: '2026-0003', subject: 'ITP-331L', grade: '1.25', term: '1st Sem 2025-2026', encodedBy: 'Jose Reyes' },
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