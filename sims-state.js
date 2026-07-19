/* ============================================================
   sims-state.js — STATE AND PERSISTENCE
   Loads 3rd: needs seed data from sims-data.js and helpers
   (todayISO, makeAudit) from sims-utils.js.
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
    _editingGradeId: null,
    _editingStudentId: null,
    _editingSubjectCode: null,
    _editingSectionId: null,
    _editingUserId: null,
  };
}

// [KISS] The entire app state is one plain JS object, saved and loaded as
// a single JSON blob in localStorage. No sync engine, no partial updates,
// no database driver — for a demo of this size, "read the whole thing in,
// write the whole thing out" is the simplest approach that actually works.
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
    merged.grades = Array.isArray(merged.grades) ? merged.grades : clone(SEED_GRADES);
    // Backward compatibility: grade records saved before edit/delete existed
    // won't have an `id` yet. Assign one now so those older records can
    // still be edited/deleted, instead of silently breaking for anyone
    // who already has data saved in their browser.
    merged.grades.forEach((g, i) => { if (!g.id) g.id = `g${i + 1}`; });
    return merged;
  } catch (err) {
    return initialState();
  }
}

let state = loadState();

function saveState() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
}

// [YAGNI] resetDemoData() only exists because this is a teaching demo that
// needs a quick way to undo whatever the grader clicks. A real system
// wouldn't ship a button that wipes all data — this is scoped to what the
// demo actually needs, not what a "real" admin panel might eventually need.
function resetDemoData() {
  localStorage.removeItem(STORAGE_KEY);
  state = initialState();
  toast('Demo data reset.');
  render();
}