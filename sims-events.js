/* ============================================================
   sims-events.js — EVENT WIRING
   Loads 7th: attaches click/submit handlers to whatever render()
   just put on the page. Runs again after every render() because
   innerHTML replacement wipes out any previously-attached listeners.
   ============================================================ */

// [KISS] wireEvents() just dispatches to one small wireXEvents() function
// per page instead of a single giant function with a long if/else chain
// checking state.page. Each page's event logic stays short, and adding a
// new page means adding one new small function, not editing a big one.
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
    loginBtn.onclick = async () => {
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

      // [Phase 2] The password itself is now checked for real, against the
      // real MySQL "users" table (api/login.php), instead of the old
      // `password !== user.password` comparison against a plaintext string
      // sitting in the browser. The server is now the one source of truth
      // for whether the password is correct and whether the account is
      // locked. We copy its answer back into the local demo user record
      // (failedAttempts/lockedUntil) only so the Dashboard and Users & Roles
      // pages — which still read from this local array — keep showing
      // accurate numbers.
      loginBtn.disabled = true;
      loginBtn.textContent = 'Checking...';
      let result;
      try {
        const res = await fetch('api/login.php', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'email=' + encodeURIComponent(email) + '&password=' + encodeURIComponent(password),
        });
        result = await res.json();
      } catch (err) {
        loginBtn.disabled = false;
        loginBtn.textContent = 'Sign in securely';
        state._loginError = 'Could not reach the server. Make sure Apache and MySQL are running in XAMPP.';
        render();
        return;
      }
      loginBtn.disabled = false;
      loginBtn.textContent = 'Sign in securely';

      if (!result.success) {
        user.failedAttempts = result.failedAttempts ?? (user.failedAttempts + 1);
        user.lockedUntil = result.lockedUntil || null;
        log(user.name, user.role, user.lockedUntil ? 'ACCOUNT_LOCKED' : 'LOGIN_FAILED', result.error, user.lockedUntil ? 'bad' : 'warn');
        state._loginError = result.error;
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

      completeLogin(user, 'password, verified against MySQL');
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

  document.querySelectorAll('[data-edit-student]').forEach(el => {
    el.onclick = () => {
      if (!guard('students.update', 'edit student record')) return;
      state._editingStudentId = el.dataset.editStudent;
      render();
    };
  });

  const cancelStudentEditBtn = document.getElementById('cancelStudentEditBtn');
  if (cancelStudentEditBtn) cancelStudentEditBtn.onclick = () => { state._editingStudentId = null; render(); };

  const saveStudentEditBtn = document.getElementById('saveStudentEditBtn');
  if (saveStudentEditBtn) {
    saveStudentEditBtn.onclick = () => {
      if (!guard('students.update', 'edit student record')) return;
      const s = state.students.find(st => st.id === state._editingStudentId);
      if (!s) return;
      const first = document.getElementById('sefirst').value.trim();
      const last = document.getElementById('selast').value.trim();
      const email = document.getElementById('seemail').value.trim().toLowerCase();
      const course = document.getElementById('secourse').value;
      const year = document.getElementById('seyear').value;

      if (!first || !last || !email) { toast('Please complete all required fields.'); return; }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { toast('Please enter a valid email address.'); return; }
      if (state.students.some(st => st.id !== s.id && st.email.toLowerCase() === email)) { toast('A student with that email already exists.'); return; }

      const before = `${s.first} ${s.last}, ${s.course} Y${s.year}, ${s.email}`;
      s.first = first; s.last = last; s.email = email; s.course = course; s.year = year;
      log(state.user.name, state.user.role, 'STUDENT_UPDATE', `Updated ${studentFullName(s)} (${s.id}). Was: ${before}.`, 'ok');
      toast('Student record updated.');
      state._editingStudentId = null;
      saveState();
      render();
    };
  }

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
      if (state._editingStudentId === s.id) state._editingStudentId = null;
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
  if (gradeBtn) {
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
      const s = state.students.find(st => st.id === studentId);

      if (state._editingGradeId) {
        const existing = state.grades.find(g => g.id === state._editingGradeId);
        if (existing) {
          const before = `${existing.subject} ${existing.grade}`;
          existing.studentId = studentId;
          existing.subject = subject;
          existing.grade = gradeVal.toFixed(2);
          existing.encodedBy = state.user.name;
          log(state.user.name, state.user.role, 'GRADE_UPDATE', `Updated grade for ${s ? studentFullName(s) : studentId} (was ${before}, now ${subject} ${existing.grade}).`, 'ok');
          toast('Grade updated.');
        }
        state._editingGradeId = null;
      } else {
        state.grades.push({ id: nextGradeId(), studentId, subject, grade: gradeVal.toFixed(2), term: '1st Sem 2025-2026', encodedBy: state.user.name });
        log(state.user.name, state.user.role, 'GRADE_RECORD', `Recorded ${subject} grade for ${s ? studentFullName(s) : studentId}.`, 'ok');
        toast('Grade saved.');
      }
      saveState();
      render();
    };
  }

  const cancelGradeEditBtn = document.getElementById('cancelGradeEditBtn');
  if (cancelGradeEditBtn) {
    cancelGradeEditBtn.onclick = () => {
      state._editingGradeId = null;
      render();
    };
  }

  document.querySelectorAll('[data-edit-grade]').forEach(el => {
    el.onclick = () => {
      if (!guard('grades.write.all', 'edit grades')) return;
      state._editingGradeId = el.dataset.editGrade;
      render();
    };
  });

  document.querySelectorAll('[data-delete-grade]').forEach(el => {
    el.onclick = () => {
      if (!guard('grades.write.all', 'delete grades')) return;
      const g = state.grades.find(gr => gr.id === el.dataset.deleteGrade);
      if (!g) return;
      const s = state.students.find(st => st.id === g.studentId);
      if (!confirm(`Delete the ${g.subject} grade (${g.grade}) for ${s ? studentFullName(s) : g.studentId}? This cannot be undone.`)) return;
      state.grades = state.grades.filter(gr => gr.id !== g.id);
      log(state.user.name, state.user.role, 'GRADE_DELETE', `Deleted ${g.subject} grade (${g.grade}) for ${s ? studentFullName(s) : g.studentId}.`, 'warn');
      toast('Grade deleted.');
      if (state._editingGradeId === g.id) state._editingGradeId = null;
      saveState();
      render();
    };
  });
}


function wireAcademicEvents() {
  const addSubjectBtn = document.getElementById('addSubjectBtn');
  if (addSubjectBtn) {
    addSubjectBtn.onclick = () => {
      if (!guard('subjects.manage', state._editingSubjectCode ? 'edit subject' : 'add subject')) return;
      const title = (document.getElementById('subTitle').value || '').trim();
      const units = parseInt((document.getElementById('subUnits').value || '').trim(), 10);
      const course = document.getElementById('subCourse').value;
      const year = document.getElementById('subYear').value;
      const semester = document.getElementById('subSem').value;

      if (state._editingSubjectCode) {
        const sub = state.subjects.find(s => s.code === state._editingSubjectCode);
        if (!sub) return;
        if (!title || Number.isNaN(units) || units < 1 || units > 6) { toast('Enter a valid title and units (1-6).'); return; }
        const before = `${sub.title}, ${sub.units} units, ${sub.course} Y${sub.year} ${sub.semester}`;
        sub.title = title; sub.units = units; sub.course = course; sub.year = year; sub.semester = semester;
        log(state.user.name, state.user.role, 'SUBJECT_UPDATE', `Updated subject ${sub.code}. Was: ${before}.`, 'ok');
        toast('Subject updated.');
        state._editingSubjectCode = null;
      } else {
        const code = (document.getElementById('subCode').value || '').trim().toUpperCase();
        if (!code || !title || Number.isNaN(units) || units < 1 || units > 6) { toast('Enter subject code, title, and valid units.'); return; }
        if (state.subjects.some(s => s.code.toLowerCase() === code.toLowerCase())) { toast('Subject code already exists.'); return; }
        state.subjects.push({ code, title, units, course, year, semester, status: 'Active' });
        log(state.user.name, state.user.role, 'SUBJECT_CREATE', `Added subject ${code}.`, 'ok');
        toast('Subject added.');
      }
      saveState();
      render();
    };
  }

  document.querySelectorAll('[data-edit-subject]').forEach(el => {
    el.onclick = () => {
      if (!guard('subjects.manage', 'edit subject')) return;
      state._editingSubjectCode = el.dataset.editSubject;
      render();
    };
  });
  const cancelSubjectEditBtn = document.getElementById('cancelSubjectEditBtn');
  if (cancelSubjectEditBtn) cancelSubjectEditBtn.onclick = () => { state._editingSubjectCode = null; render(); };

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
      if (!guard('sections.manage', state._editingSectionId ? 'edit section' : 'add section')) return;
      const name = (document.getElementById('secName').value || '').trim();
      const course = document.getElementById('secCourse').value;
      const year = document.getElementById('secYear').value;
      const adviser = (document.getElementById('secAdviser').value || '').trim();
      const capacity = parseInt((document.getElementById('secCapacity').value || '').trim(), 10);

      if (state._editingSectionId) {
        const sec = state.sections.find(s => s.id === state._editingSectionId);
        if (!sec) return;
        if (!name || !adviser || Number.isNaN(capacity) || capacity < 1) { toast('Complete name, adviser, and a valid capacity.'); return; }
        const before = `${sec.name}, ${sec.course} Y${sec.year}, adviser ${sec.adviser}, capacity ${sec.capacity}`;
        sec.name = name; sec.course = course; sec.year = year; sec.adviser = adviser; sec.capacity = capacity;
        log(state.user.name, state.user.role, 'SECTION_UPDATE', `Updated section ${sec.id}. Was: ${before}.`, 'ok');
        toast('Section updated.');
        state._editingSectionId = null;
      } else {
        const id = (document.getElementById('secId').value || '').trim().toUpperCase();
        if (!id || !name || !adviser || Number.isNaN(capacity) || capacity < 1) { toast('Complete section ID, name, adviser, and capacity.'); return; }
        if (state.sections.some(s => s.id.toLowerCase() === id.toLowerCase())) { toast('Section ID already exists.'); return; }
        state.sections.push({ id, name, course, year, adviser, capacity, status: 'Open' });
        log(state.user.name, state.user.role, 'SECTION_CREATE', `Added section ${id}.`, 'ok');
        toast('Section added.');
      }
      saveState();
      render();
    };
  }

  document.querySelectorAll('[data-edit-section]').forEach(el => {
    el.onclick = () => {
      if (!guard('sections.manage', 'edit section')) return;
      state._editingSectionId = el.dataset.editSection;
      render();
    };
  });
  const cancelSectionEditBtn = document.getElementById('cancelSectionEditBtn');
  if (cancelSectionEditBtn) cancelSectionEditBtn.onclick = () => { state._editingSectionId = null; render(); };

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
  document.querySelectorAll('[data-edit-user]').forEach(el => {
    el.onclick = () => {
      if (!guard('users.manage', 'edit user account')) return;
      state._editingUserId = Number(el.dataset.editUser);
      render();
    };
  });

  const cancelUserEditBtn = document.getElementById('cancelUserEditBtn');
  if (cancelUserEditBtn) cancelUserEditBtn.onclick = () => { state._editingUserId = null; render(); };

  const saveUserEditBtn = document.getElementById('saveUserEditBtn');
  if (saveUserEditBtn) {
    saveUserEditBtn.onclick = () => {
      if (!guard('users.manage', 'edit user account')) return;
      const user = state.users.find(u => u.id === state._editingUserId);
      if (!user) return;
      const name = document.getElementById('euname').value.trim();
      const email = document.getElementById('euemail').value.trim().toLowerCase();
      if (!name || !email) { toast('Name and email cannot be empty.'); return; }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { toast('Enter a valid email.'); return; }
      if (state.users.some(u => u.id !== user.id && u.email.toLowerCase() === email)) { toast('Another account already uses that email.'); return; }
      const before = `${user.name} <${user.email}>`;
      user.name = name; user.email = email;
      log(state.user.name, state.user.role, 'USER_UPDATE', `Updated account. Was: ${before}, now ${name} <${email}>.`, 'ok');
      toast('User account updated.');
      state._editingUserId = null;
      saveState();
      render();
    };
  }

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
    createUserBtn.onclick = async () => {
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

      // [Bug fix] This used to only push into the local `state.users` array,
      // which produced accounts that could never actually log in — login.php
      // only ever checks real MySQL, and this never wrote there. Now it
      // creates the account for real first, and only mirrors it into the
      // local array (so the table/dashboard update instantly) if MySQL
      // creation actually succeeded — so a failure here can't silently
      // produce another account that looks fine but can't sign in.
      createUserBtn.disabled = true;
      createUserBtn.textContent = 'Creating...';
      let result;
      try {
        const res = await fetch('api/create_user.php', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ name, email, password, role, student_number: studentId || '', mfa: String(mfa) }).toString(),
        });
        result = await res.json();
      } catch (err) {
        createUserBtn.disabled = false;
        createUserBtn.textContent = 'Create user';
        toast('Could not reach the server. Make sure Apache and MySQL are running.');
        return;
      }
      createUserBtn.disabled = false;
      createUserBtn.textContent = 'Create user';

      if (!result.success) {
        toast(result.error || 'Could not create the account.');
        return;
      }

      const id = result.user.id;
      state.users.push({ id, name, email, password, role, status: 'Active', studentId, mfa, failedAttempts: 0, lockedUntil: null, lastLogin: null, createdAt: new Date().toISOString() });
      log(state.user.name, state.user.role, 'USER_CREATE', `Created account ${email} with role ${role} (real MySQL account, can log in immediately).`, 'warn');
      toast('User account created — this account can log in for real right now.');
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