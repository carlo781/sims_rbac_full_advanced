/* ============================================================
   sims-pages.js — PAGES
   Loads 6th: one function per screen (Dashboard, Students, Grades,
   etc.), each returning an HTML string built from the current state
   and the signed-in user's permissions.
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

  const quickLinks = NAV.filter(n => n.id !== 'dashboard' && canAny(n.any));
  const capRows = moduleCapabilities(effectivePermissionsForUser(state.user));

  // Student-only: their own subjects (matched by course + year against the
  // catalog, since there's no separate per-student enrollment table) and
  // their full attendance history, not just today's mark.
  const myRecord = state.user.role === 'Student' ? currentStudentRecord() : null;
  const mySubjects = myRecord ? state.subjects.filter(s => s.course === myRecord.course && String(s.year) === String(myRecord.year)) : [];
  const myAttendance = myRecord ? attendanceSummaryFor(myRecord.id) : null;

  return `
    <h1 class="page-title">Welcome, ${escapeHtml(state.user.name.split(' ')[0])}</h1>
    <p class="page-desc">${escapeHtml(ROLE_DEFINITIONS[state.user.role].desc)}. Permissions are applied at both menu and action level.</p>
    ${myRecord ? `
    <div class="card">
      <div class="flex-between">
        <h2>My Subjects &amp; Attendance</h2>
        <span class="tag info">${escapeHtml(myRecord.course)} — Year ${escapeHtml(myRecord.year)}</span>
      </div>
      <p class="page-desc">Subjects are matched to your course and year level. Attendance covers your full history, not just today.</p>
      <div class="grid2">
        <div>
          <h3>My Subjects (${mySubjects.length})</h3>
          ${mySubjects.length ? `
            <table>
              <tr><th>Code</th><th>Title</th><th>Units</th><th>Semester</th></tr>
              ${mySubjects.map(s => `<tr><td><strong>${escapeHtml(s.code)}</strong></td><td>${escapeHtml(s.title)}</td><td>${escapeHtml(s.units)}</td><td>${escapeHtml(s.semester)}</td></tr>`).join('')}
            </table>` : '<div class="empty">No subjects catalogued yet for your course and year.</div>'}
        </div>
        <div>
          <h3>My Attendance (all-time)</h3>
          ${myAttendance.total ? `
            <table>
              <tr><th>Present</th><th>Absent</th><th>Days marked</th><th>Rate</th></tr>
              <tr><td><span class="tag ok">${myAttendance.present}</span></td><td><span class="tag bad">${myAttendance.absent}</span></td><td>${myAttendance.total}</td><td><strong>${myAttendance.rate}%</strong></td></tr>
            </table>
            <p class="muted" style="margin-top:8px">Covers ${escapeHtml(myAttendance.firstDate)} through ${escapeHtml(myAttendance.lastDate)}. Only you and staff with attendance access can see this.</p>` : '<div class="empty">No attendance has been marked for you yet.</div>'}
        </div>
      </div>
    </div>` : ''}
    <div class="card">
      <h2>Quick actions for your role</h2>
      <div class="quick-grid">
        ${quickLinks.slice(0, 6).map(n => `
          <div class="quick-card" data-page="${n.id}">
            <div class="t">${escapeHtml(n.label)}</div>
            <div class="d">${escapeHtml(n.desc || '')}</div>
          </div>`).join('')}
      </div>
      ${quickLinks.length > 6 ? `<div class="hint">More modules are available in the sidebar.</div>` : ''}
    </div>
    <div class="stat-row">
      <div class="stat"><div class="n">${state.students.length}</div><div class="l">Total Students</div><div class="s">${active} active, ${inactive} inactive</div></div>
      <div class="stat"><div class="n">${state.subjects.length}</div><div class="l">Subjects</div><div class="s">${openSections} open sections</div></div>
      <div class="stat"><div class="n">${pendingRequests}</div><div class="l">Pending Requests</div><div class="s">Access workflow</div></div>
      <div class="stat"><div class="n">${visiblePerms}</div><div class="l">Your Permissions</div><div class="s">${lockedUsers} locked, ${deniedToday} denied</div></div>
    </div>
    <div class="grid2">
      <div class="card">
        <div class="flex-between">
          <h2>Your Access at a Glance</h2>
          <span class="tag purple">${escapeHtml(state.user.role)}</span>
        </div>
        <p class="page-desc">Per module, in plain terms: can you only view it, can you add/edit it, or is it hidden from you.</p>
        <table>
          <tr><th>Module</th><th>Your access</th></tr>
          ${capRows.map(row => `<tr><td>${escapeHtml(row.group)}</td><td>${capabilityBadge(row.level)}</td></tr>`).join('')}
        </table>
        <details style="margin-top:12px">
          <summary class="muted" style="cursor:pointer">Show technical permission keys</summary>
          <div style="margin-top:8px">${effectivePermissionsForUser(state.user).map(p => `<span class="permission-chip">${escapeHtml(p)}</span>`).join('') || '<span class="muted">None</span>'}</div>
        </details>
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
    ${can('audit.read') ? `
    <div class="card">
      <h2>Recent Activity</h2>
      <p class="page-desc">System-wide, most recent first. Full history is on the Security Audit page.</p>
      <div class="table-wrap">
        <table>
          <tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Event</th><th>Level</th></tr>
          ${state.auditLog.slice(0, 7).map(a => auditRow(a)).join('')}
        </table>
      </div>
    </div>` : `
    <div class="card">
      <h2>My Recent Actions</h2>
      <p class="page-desc">Only Administrator and Security Officer roles can see other users' activity — this is scoped to your own account.</p>
      <div class="table-wrap">
        <table>
          <tr><th>Time</th><th>Action</th><th>Event</th><th>Level</th></tr>
          ${state.auditLog.filter(a => a.actor === state.user.name).slice(0, 7).map(a => auditRow(a)).join('') || '<tr><td colspan="4" class="empty">No activity recorded for your account yet.</td></tr>'}
        </table>
      </div>
    </div>`}`;
}

function pageStudents() {
  let rows = allowedStudentsForViewing();
  const canUpdate = can('students.update');
  const canDelete = can('students.delete');
  const search = (state._studentSearch || '').trim().toLowerCase();
  const courseFilter = state._studentCourseFilter || 'All';
  const courses = ['All', ...new Set(state.students.map(s => s.course))];
  const editingStudent = state._editingStudentId ? state.students.find(s => s.id === state._editingStudentId) : null;

  if (courseFilter !== 'All') rows = rows.filter(s => s.course === courseFilter);
  if (search) {
    rows = rows.filter(s => [s.id, s.first, s.last, s.course, s.year, s.status, s.email]
      .join(' ')
      .toLowerCase()
      .includes(search));
  }

  // [DRY] Same "green badge = can edit, amber badge = view only" convention
  // is repeated on every data page below (Attendance, Grades, Academics).
  // It's the same two-line ternary each time rather than a shared component
  // because this app has no component system — but keeping the exact same
  // wording/markup pattern by hand is still "don't repeat the *idea*",
  // even though the two lines of markup themselves are duplicated.
  return `
    <div class="flex-between">
      <div>
        <h1 class="page-title">Student Records</h1>
        <p class="page-desc">Student data is filtered by scope: all records for authorized staff, own record only for students.</p>
      </div>
      ${(canUpdate || canDelete) ? '<span class="badge ok">Can manage records</span>' : '<span class="badge warn">View only</span>'}
    </div>
    ${editingStudent ? `
    <div class="card">
      <h2>Edit student — ${escapeHtml(editingStudent.id)}</h2>
      <div class="grid3">
        <div><label>First name</label><input id="sefirst" value="${escapeHtml(editingStudent.first)}"></div>
        <div><label>Last name</label><input id="selast" value="${escapeHtml(editingStudent.last)}"></div>
        <div><label>Email</label><input id="seemail" value="${escapeHtml(editingStudent.email)}"></div>
        <div><label>Course</label><select id="secourse">${['BSIT', 'BSCS', 'BSCpE', 'BSBA'].map(c => `<option ${c === editingStudent.course ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
        <div><label>Year level</label><select id="seyear">${[1, 2, 3, 4].map(y => `<option value="${y}" ${String(y) === String(editingStudent.year) ? 'selected' : ''}>${y}${y === 1 ? 'st' : y === 2 ? 'nd' : y === 3 ? 'rd' : 'th'} Year</option>`).join('')}</select></div>
      </div>
      <div class="flex-end">
        <button class="btn-muted" id="cancelStudentEditBtn">Cancel</button>
        <button class="btn-primary" id="saveStudentEditBtn">Save changes</button>
      </div>
    </div>` : ''}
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
                  ${canUpdate ? `<button class="btn-small btn-muted" data-edit-student="${escapeHtml(s.id)}">Edit</button> <button class="btn-small btn-muted" data-toggle-student="${escapeHtml(s.id)}">Toggle status</button>` : ''}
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
    <div class="flex-between">
      <div>
        <h1 class="page-title">Attendance Monitoring</h1>
        <p class="page-desc">Marking date: <strong>${today}</strong>. Student role can only view its own attendance.</p>
      </div>
      ${canEdit ? '<span class="badge ok">Can mark attendance</span>' : '<span class="badge warn">View only</span>'}
    </div>
    <div class="card">
      <div class="flex-between"><h2>Attendance Summary (all-time)</h2><span class="muted">Present / Absent across every date on record, not just today</span></div>
      <div class="table-wrap">
        <table>
          <tr><th>Student No.</th><th>Student</th><th>Present</th><th>Absent</th><th>Days Marked</th><th>Rate</th></tr>
          ${students.map(s => {
            const sum = attendanceSummaryFor(s.id);
            return `
              <tr>
                <td class="muted">${escapeHtml(s.id)}</td>
                <td>${escapeHtml(s.last)}, ${escapeHtml(s.first)}</td>
                <td><span class="tag ok">${sum.present}</span></td>
                <td><span class="tag bad">${sum.absent}</span></td>
                <td>${sum.total}</td>
                <td>${sum.total ? `<strong>${sum.rate}%</strong>` : '<span class="muted">No records</span>'}</td>
              </tr>`;
          }).join('') || `<tr><td colspan="6" class="empty">No students in your scope.</td></tr>`}
        </table>
      </div>
    </div>
    <div class="card">
      <div class="flex-between"><h2>Mark Today's Attendance</h2><span class="muted">${today}</span></div>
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
  const editingGrade = state._editingGradeId ? state.grades.find(g => g.id === state._editingGradeId) : null;

  return `
    <div class="flex-between">
      <div>
        <h1 class="page-title">Grade Recording</h1>
        <p class="page-desc">Teachers can encode grades. Students only see their own grades.</p>
      </div>
      ${canEdit ? '<span class="badge ok">Can add / edit grades</span>' : '<span class="badge warn">View only</span>'}
    </div>
    ${canEdit ? `
      <div class="card">
        <h2>${editingGrade ? 'Edit grade' : 'Record a grade'}</h2>
        <div class="grid3">
          <div><label>Student</label><select id="gstudent">${state.students.map(s => `<option value="${s.id}" ${editingGrade && editingGrade.studentId === s.id ? 'selected' : ''}>${escapeHtml(s.last)}, ${escapeHtml(s.first)}</option>`).join('')}</select></div>
          <div><label>Subject code</label><input id="gsubject" placeholder="e.g. ITP-331L" value="${escapeHtml(editingGrade ? editingGrade.subject : '')}"></div>
          <div><label>Grade numeric</label><input id="ggrade" placeholder="e.g. 1.50" value="${escapeHtml(editingGrade ? editingGrade.grade : '')}"></div>
        </div>
        <div class="flex-end">
          ${editingGrade ? '<button class="btn-muted" id="cancelGradeEditBtn">Cancel</button>' : ''}
          <button class="btn-primary" id="gradeBtn">${editingGrade ? 'Update grade' : 'Save grade'}</button>
        </div>
      </div>` : ''}
    <div class="card">
      <div class="table-wrap">
        <table>
          <tr><th>Student No.</th><th>Student</th><th>Subject</th><th>Term</th><th>Grade</th><th>Encoded By</th>${canEdit ? '<th>Actions</th>' : ''}</tr>
          ${state.grades.filter(g => students.find(s => s.id === g.studentId)).map(g => {
            const s = state.students.find(st => st.id === g.studentId);
            return `<tr><td class="muted">${escapeHtml(g.studentId)}</td><td>${escapeHtml(s ? s.last + ', ' + s.first : g.studentId)}</td><td>${escapeHtml(g.subject)}</td><td>${escapeHtml(g.term)}</td><td><strong>${escapeHtml(g.grade)}</strong></td><td class="muted">${escapeHtml(g.encodedBy || 'System')}</td>${canEdit ? `<td><span class="x" data-edit-grade="${escapeHtml(g.id)}" style="color:var(--blue);margin-right:10px">Edit</span><span class="x" data-delete-grade="${escapeHtml(g.id)}">Delete</span></td>` : ''}</tr>`;
          }).join('') || `<tr><td colspan="${canEdit ? 7 : 6}" class="empty">No grades available for your scope.</td></tr>`}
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
  const editingUser = state._editingUserId ? state.users.find(u => u.id === state._editingUserId) : null;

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
                  <button class="btn-small btn-muted" data-edit-user="${u.id}">Edit</button>
                  ${u.id !== state.user.id ? `<button class="btn-small ${u.status === 'Active' ? 'btn-danger' : 'btn-primary'}" data-toggle-user="${u.id}">${u.status === 'Active' ? 'Disable' : 'Enable'}</button>` : '<span class="muted">Current user</span>'}
                  <button class="btn-small btn-muted" data-reset-lock="${u.id}">Reset lock</button>
                  ${u.id !== state.user.id ? `<button class="btn-small btn-secondary" data-mfa-toggle="${u.id}">${u.mfa ? 'MFA Off' : 'MFA On'}</button>` : ''}
                </td>` : ''}
              </tr>`).join('')}
          </table>
        </div>
      </div>` : ''}
    ${editingUser ? `
      <div class="card">
        <h2>Edit user — ${escapeHtml(editingUser.email)}</h2>
        <p class="page-desc">Role, MFA, and lock status have their own controls in the table above — this only fixes the name or email.</p>
        <div class="grid2">
          <div><label>Full name</label><input id="euname" value="${escapeHtml(editingUser.name)}"></div>
          <div><label>Email</label><input id="euemail" value="${escapeHtml(editingUser.email)}"></div>
        </div>
        <div class="flex-end">
          <button class="btn-muted" id="cancelUserEditBtn">Cancel</button>
          <button class="btn-primary" id="saveUserEditBtn">Save changes</button>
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
  const editingSubject = state._editingSubjectCode ? state.subjects.find(s => s.code === state._editingSubjectCode) : null;
  const editingSection = state._editingSectionId ? state.sections.find(s => s.id === state._editingSectionId) : null;
  const courseOptions = ['BSIT', 'BSCS', 'BSCpE', 'BSBA'];
  const yearOptions = [1, 2, 3, 4];
  return `
    <h1 class="page-title">Academics</h1>
    <p class="page-desc">Manage subjects and class sections. These are separated from enrollment so permissions stay least-privilege.</p>
    <div class="grid2">
      <div class="card">
        <div class="flex-between"><h2>Subject Catalog</h2>${canSubjectManage ? '<span class="badge ok">Editable</span>' : '<span class="badge warn">Read-only</span>'}</div>
        ${canSubjectManage ? `
          <h3 style="margin-top:6px">${editingSubject ? `Edit subject — ${escapeHtml(editingSubject.code)}` : 'Add subject'}</h3>
          <div class="grid2">
            <div><label>Subject Code</label><input id="subCode" placeholder="e.g. ITP-331L" value="${escapeHtml(editingSubject ? editingSubject.code : '')}" ${editingSubject ? 'disabled' : ''}></div>
            <div><label>Units</label><input id="subUnits" placeholder="3" value="${escapeHtml(editingSubject ? editingSubject.units : '')}"></div>
            <div><label>Title</label><input id="subTitle" placeholder="Subject title" value="${escapeHtml(editingSubject ? editingSubject.title : '')}"></div>
            <div><label>Course</label><select id="subCourse">${courseOptions.map(c => `<option ${editingSubject && c === editingSubject.course ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
            <div><label>Year</label><select id="subYear">${yearOptions.map(y => `<option value="${y}" ${editingSubject && String(y) === String(editingSubject.year) ? 'selected' : ''}>${y}${y === 1 ? 'st' : y === 2 ? 'nd' : y === 3 ? 'rd' : 'th'} Year</option>`).join('')}</select></div>
            <div><label>Semester</label><select id="subSem">${['1st Sem', '2nd Sem', 'Summer'].map(sem => `<option ${editingSubject && sem === editingSubject.semester ? 'selected' : ''}>${sem}</option>`).join('')}</select></div>
          </div>
          <div class="flex-end">
            ${editingSubject ? '<button class="btn-muted" id="cancelSubjectEditBtn">Cancel</button>' : ''}
            <button class="btn-primary" id="addSubjectBtn">${editingSubject ? 'Update subject' : 'Add subject'}</button>
          </div>` : ''}
        <div class="table-wrap" style="margin-top:14px">
          <table>
            <tr><th>Code</th><th>Title</th><th>Units</th><th>Course</th><th>Year</th><th>Status</th>${canSubjectManage ? '<th>Action</th>' : ''}</tr>
            ${state.subjects.map(s => `<tr><td><strong>${escapeHtml(s.code)}</strong></td><td>${escapeHtml(s.title)}</td><td>${escapeHtml(s.units)}</td><td>${escapeHtml(s.course)}</td><td>${escapeHtml(s.year)}</td><td><span class="tag ${s.status === 'Active' ? 'ok' : 'warn'}">${escapeHtml(s.status)}</span></td>${canSubjectManage ? `<td><button class="btn-small btn-muted" data-edit-subject="${escapeHtml(s.code)}">Edit</button> <button class="btn-small btn-muted" data-toggle-subject="${escapeHtml(s.code)}">Toggle</button></td>` : ''}</tr>`).join('')}
          </table>
        </div>
      </div>
      <div class="card">
        <div class="flex-between"><h2>Class Sections</h2>${canSectionManage ? '<span class="badge ok">Editable</span>' : '<span class="badge warn">Read-only</span>'}</div>
        ${canSectionManage ? `
          <h3 style="margin-top:6px">${editingSection ? `Edit section — ${escapeHtml(editingSection.id)}` : 'Add section'}</h3>
          <div class="grid2">
            <div><label>Section ID</label><input id="secId" placeholder="e.g. BSIT-3B" value="${escapeHtml(editingSection ? editingSection.id : '')}" ${editingSection ? 'disabled' : ''}></div>
            <div><label>Section Name</label><input id="secName" placeholder="e.g. BSIT 3B" value="${escapeHtml(editingSection ? editingSection.name : '')}"></div>
            <div><label>Course</label><select id="secCourse">${courseOptions.map(c => `<option ${editingSection && c === editingSection.course ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
            <div><label>Year</label><select id="secYear">${yearOptions.map(y => `<option value="${y}" ${editingSection && String(y) === String(editingSection.year) ? 'selected' : ''}>${y}${y === 1 ? 'st' : y === 2 ? 'nd' : y === 3 ? 'rd' : 'th'} Year</option>`).join('')}</select></div>
            <div><label>Adviser</label><input id="secAdviser" placeholder="Adviser name" value="${escapeHtml(editingSection ? editingSection.adviser : '')}"></div>
            <div><label>Capacity</label><input id="secCapacity" placeholder="40" value="${escapeHtml(editingSection ? editingSection.capacity : '')}"></div>
          </div>
          <div class="flex-end">
            ${editingSection ? '<button class="btn-muted" id="cancelSectionEditBtn">Cancel</button>' : ''}
            <button class="btn-primary" id="addSectionBtn">${editingSection ? 'Update section' : 'Add section'}</button>
          </div>` : ''}
        <div class="table-wrap" style="margin-top:14px">
          <table>
            <tr><th>ID</th><th>Name</th><th>Course</th><th>Year</th><th>Adviser</th><th>Capacity</th><th>Status</th>${canSectionManage ? '<th>Action</th>' : ''}</tr>
            ${state.sections.map(s => `<tr><td><strong>${escapeHtml(s.id)}</strong></td><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.course)}</td><td>${escapeHtml(s.year)}</td><td>${escapeHtml(s.adviser)}</td><td>${escapeHtml(s.capacity)}</td><td><span class="tag ${s.status === 'Open' ? 'ok' : 'warn'}">${escapeHtml(s.status)}</span></td>${canSectionManage ? `<td><button class="btn-small btn-muted" data-edit-section="${escapeHtml(s.id)}">Edit</button> <button class="btn-small btn-muted" data-toggle-section="${escapeHtml(s.id)}">Toggle</button></td>` : ''}</tr>`).join('')}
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
          <div><label>Permission</label><select id="requestPermission" ${requestable.length ? '' : 'disabled'}>${requestable.length ? requestable.map(p => `<option value="${escapeHtml(p)}" ${state._requestPermission === p ? 'selected' : ''}>${escapeHtml(p)} — ${escapeHtml(PERMISSIONS[p].label)}</option>`).join('') : `<option value="">No permissions left to request</option>`}</select></div>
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
      <h2>My Access at a Glance</h2>
      <p class="page-desc">Per module, in plain terms: can you only view it, can you add/edit it, or is it hidden from you.</p>
      <table>
        <tr><th>Module</th><th>Your access</th></tr>
        ${moduleCapabilities(perms).map(row => `<tr><td>${escapeHtml(row.group)}</td><td>${capabilityBadge(row.level)}</td></tr>`).join('')}
      </table>
      <details style="margin-top:12px">
        <summary class="muted" style="cursor:pointer">Show technical permission keys</summary>
        <div style="margin-top:8px">${perms.map(p => `<span class="permission-chip">${escapeHtml(p)}</span>`).join('') || '<span class="muted">None</span>'}</div>
      </details>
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