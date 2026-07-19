/* ============================================================
   sims-app.js — BOOT
   Loads 8th and last: everything it needs (render, state, etc.)
   must already exist by the time this line runs.
   ============================================================ */

render();

// [Phase 3] localStorage still drives the instant first paint above, so
// the app opens just as fast as before. This runs right after, in the
// background, to double-check with the real server: if session_check.php
// says there's no active session but the browser still thinks someone's
// logged in (their real session ended, or this is stale local data),
// log out locally so the screen matches reality.
verifyServerSession();

async function verifyServerSession() {
  if (!state.user) return; // nothing to verify if no one appears logged in locally
  try {
    const res = await fetch('api/session_check.php', { credentials: 'same-origin' });
    const data = await res.json();
    if (!data.loggedIn) {
      logout('Your session ended on the server. Please sign in again.');
    }
  } catch (err) {
    // Server unreachable (Apache/MySQL not running, or opened via
    // file:// instead of localhost). Fail safe: keep the local session
    // as-is rather than forcing a logout just because we couldn't reach
    // the network — being unable to check isn't proof the session ended.
  }
}