/* Read-only Terminal MCP dashboard client (no dependencies).
 *
 * Security rules enforced here:
 * - Session names are rendered with textContent only (never
 *   innerHTML): a hostile session name cannot inject markup.
 * - No link addons, no clipboard access, no onData handlers:
 *   the terminal NEVER transmits input in response to escape
 *   sequences or keypresses (disableStdin is set as well).
 * - The token lives in sessionStorage (per-tab) and is sent
 *   only to this same origin via fetch.
 * - Each view binds the session incarnation chosen from the
 *   list at Watch time and sends it on every poll, so a
 *   reused name can never mix two streams.
 *
 * Emulation rule: the terminal keeps the server's FIXED PTY
 * dimensions (cols/rows below must match TERMINAL_COLS /
 * TERMINAL_ROWS in terminal_mcp.py). Client-side fitting
 * would reinterpret cursor addressing and alternate-screen
 * layout, so term.resize is NEVER called; sizing and
 * scrolling are CSS-only (see styles.css .term).
 */
(function () {
  "use strict";

  var POLL_MS = 800;
  var LIST_MS = 5000;
  var BACKOFF_MAX_MS = 10000;

  // Fixed actual PTY dimensions (see terminal_mcp.py).
  var FIXED_COLS = 120;
  var FIXED_ROWS = 30;

  var token = sessionStorage.getItem("mcp-dashboard-token") || "";
  var views = new Map(); // name -> view state

  var connStatus = document.getElementById("conn-status");
  var sessionList = document.getElementById("session-list");
  var sessionsHint = document.getElementById("sessions-hint");
  var viewGrid = document.getElementById("view-grid");
  var authForm = document.getElementById("auth-form");
  var tokenInput = document.getElementById("token-input");
  var disconnectBtn = document.getElementById("disconnect-btn");

  function setStatus(up, text) {
    connStatus.textContent = text;
    connStatus.classList.toggle("up", !!up);
  }

  function api(path) {
    return fetch(path, {
      headers: { Authorization: "Bearer " + token },
      cache: "no-store",
    }).then(function (resp) {
      if (resp.status === 401) {
        throw { code: "auth", message: "unauthorized" };
      }
      return resp.json().then(function (body) {
        if (!resp.ok) {
          var err = new Error(body.error || "request failed");
          err.code = body.error;
          err.status = resp.status;
          err.body = body;
          throw err;
        }
        return body;
      });
    });
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  /* ---------- session list ---------- */

  function refreshSessions() {
    if (!token) return;
    api("/api/sessions")
      .then(function (data) {
        setStatus(true, "connected");
        sessionsHint.textContent =
          data.sessions.length + " session(s).";
        sessionList.textContent = "";
        data.sessions.forEach(function (s) {
          var li = el("li");
          li.appendChild(el("div", "sname", s.name));
          var meta = el("div", "meta");
          var health = el(
            "span",
            "health " + (s.health || "unknown"),
            s.health || "unknown"
          );
          meta.appendChild(health);
          meta.appendChild(
            document.createTextNode(
              " pid=" + s.pid +
                " head=" + s.replay_head_seq +
                " evidence=" + (s.evidence || "?")
            )
          );
          li.appendChild(meta);
          var btn = el(
            "button", null,
            views.has(s.name) ? "Watching" : "Watch"
          );
          btn.disabled = views.has(s.name);
          // Bind the incarnation selected from THIS list
          // snapshot, so the first poll already proves
          // which session object the view attaches to.
          btn.addEventListener("click", (function (name, inc) {
            return function () { openView(name, inc); };
          })(s.name, s.incarnation));
          li.appendChild(btn);
          sessionList.appendChild(li);
        });
        // Mark views whose session vanished.
        var live = {};
        data.sessions.forEach(function (s) { live[s.name] = 1; });
        views.forEach(function (view, name) {
          showInfo(view, live[name] ? "" : "session is gone");
        });
      })
      .catch(function (err) {
        if (err && err.code === "auth") {
          setStatus(false, "unauthorized: check token");
        } else {
          setStatus(false, "unreachable, retrying…");
        }
      });
  }

  /* ---------- terminal views ---------- */

  function showGap(view, text) {
    view.gapBanner.textContent = text;
    view.gapBanner.classList.toggle("show", !!text);
  }

  function showInfo(view, text) {
    view.infoBanner.textContent = text;
    view.infoBanner.classList.toggle("show", !!text);
  }

  function openView(name, incarnation) {
    if (views.has(name)) return;
    var box = el("div", "view");
    var header = el("div", "view-header");
    header.appendChild(el("span", "vname", name));
    var spacer = el("span", "spacer");
    header.appendChild(spacer);
    var closeBtn = el("button", null, "Close");
    header.appendChild(closeBtn);
    var gapBanner = el("div", "gap-banner");
    var infoBanner = el("div", "info-banner");
    var termEl = el("div", "term");
    box.appendChild(header);
    box.appendChild(gapBanner);
    box.appendChild(infoBanner);
    box.appendChild(termEl);
    viewGrid.appendChild(box);

    var term;
    try {
      term = new Terminal({
        cols: FIXED_COLS, // fixed actual PTY size; never resized
        rows: FIXED_ROWS, // (client fitting would reinterpret emulation)
        disableStdin: true, // read-only: never transmit input
        scrollback: 5000,
        fontSize: 13,
        fontFamily: "Menlo,Consolas,monospace",
        allowProposedApi: false,
      });
    } catch (err) {
      termEl.textContent =
        "xterm.js failed to load; the JSON API still works.";
      return;
    }
    // NOTE: no onData handler is attached anywhere, and no
    // web-links/clipboard addons are loaded, so escape
    // sequences can never trigger transmission or clicks.
    // NOTE: term.resize is never called (see header).
    term.open(termEl);

    var view = {
      name: name,
      term: term,
      termEl: termEl,
      gapBanner: gapBanner,
      infoBanner: infoBanner,
      cursor: 0,
      incarnation: incarnation || null,
      backoff: POLL_MS,
      timer: null,
      alive: true,
      stale: false,
      authFailed: false,
    };
    views.set(name, view);
    closeBtn.addEventListener("click", function () {
      closeView(name);
    });
    pollView(view);
    refreshSessions();
  }

  function closeView(name) {
    var view = views.get(name);
    if (!view) return;
    view.alive = false;
    if (view.timer) clearTimeout(view.timer);
    try { view.term.dispose(); } catch (e) { /* gone */ }
    viewGrid.removeChild(view.termEl.parentNode);
    views.delete(name);
    refreshSessions();
  }

  function scheduleView(view, immediate) {
    if (!view.alive || view.stale || view.authFailed) return;
    if (view.timer) clearTimeout(view.timer);
    view.timer = setTimeout(
      function () { pollView(view); },
      immediate ? 0 : view.backoff
    );
  }

  function pollView(view) {
    if (!view.alive || view.stale || view.authFailed) return;
    if (!token) return;
    var url =
      "/api/sessions/" + encodeURIComponent(view.name) +
      "/replay?cursor=" + encodeURIComponent(String(view.cursor)) +
      (view.incarnation
        ? "&incarnation=" + encodeURIComponent(view.incarnation)
        : "");
    api(url)
      .then(function (data) {
        view.backoff = POLL_MS;
        if (!view.incarnation) {
          view.incarnation = data.incarnation;
        }
        if (data.cursor_reset) {
          showInfo(
            view,
            "Cursor was invalid; replayed from the start " +
              "of retention. Output above the gap is history."
          );
        }
        var replay = data.replay;
        if (replay.gap) {
          showGap(
            view,
            "Retention gap: " +
              replay.dropped_segments + " segment(s), " +
              replay.dropped_chars + " char(s) evicted " +
              "before seq " + replay.first_seq +
              ". Late joiners may misrender full-screen apps " +
              "until redraw."
          );
        }
        var writes = replay.segments.map(function (s) {
          return s.text;
        });
        var pending = writes.length;
        if (!pending) {
          // Caught up (or clamped, e.g. a future cursor):
          // the server's next_cursor may differ from ours,
          // so adopt it even with no segments.
          view.cursor = replay.next_cursor;
          scheduleView(view, false);
          return;
        }
        writes.forEach(function (text) {
          view.term.write(text, function () {
            pending -= 1;
            if (pending === 0) {
              view.cursor = replay.next_cursor;
              // Drain lossless pagination immediately.
              scheduleView(view, !!replay.has_more);
            }
          });
        });
      })
      .catch(function (err) {
        if (err && err.status === 409 &&
            err.body && err.body.incarnation) {
          // Name reused: STOP this stream, never mix and
          // never re-poll the stale incarnation. The user
          // closes and re-watches to attach anew.
          // 409: stop polling (do not reschedule).
          view.stale = true;
          if (view.timer) clearTimeout(view.timer);
          showGap(
            view,
            "Session was replaced (new incarnation). " +
              "Close and re-watch to attach to the new one; " +
              "old output is preserved above."
          );
          return;
        }
        if (err && err.code === "auth") {
          // Unauthorized: stop polling (no hammering with
          // a bad token); the view resumes on reconnect.
          view.authFailed = true;
          if (view.timer) clearTimeout(view.timer);
          showInfo(view, "unauthorized: check token");
          return;
        }
        view.backoff = Math.min(view.backoff * 2, BACKOFF_MAX_MS);
        showInfo(
          view,
          "reconnecting… (" +
            (err && err.message ? err.message : "error") + ")"
        );
        scheduleView(view, false);
      });
  }

  function resumeAuthFailedViews() {
    views.forEach(function (view) {
      if (view.authFailed && view.alive && !view.stale) {
        view.authFailed = false;
        view.backoff = POLL_MS;
        showInfo(view, "");
        pollView(view);
      }
    });
  }

  /* ---------- auth ---------- */

  authForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    token = tokenInput.value.trim();
    if (!token) return;
    sessionStorage.setItem("mcp-dashboard-token", token);
    tokenInput.value = "";
    disconnectBtn.hidden = false;
    refreshSessions();
    resumeAuthFailedViews();
  });
  disconnectBtn.addEventListener("click", function () {
    token = "";
    sessionStorage.removeItem("mcp-dashboard-token");
    disconnectBtn.hidden = true;
    setStatus(false, "disconnected");
    Array.from(views.keys()).forEach(closeView);
    sessionList.textContent = "";
    sessionsHint.textContent = "Connect to list sessions.";
  });

  if (token) {
    disconnectBtn.hidden = false;
    refreshSessions();
  }
  setInterval(refreshSessions, LIST_MS);
})();
