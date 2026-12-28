// FORGE UI helpers (no framework; CSP script-src 'self').
(function () {
  var root = document.documentElement;
  var saved = localStorage.getItem("forge-theme") || "system";
  root.setAttribute("data-theme", saved);
  document.addEventListener("DOMContentLoaded", function () {
    // Theme: segmented control in the user menu (System / Light / Dark).
    var seg = document.querySelectorAll("[data-theme-set]");
    var mark = function (v) { seg.forEach(function (b) { b.setAttribute("aria-checked", String(b.getAttribute("data-theme-set") === v)); }); };
    mark(saved);
    seg.forEach(function (b) {
      b.addEventListener("click", function () { var v = b.getAttribute("data-theme-set"); localStorage.setItem("forge-theme", v); root.setAttribute("data-theme", v); mark(v); });
    });
    var sp = document.getElementById("showpw"), pw = document.getElementById("p");
    if (sp && pw) sp.addEventListener("change", function () { pw.type = sp.checked ? "text" : "password"; });
    // Sidebar toggle: drawer on small screens, collapse (remembered) on desktop — like SATOM.
    var burger = document.getElementById("burger"), side = document.getElementById("side");
    var small = function () { return window.matchMedia("(max-width: 900px)").matches; };
    if (localStorage.getItem("forge-side") === "collapsed" && !small()) document.body.classList.add("f-collapsed");
    if (burger && side) {
      burger.setAttribute("aria-expanded", small() ? "false" : String(!document.body.classList.contains("f-collapsed")));
      burger.addEventListener("click", function () {
        var open;
        if (small()) { side.classList.toggle("open"); open = side.classList.contains("open"); }
        else { document.body.classList.toggle("f-collapsed"); open = !document.body.classList.contains("f-collapsed"); localStorage.setItem("forge-side", open ? "open" : "collapsed"); }
        burger.setAttribute("aria-expanded", String(open));
      });
    }
    // Docs sidebar: each page load starts at the top, so bring the current page's link into view.
    var act = side && side.querySelector(".f-dgroup-items a.active");
    if (act) side.scrollTop += act.getBoundingClientRect().top - side.getBoundingClientRect().top - side.clientHeight / 3;
    // Dropdown menus are <details>: close on outside click / Escape.
    document.addEventListener("click", function (e) {
      document.querySelectorAll("details.f-menu[open]").forEach(function (d) { if (!d.contains(e.target)) d.removeAttribute("open"); });
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") document.querySelectorAll("details.f-menu[open]").forEach(function (d) { d.removeAttribute("open"); });
    });
    // Settings › Software update: raw-body upload with progress, then reload.
    var up = document.getElementById("pkgupload"), file = document.getElementById("pkgfile"), prog = document.getElementById("pkgprogress");
    if (up && file) up.addEventListener("click", function () {
      var f = file.files[0];
      if (!f) { prog.textContent = "Choose a forge-update-<version>.tar.gz first."; return; }
      if (!/^forge-update-[0-9A-Za-z._-]+\.tar\.gz$/.test(f.name)) { prog.textContent = "The file must be named forge-update-<version>.tar.gz."; return; }
      var x = new XMLHttpRequest();
      x.open("POST", "/settings/update/upload?name=" + encodeURIComponent(f.name));
      x.setRequestHeader("X-CSRF-Token", up.getAttribute("data-csrf"));
      x.setRequestHeader("Content-Type", "application/octet-stream");
      x.upload.onprogress = function (e) { if (e.lengthComputable) prog.textContent = "Uploading… " + Math.round(e.loaded * 100 / e.total) + "%"; };
      x.onload = function () {
        if (x.status === 200) { prog.textContent = "Uploaded — checking done."; location.href = "/settings/update#packages"; location.reload(); }
        else prog.textContent = "Upload failed (HTTP " + x.status + "): " + x.responseText.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 300);
      };
      x.onerror = function () { prog.textContent = "Upload failed (network)."; };
      up.disabled = true; prog.textContent = "Uploading…";
      x.send(f);
    });
    // Live panel: poll the runner status; FORGE restarts mid-way, so errors just mean "try again".
    var live = document.getElementById("live-panel");
    if (live) {
      var id = live.getAttribute("data-watch"), stateEl = document.getElementById("live-state"), cur = document.getElementById("live-current"), steps = document.getElementById("live-steps");
      var poll = function () {
        fetch("/settings/update/status/" + encodeURIComponent(id), { credentials: "same-origin" }).then(function (r) {
          if (r.status === 401 || r.redirected) throw new Error("restarting");
          return r.json();
        }).then(function (s) {
          stateEl.textContent = s.state;
          stateEl.className = "badge-f " + (s.state === "success" ? "b-ok" : s.state === "failed" ? "b-bad" : "b-info");
          cur.textContent = s.current && s.current.name ? "Now: " + s.current.name : (s.state === "queued" ? "Queued — waiting for the runner…" : "");
          steps.innerHTML = "";
          (s.steps || []).forEach(function (st) {
            var li = document.createElement("li");
            li.className = st.ok ? "ok" : "bad";
            li.textContent = (st.ok ? "✓ " : "✗ ") + st.name + " — " + st.detail;
            steps.appendChild(li);
          });
          if (s.state === "success" || s.state === "failed") { cur.textContent = s.state === "success" ? "Done: FORGE " + (s.applied_version || "") + " is running." : "Failed" + (s.rolled_back ? " — rolled back" + (s.recovered ? " and recovered." : ", NOT recovered: check the server.") : "."); setTimeout(function () { location.href = "/settings/update#recent-updates"; }, 3000); return; }
          setTimeout(poll, 2000);
        }).catch(function () { cur.textContent = "FORGE is restarting… still polling."; setTimeout(poll, 2500); });
      };
      poll();
    }
    document.querySelectorAll("[data-confirm]").forEach(function (el) {
      el.addEventListener("submit", function (e) { if (!confirm(el.getAttribute("data-confirm"))) e.preventDefault(); });
    });
    // Column-filter forms: a select change applies at once (text fields apply on Enter).
    document.querySelectorAll("form[data-autosubmit]").forEach(function (f) {
      f.addEventListener("change", function (e) { if (e.target.tagName === "SELECT") f.submit(); });
    });
    // Modal dialogs: a [data-dialog=id] button opens <dialog id>; <dialog data-open> opens on load (e.g. /research?cve=…).
    document.querySelectorAll("[data-dialog]").forEach(function (b) {
      b.addEventListener("click", function () { var d = document.getElementById(b.getAttribute("data-dialog")); if (d) d.showModal(); });
    });
    document.querySelectorAll("dialog[data-open]").forEach(function (d) { d.showModal(); });
    document.querySelectorAll("[data-print]").forEach(function (b) { b.addEventListener("click", function () { window.print(); }); });
    // Auto-refresh pages that show queued/running work (no websockets needed).
    var r = document.querySelector("[data-autorefresh]");
    if (r) setTimeout(function () { location.reload(); }, parseInt(r.getAttribute("data-autorefresh"), 10) * 1000);
    if (window.mermaid && document.querySelector("pre.mermaid")) {
      var dark = getComputedStyle(root).colorScheme === "dark";
      window.mermaid.initialize({ startOnLoad: true, theme: dark ? "dark" : "default", securityLevel: "strict", maxTextSize: 200000, flowchart: { useMaxWidth: false }, er: { useMaxWidth: false } }); // natural size + scroll: big graphs stay legible
    }
    // Trust store: a certificate file goes into the PEM textarea (DER is converted to PEM here).
    document.querySelectorAll("[data-cert-file]").forEach(function (inp) {
      inp.addEventListener("change", function () {
        var f = inp.files && inp.files[0], ta = document.getElementById(inp.getAttribute("data-cert-file"));
        if (!f || !ta) return;
        f.arrayBuffer().then(function (buf) {
          var b = new Uint8Array(buf), txt = new TextDecoder().decode(b);
          if (txt.indexOf("-----BEGIN") >= 0) { ta.value = txt; return; }
          var bin = ""; b.forEach(function (x) { bin += String.fromCharCode(x); });
          ta.value = "-----BEGIN CERTIFICATE-----\n" + btoa(bin).replace(/(.{64})/g, "$1\n").replace(/\n$/, "") + "\n-----END CERTIFICATE-----\n";
        });
      });
    });
    document.querySelectorAll("[data-copy]").forEach(function (b) {
      b.addEventListener("click", function () { navigator.clipboard.writeText(document.getElementById(b.getAttribute("data-copy")).innerText); b.textContent = "Copied"; });
    });
  });
})();
