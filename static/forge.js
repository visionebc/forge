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
    // The "i" beside the title: opens on hover, click or keyboard; closes with Escape, a click outside, or when the mouse leaves.
    var help = document.getElementById("help"), hb = document.querySelector(".f-help-btn");
    if (help && hb && help.showPopover) {
      var timer, soon = function (f, ms) { clearTimeout(timer); timer = setTimeout(f, ms); };
      var place = function () {
        var r = hb.getBoundingClientRect(), w = help.offsetWidth;
        help.style.left = Math.max(12, Math.min(r.left - 12, document.documentElement.clientWidth - w - 12)) + window.scrollX + "px";
        help.style.top = r.bottom + 8 + window.scrollY + "px";
      };
      var open = function () { if (!help.matches(":popover-open")) help.showPopover(); };
      help.addEventListener("toggle", function (e) { if (e.newState === "open") place(); });
      [hb, help].forEach(function (el) {
        el.addEventListener("pointerenter", function (e) { if (e.pointerType === "mouse") soon(open, 150); });
        el.addEventListener("pointerleave", function (e) { if (e.pointerType === "mouse") soon(function () { help.hidePopover(); }, 350); });
      });
    }
    // Pictures of the manual open at full size.
    document.querySelectorAll(".doc-body img").forEach(function (im) {
      im.tabIndex = 0; im.setAttribute("role", "button");
      var show = function () {
        var d = document.createElement("dialog"), big = new Image();
        d.className = "f-shot"; big.src = im.src; big.alt = im.alt; d.appendChild(big); document.body.appendChild(d);
        d.addEventListener("click", function () { d.close(); }); d.addEventListener("close", function () { d.remove(); im.focus(); });
        d.showModal();
      };
      im.addEventListener("click", show);
      im.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(); } });
    });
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
      if (!f) { prog.textContent = "Choose the file first."; return; }
      var x = new XMLHttpRequest();
      x.open("POST", "/settings/update/upload?name=" + encodeURIComponent(f.name));
      x.setRequestHeader("X-CSRF-Token", up.getAttribute("data-csrf"));
      x.setRequestHeader("Content-Type", "application/octet-stream");
      x.upload.onprogress = function (e) { if (e.lengthComputable) prog.textContent = e.loaded < e.total ? "Uploading… " + Math.round(e.loaded * 100 / e.total) + "%" : "Uploaded. Checking the signature…"; };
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
          if (!r.ok || r.redirected) throw new Error("restarting");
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
    if (window.mermaid && document.querySelector("pre.mermaid")) diagrams();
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
    // Line charts: the value of the point under the pointer (or the arrow keys).
    document.querySelectorAll("[data-chart]").forEach(function (c) {
      var v = JSON.parse(c.getAttribute("data-chart")), svg = c.querySelector("svg"), x = c.querySelector(".cross"), out = c.querySelector("output"), at = v.length - 1;
      var show = function (i) { at = Math.min(Math.max(i, 0), v.length - 1); var p = at * 600 / Math.max(v.length - 1, 1); x.setAttribute("x1", p); x.setAttribute("x2", p); x.style.visibility = "visible"; out.textContent = c.getAttribute("data-step") + " " + (at + 1) + ": " + v[at] + " " + c.getAttribute("data-unit"); };
      svg.setAttribute("tabindex", "0");
      svg.addEventListener("pointermove", function (e) { var r = svg.getBoundingClientRect(); show(Math.round((e.clientX - r.left) / r.width * (v.length - 1))); });
      svg.addEventListener("keydown", function (e) { var d = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (d) { show(at + d); e.preventDefault(); } });
      ["pointerleave", "blur"].forEach(function (n) { svg.addEventListener(n, function () { x.style.visibility = "hidden"; out.textContent = ""; }); });
    });
    // Sends the file of an input as the raw body; the answer says where to go.
    document.querySelectorAll("[data-send]").forEach(function (b) {
      b.addEventListener("click", function () {
        var f = document.getElementById(b.getAttribute("data-send")).files[0], say = document.getElementById(b.getAttribute("data-send") + "-out");
        if (!f) { say.textContent = "Choose a file first."; return; }
        b.disabled = true; say.textContent = "Reading…";
        fetch(b.getAttribute("data-to") + "?name=" + encodeURIComponent(f.name), { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": b.getAttribute("data-csrf"), "Content-Type": "application/octet-stream" }, body: f }).then(function (r) {
          if (r.ok) return r.json().then(function (j) { location.href = j.go; });
          return r.text().then(function (t) { throw new Error(new DOMParser().parseFromString(t, "text/html").querySelector("p, body").textContent.trim().slice(0, 300) || "HTTP " + r.status); });
        }).catch(function (e) { say.textContent = "Not read: " + e.message; b.disabled = false; });
      });
    });
    document.querySelectorAll("[data-copy]").forEach(function (b) {
      b.addEventListener("click", function () { navigator.clipboard.writeText(document.getElementById(b.getAttribute("data-copy")).innerText); b.textContent = "Copied"; });
    });
  });

  // Diagrams (Mermaid): on the page the whole drawing always fits; "Expand" or a click opens it full screen, with zoom and pan.
  function diagrams() {
    var pres = [].slice.call(document.querySelectorAll("pre.mermaid")), view = viewer();
    pres.forEach(function (pre, i) {
      var h = pre, t = "";
      while (h && !t) { // title = the closest heading above
        for (var e = h.previousElementSibling; e && !t; e = e.previousElementSibling) if (/^H[1-4]$/.test(e.tagName)) t = e.textContent.trim();
        h = h.parentElement;
      }
      var src = pre.textContent, fig = document.createElement("figure"), btn = document.createElement("button");
      fig.className = "f-dia";
      btn.type = "button"; btn.className = "btn-f f-dia-open"; btn.title = "Expand and zoom";
      btn.setAttribute("aria-label", "Expand diagram: " + (t || i + 1));
      btn.innerHTML = '<i class="bi bi-arrows-fullscreen" aria-hidden="true"></i>Expand';
      pre.parentNode.insertBefore(fig, pre); fig.appendChild(btn); fig.appendChild(pre);
      pre._src = src;
      var open = function () { var svg = pre.querySelector("svg"); if (svg) view(svg, t || "Diagram"); };
      btn.addEventListener("click", open); pre.addEventListener("click", open);
    });
    var draw = function () {
      var css = getComputedStyle(root), v = function (n) { return css.getPropertyValue("--f-" + n).trim(); }, dark = css.colorScheme === "dark";
      var line = dark ? "#7c8db0" : "#64748b", soft = dark ? "#0f172a" : "#f8fafc";
      window.mermaid.initialize({
        startOnLoad: false, securityLevel: "strict", maxTextSize: 200000, maxEdges: 2000, theme: "base",
        flowchart: { useMaxWidth: true, curve: "basis", nodeSpacing: 32, rankSpacing: 46, padding: 12, subGraphTitleMargin: { top: 4, bottom: 10 } },
        sequence: { useMaxWidth: true, wrap: true, width: 170, actorMargin: 36, messageMargin: 30, mirrorActors: false },
        er: { useMaxWidth: true, nodeSpacing: 24, rankSpacing: 70, entityPadding: 10, minEntityHeight: 40, minEntityWidth: 80 }, state: { useMaxWidth: true },
        themeVariables: {
          darkMode: dark, fontFamily: "Inter, system-ui, sans-serif", fontSize: "14px", background: v("surface"),
          primaryColor: v("surface-2"), primaryTextColor: v("text"), primaryBorderColor: line, lineColor: line, textColor: v("text"),
          secondaryColor: v("surface-2"), tertiaryColor: soft, clusterBkg: soft, clusterBorder: line, titleColor: v("text"), edgeLabelBackground: v("surface"),
          actorBkg: v("surface-2"), actorBorder: v("brand-1"), actorTextColor: v("text"), actorLineColor: line, signalColor: line, signalTextColor: v("text"),
          labelBoxBkgColor: v("surface-2"), labelBoxBorderColor: v("brand-1"), labelTextColor: v("text"), loopTextColor: v("text"),
          noteBkgColor: soft, noteTextColor: v("text"), noteBorderColor: v("warn"), rowOdd: v("surface"), rowEven: soft
        }
      });
      pres.forEach(function (p) { p.removeAttribute("data-processed"); p.textContent = p._src; });
      return window.mermaid.run({ nodes: pres, suppressErrors: true }).then(function () {
        document.querySelectorAll("pre.mermaid g.cluster").forEach(function (g) { // group titles on the left: arrows come in through the middle
          var r = g.querySelector("rect"), l = g.querySelector(".cluster-label");
          if (r && l) l.setAttribute("transform", "translate(" + (r.x.baseVal.value + 12) + "," + (r.y.baseVal.value + 6) + ")");
        });
      });
    };
    // One drawing at a time, and only when the font is there (Mermaid measures the text).
    var last = document.fonts.load("14px Inter").then(draw, draw), again = function () { last = last.then(draw, draw); };
    new MutationObserver(again).observe(root, { attributes: true, attributeFilter: ["data-theme"] });
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", again);
  }

  // Full-screen viewer. It borrows the SVG of the page and moves its viewBox, so the text stays sharp at any zoom.
  function viewer() {
    var d = document.createElement("dialog"); d.className = "f-dia-view"; d.setAttribute("aria-label", "Diagram viewer");
    d.innerHTML = '<div class="f-dia-bar"><b></b><button type="button" class="btn-f" data-z="out" title="Zoom out (-)" aria-label="Zoom out"><i class="bi bi-zoom-out" aria-hidden="true"></i></button>' +
      '<output aria-live="polite"></output><button type="button" class="btn-f" data-z="in" title="Zoom in (+)" aria-label="Zoom in"><i class="bi bi-zoom-in" aria-hidden="true"></i></button>' +
      '<button type="button" class="btn-f" data-z="fit" title="See it whole (0)"><i class="bi bi-aspect-ratio" aria-hidden="true"></i>Fit</button>' +
      '<button type="button" class="btn-f" data-z="close" title="Close (Esc)"><i class="bi bi-x-lg" aria-hidden="true"></i>Close</button></div>' +
      '<div class="f-dia-stage" tabindex="0" role="group" aria-label="Diagram: scroll or pinch to zoom, drag or use the arrow keys to move"></div><p class="f-dia-hint">Scroll or pinch to zoom · drag to move</p>';
    document.body.appendChild(d);
    var stage = d.querySelector(".f-dia-stage"), out = d.querySelector("output"), svg, home, box, style, cx, cy, k, fit, pts = {};
    var paint = function () {
      var w = stage.clientWidth / k, h = stage.clientHeight / k;
      cx = Math.min(Math.max(cx, box[0]), box[0] + box[2]); cy = Math.min(Math.max(cy, box[1]), box[1] + box[3]); // never lose the drawing
      svg.setAttribute("viewBox", [cx - w / 2, cy - h / 2, w, h].join(" ")); out.textContent = Math.round(k * 100) + "%";
    };
    var whole = function () { k = fit = Math.min(stage.clientWidth / box[2], stage.clientHeight / box[3], 2) * .96; cx = box[0] + box[2] / 2; cy = box[1] + box[3] / 2; paint(); };
    var zoom = function (f, x, y) { // (x, y) = the point of the stage that stays still
      var r = stage.getBoundingClientRect(), dx = x === undefined ? 0 : x - r.left - r.width / 2, dy = y === undefined ? 0 : y - r.top - r.height / 2;
      var n = Math.min(Math.max(k * f, fit / 2), Math.max(6, fit * 4));
      cx += dx / k - dx / n; cy += dy / k - dy / n; k = n; paint();
    };
    d.addEventListener("click", function (e) {
      var b = e.target.closest("[data-z]"), z = b && b.getAttribute("data-z");
      if (z === "in") zoom(1.3); else if (z === "out") zoom(1 / 1.3); else if (z === "fit") whole(); else if (z === "close") d.close();
    });
    d.addEventListener("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      var step = 80 / k, m = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] }[e.key];
      if (m) { cx += m[0]; cy += m[1]; paint(); }
      else if (e.key === "+" || e.key === "=") zoom(1.3); else if (e.key === "-") zoom(1 / 1.3); else if (e.key === "0") whole(); else return;
      e.preventDefault();
    });
    stage.addEventListener("wheel", function (e) { e.preventDefault(); zoom(Math.exp(-e.deltaY * (e.deltaMode ? .05 : .0015)), e.clientX, e.clientY); }, { passive: false });
    stage.addEventListener("pointerdown", function (e) { if (e.button) return; stage.setPointerCapture(e.pointerId); pts[e.pointerId] = [e.clientX, e.clientY]; });
    stage.addEventListener("pointermove", function (e) {
      var p = pts[e.pointerId]; if (!p) return;
      var other = Object.keys(pts).filter(function (i) { return i !== String(e.pointerId); })[0], q = other && pts[other], now = [e.clientX, e.clientY];
      var share = q ? 2 : 1; // two fingers: each one moves the middle point by half
      cx -= (now[0] - p[0]) / k / share; cy -= (now[1] - p[1]) / k / share;
      if (q) zoom(Math.hypot(now[0] - q[0], now[1] - q[1]) / (Math.hypot(p[0] - q[0], p[1] - q[1]) || 1), (now[0] + q[0]) / 2, (now[1] + q[1]) / 2); else paint();
      pts[e.pointerId] = now;
    });
    ["pointerup", "pointercancel"].forEach(function (n) { stage.addEventListener(n, function (e) { delete pts[e.pointerId]; }); });
    window.addEventListener("resize", function () { if (d.open) whole(); });
    d.addEventListener("close", function () { svg.setAttribute("viewBox", box.join(" ")); svg.setAttribute("style", style); home.style.minHeight = ""; pts = {}; if (home.querySelector("svg")) svg.remove(); else home.appendChild(svg); }); // drawn again meanwhile (theme): keep the new one
    return function (el, title) {
      svg = el; home = el.parentNode; box = el.getAttribute("viewBox").split(/[ ,]+/).map(Number); style = el.getAttribute("style") || "";
      home.style.minHeight = home.offsetHeight + "px"; // the page behind does not jump
      d.querySelector("b").textContent = title; svg.setAttribute("style", ""); stage.appendChild(svg); d.showModal(); stage.focus(); whole();
    };
  }
})();
