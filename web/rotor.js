/* Rotor Protocol — labelled visual simulation.
 *
 * This script does NOT implement real cryptography. It generates no keys,
 * encrypts nothing, and holds no secrets. It only draws the key-scheduling
 * model defined in ../CONTRACT.md: after a state theft at one message,
 * which message keys could an attacker derive under a static-key, a
 * session-key, and a per-message rotor-ratchet design? Authoritative
 * numbers come from the Python core and its benchmark.
 */
(function () {
  "use strict";

  var TOTAL = 60;        // messages in the timeline window, numbered 0..59
  var MAX_SKIP = 100;    // receiver skipped-key bound, per CONTRACT.md
  var LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

  var state = {
    model: "rotor",
    compromise: 30,
    rekeyInterval: 20,   // 0 means "never rekey"
    current: 0,          // playback position for the rotor dials
    playing: false,
    playTimer: null
  };

  var receiver = null;
  function freshReceiver() {
    return {
      next: 10,
      stored: new Set(),    // skipped message keys held for late delivery
      consumed: new Set(),  // indices already accepted
      accepted: 0,
      rejected: 0
    };
  }
  receiver = freshReceiver();

  var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  function $(id) { return document.getElementById(id); }
  function clampCompromise(v) {
    v = Math.round(Number(v));
    if (!isFinite(v)) v = 0;
    return Math.min(TOTAL - 1, Math.max(0, v));
  }
  function rangeText(start, end) {
    if (start > end) return "none";
    if (start === end) return "message " + start;
    return "messages " + start + "–" + end;
  }
  function countText(n) {
    return n + (n === 1 ? " message" : " messages");
  }

  /* ---------------- compromise model (CONTRACT.md semantics) ----------------
   * static : one key exposes everything, past and future.
   * session: the key of the session block containing the compromise exposes
   *          that whole block (past inside the block included), nothing else.
   * rotor  : stolen chain state derives the future of the current epoch
   *          until the next rekey mixes in a fresh secret; the past, whose
   *          keys were deleted, is not derivable. No rekey = no healing.
   */
  function exposure(model, compromise, interval) {
    var start, end, recovery;
    if (model === "static" || interval === 0 && model === "session") {
      start = 0; end = TOTAL - 1; recovery = null;
    } else if (model === "session") {
      start = Math.floor(compromise / interval) * interval;
      end = Math.min(TOTAL - 1, start + interval - 1);
      recovery = end + 1 < TOTAL ? end + 1 : null;
    } else { /* rotor */
      start = compromise;
      if (interval === 0) {
        end = TOTAL - 1; recovery = null;
      } else {
        recovery = Math.ceil((compromise + 1) / interval) * interval;
        if (recovery >= TOTAL) { end = TOTAL - 1; recovery = null; }
        else { end = recovery - 1; }
      }
    }
    var past = Math.max(0, Math.min(compromise, end + 1) - start);
    var future = end - Math.max(start, compromise) + 1;
    return {
      start: start, end: end, recovery: recovery,
      past: past, future: future, total: past + future
    };
  }

  function keyLabel(model, index, interval) {
    if (model === "static") return "key K · same key";
    if (model === "session") {
      var block = interval === 0 ? 0 : Math.floor(index / interval);
      return "session key S" + (block + 1);
    }
    return "fresh key K" + index;
  }

  function positions(index) {
    return [index % 26, Math.floor(index / 26) % 26, Math.floor(index / 676) % 26];
  }

  /* ---------------- timeline ---------------- */
  var cells = [];

  function buildTimeline() {
    var host = $("timeline");
    for (var i = 0; i < TOTAL; i++) {
      (function (index) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cell";
        btn.innerHTML =
          '<span class="cell-num"></span>' +
          '<span class="cell-key"></span>' +
          '<span class="cell-rekey-tag"></span>' +
          '<span class="cell-state"></span>';
        btn.addEventListener("click", function () {
          setCompromise(index);
        });
        host.appendChild(btn);
        cells.push(btn);
      })(i);
    }
  }

  function cellStatus(index, exp) {
    if (index >= exp.start && index <= exp.end) return "exposed";
    if (exp.recovery !== null && index >= exp.recovery) return "healed";
    return "safe";
  }

  function renderTimeline() {
    var exp = exposure(state.model, state.compromise, state.rekeyInterval);
    for (var i = 0; i < TOTAL; i++) {
      var cell = cells[i];
      var status = cellStatus(i, exp);
      var isCompromise = i === state.compromise;
      var isRekey = state.rekeyInterval > 0 && i > 0 && i % state.rekeyInterval === 0;
      var isCurrent = i === state.current;

      cell.className = "cell is-" + status +
        (isCompromise ? " is-compromise" : "") +
        (isRekey ? " is-rekey" : "") +
        (isCurrent ? " is-current" : "");
      cell.querySelector(".cell-num").textContent = String(i);
      cell.querySelector(".cell-key").textContent =
        keyLabel(state.model, i, state.rekeyInterval);
      cell.querySelector(".cell-rekey-tag").textContent =
        isRekey ? "│ rekey · epoch " + (i / state.rekeyInterval + 1) : "";
      cell.querySelector(".cell-state").textContent =
        status === "exposed" ? "✕ exposed" :
        status === "healed" ? "↺ healed" : "✓ safe";

      var flag = cell.querySelector(".cell-flag");
      if (isCompromise && !flag) {
        flag = document.createElement("span");
        flag.className = "cell-flag";
        flag.textContent = "⚠ stolen";
        cell.appendChild(flag);
      } else if (!isCompromise && flag) {
        flag.remove();
      }

      var statusWords =
        status === "exposed"
          ? "exposed — the attacker can derive this message key" +
            (i < state.compromise ? " (past message, opened after the fact)" : "")
          : status === "healed"
            ? "healed — safe again after the rekey at message " + exp.recovery
            : "safe — the attacker cannot derive this message key";
      cell.setAttribute("aria-label",
        "Message " + i + ", " + keyLabel(state.model, i, state.rekeyInterval) +
        ", " + statusWords + "." +
        (isCompromise ? " Compromise point: state stolen here." : "") +
        (isRekey ? " Rekey boundary: new epoch begins." : "") +
        (isCurrent ? " Rotor playback is currently on this message." : "") +
        " Activate to move the compromise point here.");
      cell.setAttribute("aria-pressed", isCompromise ? "true" : "false");
    }

    var note = "Exposed window: " + rangeText(exp.start, exp.end) +
      " (" + countText(exp.total) + " of " + TOTAL + "). ";
    if (exp.start > 0) {
      note += "Safe past: " + rangeText(0, exp.start - 1) + ". ";
    } else {
      note += "No safe past: exposure reaches back to message 0. ";
    }
    if (exp.recovery !== null) {
      note += "Healed from message " + exp.recovery +
        " onward, once the rekey mixes in a fresh secret the attacker does not know.";
    } else {
      note += "Nothing heals inside this window: exposure runs to message " +
        (TOTAL - 1) + ".";
    }
    $("timeline-note").textContent = note;
  }

  /* ---------------- counters, verdict, comparison ---------------- */
  var MODEL_NAMES = {
    static: "Static key",
    session: "Session key",
    rotor: "Rotor ratchet"
  };

  function recoveryText(model, exp) {
    if (exp.recovery === null) return "Never in this " + TOTAL + "-message window";
    return "Message " + exp.recovery +
      (model === "session" ? ", when the next session starts" : ", at the rekey");
  }

  function renderCounters() {
    var exp = exposure(state.model, state.compromise, state.rekeyInterval);
    var pct = (exp.total / TOTAL * 100).toFixed(1);

    $("c-past").textContent = exp.past === 0
      ? "0 messages — past stays protected"
      : countText(exp.past) + " (" + rangeText(exp.start, state.compromise - 1) + ")";
    $("c-future").textContent =
      countText(exp.future) + " (" +
      rangeText(Math.max(exp.start, state.compromise), exp.end) + ")";
    $("c-total").textContent =
      exp.total + " of " + TOTAL + " messages (" + pct + "%)";
    $("c-recovery").textContent = recoveryText(state.model, exp);

    var verdict = $("verdict");
    if (state.model === "static") {
      verdict.innerHTML =
        "With <strong>one static key</strong>, stealing it at message " +
        state.compromise + " opens <strong>everything</strong>: all " + TOTAL +
        " messages, past and future. There is no past to protect and no rekey to heal with.";
    } else if (state.model === "session") {
      verdict.innerHTML =
        "With a <strong>session key</strong>, the theft at message " + state.compromise +
        " exposes its whole session block, " + rangeText(exp.start, exp.end) +
        " — including " + countText(exp.past) + " already sent. Other sessions stay safe" +
        (exp.recovery !== null
          ? ", and message " + exp.recovery + " starts a fresh session."
          : ", but no new session starts inside this window.");
    } else {
      verdict.innerHTML =
        "With the <strong>rotor ratchet</strong>, the theft at message " + state.compromise +
        " exposes <strong>no past messages</strong> — their keys were deleted and the chain " +
        "only runs one way — but it does expose " + countText(exp.future) + " ahead, " +
        rangeText(exp.start, exp.end) +
        (exp.recovery !== null
          ? ", until the rekey at message " + exp.recovery + " heals the future."
          : ". With no rekey, nothing heals: the symmetric ratchet alone cannot recover.");
    }
  }

  function renderComparison() {
    var interval = state.rekeyInterval;
    $("compare-caption").textContent =
      "State stolen at message " + state.compromise + "; " +
      (interval === 0
        ? "no rekey (and a single session) inside the window"
        : "rekey / session interval of " + interval + " messages") +
      "; " + TOTAL + " messages total. The selected model is highlighted.";

    var readings = {
      static: "One theft opens the archive and the future alike.",
      session: "Damage is contained to one session block — but the past inside that block still falls.",
      rotor: interval === 0
        ? "Past protected, but with no rekey the future falls to the end of the window."
        : "Past protected; the future falls only until the next rekey heals it."
    };

    var body = $("compare-body");
    body.innerHTML = "";
    ["static", "session", "rotor"].forEach(function (model) {
      var exp = exposure(model, state.compromise, interval);
      var tr = document.createElement("tr");
      if (model === state.model) tr.className = "is-selected";
      var pct = (exp.total / TOTAL * 100).toFixed(1);
      tr.innerHTML =
        '<th scope="row"></th>' +
        '<td class="num"></td><td class="num"></td><td class="num"></td>' +
        '<td></td><td></td>';
      var tds = tr.querySelectorAll("td");
      tr.querySelector("th").textContent = MODEL_NAMES[model];
      tds[0].textContent = countText(exp.past);
      tds[1].textContent = countText(exp.future);
      tds[2].textContent = exp.total + " of " + TOTAL + " (" + pct + "%)";
      tds[3].textContent = recoveryText(model, exp);
      tds[4].textContent = readings[model];
      body.appendChild(tr);
    });
  }

  /* ---------------- rotors ---------------- */
  var rotorUnits = [];
  var ROTOR_CAPTIONS = [
    ["Rotor 0 — fast", "steps every message"],
    ["Rotor 1 — middle", "steps every 26 messages"],
    ["Rotor 2 — slow", "steps every 676 messages"]
  ];

  function buildRotors() {
    var host = $("rotors");
    for (var r = 0; r < 3; r++) {
      var unit = document.createElement("div");
      unit.className = "rotor-unit";
      var dial = document.createElement("div");
      dial.className = "rotor-dial";
      var ring = document.createElement("div");
      ring.className = "rotor-ring";
      var glyphs = [];
      for (var i = 0; i < 26; i++) {
        var angle = i * 360 / 26;
        var rad = angle * Math.PI / 180;
        var glyph = document.createElement("span");
        glyph.className = "glyph";
        glyph.textContent = LETTERS[i];
        glyph.style.left = (50 + 41 * Math.sin(rad)) + "%";
        glyph.style.top = (50 - 41 * Math.cos(rad)) + "%";
        glyph.style.transform = "translate(-50%, -50%) rotate(" + angle + "deg)";
        ring.appendChild(glyph);
        glyphs.push(glyph);
      }
      var hub = document.createElement("div");
      hub.className = "rotor-hub";
      hub.innerHTML = '<div><div class="hub-letter">A</div>' +
        '<div class="hub-pos">position 0</div></div>';
      dial.appendChild(ring);
      dial.appendChild(hub);
      var caption = document.createElement("p");
      caption.className = "rotor-caption";
      caption.innerHTML = "<strong></strong><span></span>";
      caption.querySelector("strong").textContent = ROTOR_CAPTIONS[r][0];
      caption.querySelector("span").textContent = ROTOR_CAPTIONS[r][1];
      unit.appendChild(dial);
      unit.appendChild(caption);
      host.appendChild(unit);
      rotorUnits.push({ ring: ring, glyphs: glyphs, hub: hub });
    }
  }

  function renderRotors(animate) {
    var index = state.current;
    var pos = positions(index);
    var steps = [index, Math.floor(index / 26), Math.floor(index / 676)];

    rotorUnits.forEach(function (unit, r) {
      if (!animate) unit.ring.style.transition = "none";
      unit.ring.style.transform =
        "rotate(" + (-steps[r] * 360 / 26) + "deg)";
      unit.glyphs.forEach(function (glyph, i) {
        glyph.classList.toggle("is-current", i === pos[r]);
      });
      unit.hub.querySelector(".hub-letter").textContent = LETTERS[pos[r]];
      unit.hub.querySelector(".hub-pos").textContent = "position " + pos[r];
      if (!animate) {
        void unit.ring.offsetWidth; /* flush, then restore transition */
        unit.ring.style.transition = "";
      }
    });

    var epoch = state.rekeyInterval === 0
      ? 1
      : Math.floor(index / state.rekeyInterval) + 1;
    var letters = pos.map(function (p) { return LETTERS[p]; }).join(" · ");

    $("r-message").textContent = "Message " + index + " of " + (TOTAL - 1);
    $("r-epoch").textContent = "Epoch " + epoch +
      (state.rekeyInterval === 0 ? " (never rekeys)" : "");
    $("r-positions").textContent = letters +
      "  (" + pos.join(", ") + ")";
    $("r-label").textContent =
      "rotor/epoch-" + epoch + "/pos-" + pos.map(function (p) {
        return LETTERS[p];
      }).join("-");
    $("r-key").textContent =
      state.model === "static"
        ? "K — the same key as every other message"
        : state.model === "session"
          ? keyLabel("session", index, state.rekeyInterval) +
            " — shared by its whole session block"
          : "K" + index + " — fresh, used once, then deleted";
    $("r-prev").textContent = index === 0
      ? "— (chain starts from the initial secret)"
      : "Overwritten after deriving this key (deleted in the model)";

    var status = "Message " + index + ": rotors read " + letters +
      ". Rotor 0 stepped to " + LETTERS[pos[0]] +
      (index > 0 && index % 26 === 0
        ? " and carried rotor 1 forward, odometer-style."
        : ".");
    if (state.rekeyInterval > 0 && index > 0 && index % state.rekeyInterval === 0) {
      status += " A rekey boundary: epoch " + epoch +
        " begins with a fresh secret mixed in — this is where healing happens.";
    }
    if (index === state.compromise) {
      status += " This is the compromise point: state stolen here exposes the" +
        " window marked on the timeline below.";
    }
    $("readout-status").textContent = status;
  }

  /* ---------------- playback ---------------- */
  function setPlaying(on) {
    state.playing = on;
    var btn = $("btn-play");
    btn.setAttribute("aria-pressed", on ? "true" : "false");
    btn.textContent = on ? "❚❚ Pause" : "▶ Play";
    if (on) {
      state.playTimer = window.setInterval(function () {
        if (state.current >= TOTAL - 1) { setPlaying(false); return; }
        step(1);
        if (state.current >= TOTAL - 1) setPlaying(false);
      }, 650);
    } else if (state.playTimer !== null) {
      window.clearInterval(state.playTimer);
      state.playTimer = null;
    }
  }

  function step(n) {
    state.current = Math.min(TOTAL - 1, state.current + n);
    renderRotors(true);
    renderTimeline();
  }

  /* ---------------- receiver mini-simulation ---------------- */
  function logReceiver(kind, text) {
    $("rx-empty").hidden = true;
    var li = document.createElement("li");
    var tag = document.createElement("span");
    tag.className = "tag tag-" + kind;
    tag.textContent = kind === "accept" ? "✓ Accepted" :
      kind === "reject" ? "✕ Rejected" : "Receiver";
    li.appendChild(tag);
    li.appendChild(document.createTextNode(text));
    $("rx-log").appendChild(li);
  }

  function renderReceiver() {
    $("rx-accepted").textContent =
      receiver.accepted + (receiver.accepted === 1 ? " envelope" : " envelopes");
    $("rx-rejected").textContent =
      receiver.rejected + (receiver.rejected === 1 ? " envelope" : " envelopes");
    $("rx-next").textContent = "message " + receiver.next;
    var held = Array.from(receiver.stored).sort(function (a, b) { return a - b; });
    $("rx-skipped").textContent = held.length === 0
      ? "none"
      : held.length + (held.length === 1 ? " key" : " keys") +
        " held (for " + held.map(function (i) { return "message " + i; }).join(", ") + ")";
  }

  function deliver(index) {
    if (receiver.consumed.has(index) ||
        (index < receiver.next && !receiver.stored.has(index))) {
      receiver.rejected++;
      logReceiver("reject",
        "Replay of message " + index + ": that index was already consumed and its " +
        "key deleted, so the copy is refused. Next expected stays message " +
        receiver.next + ".");
    } else if (index > receiver.next && index - receiver.next > MAX_SKIP) {
      receiver.rejected++;
      logReceiver("reject",
        "Message " + index + " is " + (index - receiver.next) +
        " ahead of next expected message " + receiver.next +
        ", beyond the skip window MAX_SKIP = " + MAX_SKIP +
        ". The receiver fails closed and does not advance — a far-future index " +
        "cannot force it to derive and store unbounded keys.");
    } else if (receiver.stored.has(index)) {
      receiver.stored.delete(index);
      receiver.consumed.add(index);
      receiver.accepted++;
      logReceiver("accept",
        "Late delivery of message " + index +
        ": decrypted with its stored skipped key, which is now deleted. " +
        "Out-of-order delivery inside the window works.");
    } else if (index === receiver.next) {
      receiver.consumed.add(index);
      receiver.next++;
      receiver.accepted++;
      logReceiver("accept",
        "Message " + index + " arrived in order and was accepted. " +
        "Next expected is message " + receiver.next + ".");
    } else { /* ahead, within the skip window */
      var skipped = [];
      for (var i = receiver.next; i < index; i++) {
        receiver.stored.add(i);
        skipped.push(i);
      }
      receiver.consumed.add(index);
      receiver.next = index + 1;
      receiver.accepted++;
      logReceiver("accept",
        "Message " + index + " arrived out of order and was accepted. The receiver " +
        "derived and stored skipped keys for " +
        skipped.map(function (s) { return "message " + s; }).join(" and ") +
        " so they can still arrive late; next expected is message " +
        receiver.next + ".");
    }
    renderReceiver();
  }

  function deliverTampered() {
    receiver.rejected++;
    logReceiver("reject",
      "Tampered envelope: authentication failed, so it was refused and its message " +
      "key was not consumed. A genuine copy of message " + receiver.next +
      " can still be accepted afterwards.");
    renderReceiver();
  }

  /* ---------------- wiring ---------------- */
  function setCompromise(v) {
    state.compromise = clampCompromise(v);
    $("compromise-range").value = String(state.compromise);
    $("compromise-number").value = String(state.compromise);
    $("compromise-out").textContent = String(state.compromise);
    renderAll();
  }

  function renderAll() {
    renderCounters();
    renderTimeline();
    renderComparison();
    renderRotors(true);
  }

  function updateMotionNote() {
    $("motion-note").textContent = reducedMotion.matches
      ? "Reduced motion is on (prefers-reduced-motion): rotor animation is disabled " +
        "and nothing moves on its own. Step one message at a time with the buttons above."
      : "Playback steps one message at a time and can be paused; " +
        "prefers-reduced-motion disables the rotor animation.";
  }

  function init() {
    buildRotors();
    buildTimeline();

    document.querySelectorAll('input[name="model"]').forEach(function (radio) {
      radio.addEventListener("change", function () {
        if (radio.checked) { state.model = radio.value; renderAll(); }
      });
    });
    $("compromise-range").addEventListener("input", function (e) {
      setCompromise(e.target.value);
    });
    $("compromise-number").addEventListener("change", function (e) {
      setCompromise(e.target.value);
    });
    $("rekey-select").addEventListener("change", function (e) {
      state.rekeyInterval = Number(e.target.value);
      renderAll();
    });

    $("btn-step").addEventListener("click", function () { setPlaying(false); step(1); });
    $("btn-step26").addEventListener("click", function () { setPlaying(false); step(26); });
    $("btn-play").addEventListener("click", function () {
      if (!state.playing && state.current >= TOTAL - 1) {
        state.current = 0;
        renderRotors(false);
        renderTimeline();
      }
      setPlaying(!state.playing);
    });
    $("btn-reset-play").addEventListener("click", function () {
      setPlaying(false);
      state.current = 0;
      renderRotors(false);
      renderTimeline();
    });

    document.querySelectorAll("[data-deliver]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        deliver(Number(btn.getAttribute("data-deliver")));
      });
    });
    $("btn-tamper").addEventListener("click", deliverTampered);
    $("btn-reset-receiver").addEventListener("click", function () {
      receiver = freshReceiver();
      $("rx-log").innerHTML = "";
      logReceiver("info",
        "Receiver reset: expecting message 10, skipped-key store empty, " +
        "nothing consumed yet.");
      renderReceiver();
    });

    if (typeof reducedMotion.addEventListener === "function") {
      reducedMotion.addEventListener("change", function () {
        if (reducedMotion.matches) setPlaying(false);
        updateMotionNote();
      });
    }

    updateMotionNote();
    renderReceiver();
    renderAll();

    /* Loading state clears only after the first full render. */
    window.requestAnimationFrame(function () {
      $("loading").hidden = true;
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
