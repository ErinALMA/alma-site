/* Opens a locked copy of the Alma IVF site in the visitor's browser. tools/lock.mjs puts this file into
   publish-locked/ as lock.js. It holds no secret: it asks for the password, rebuilds the key from it, and uses
   the key to open the sealed page and its photographs. A wrong password opens nothing. The key is remembered on
   the device, so the other pages open without asking again. */
(function () {
  "use strict";
  var root = document.documentElement, STORE = "alma-lock-key";
  var form = document.getElementById("gate-form"), input = document.getElementById("gate-input"), error = document.getElementById("gate-error");
  var button = form ? form.querySelector("button") : null;
  function fromHex(s) { var a = new Uint8Array(s.length / 2); for (var i = 0; i < a.length; i++) a[i] = parseInt(s.substr(i * 2, 2), 16); return a; }
  function fromBase64(s) { var bin = atob(s), a = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; }
  function toBase64(a) { var s = ""; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); }
  var salt = fromHex(root.getAttribute("data-salt") || ""), rounds = +root.getAttribute("data-rounds") || 600000;
  function sealedPage() { return fromBase64(document.getElementById("lock-payload").textContent.trim()); }
  function open(key, bytes) { return crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, key, bytes.subarray(12)); }
  function keyFromPassword(password) {
    return crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]).then(function (base) {
      return crypto.subtle.deriveKey({ name: "PBKDF2", salt: salt, iterations: rounds, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
    });
  }
  function keyFromStore() {
    var saved = null; try { saved = localStorage.getItem(STORE); } catch (e) {}
    if (!saved) return Promise.reject(new Error("no key"));
    return crypto.subtle.importKey("raw", fromBase64(saved), "AES-GCM", true, ["decrypt"]);
  }
  function remember(key) { crypto.subtle.exportKey("raw", key).then(function (raw) { try { localStorage.setItem(STORE, toBase64(new Uint8Array(raw))); } catch (e) {} }); }
  function forget() { try { localStorage.removeItem(STORE); } catch (e) {} root.classList.remove("has-key"); }
  function run(code) { var s = document.createElement("script"); s.textContent = code; document.body.appendChild(s); }

  function show(key, plain) {
    var page = JSON.parse(new TextDecoder().decode(plain));
    document.title = page.title;
    if (page.description) { var m = document.createElement("meta"); m.name = "description"; m.content = page.description; document.head.appendChild(m); }
    run(page.settings);                       // before anything else, as on the working site
    document.body.className = page.bodyClass;
    document.body.innerHTML = page.html;
    root.classList.remove("locked"); root.classList.remove("has-key");
    run(page.boot);
    // photographs: fetch each sealed file, open it, and hand it to its picture
    var pictures = Array.prototype.slice.call(document.querySelectorAll("img[data-lock]"));
    var done = pictures.map(function (img) {
      return fetch("d/" + img.getAttribute("data-lock")).then(function (r) { if (!r.ok) throw new Error("not found"); return r.arrayBuffer(); })
        .then(function (buf) { return open(key, new Uint8Array(buf)); })
        .then(function (bytes) { return new Promise(function (resolve) { img.onload = img.onerror = resolve; img.src = URL.createObjectURL(new Blob([bytes], { type: img.getAttribute("data-type") })); }); })
        .catch(function () {});
    });
    run(page.script);
    if (window.location.hash) { var target = document.getElementById(window.location.hash.slice(1)); if (target) target.scrollIntoView(); }
    Promise.all(done).then(function () { root.setAttribute("data-ready", "1"); });
  }

  // a visitor who already entered the password on this device goes straight in
  keyFromStore().then(function (key) { return open(key, sealedPage()).then(function (plain) { show(key, plain); }); })
    .catch(function () { forget(); if (input) input.focus(); });

  if (form) form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    if (button) { button.disabled = true; }
    error.hidden = true;
    var key;
    keyFromPassword(input.value).then(function (k) { key = k; return open(k, sealedPage()); })
      .then(function (plain) { remember(key); window.scrollTo(0, 0); show(key, plain); })
      .catch(function () { if (button) button.disabled = false; error.hidden = false; input.select(); });
  });
})();
