//! Static CSS, Trusted-Types-safe progressive-enhancement JS, and optional `veil-core` WASM binary served at `/static/{asset}` (`docs/HUB.md` §13.39).

use axum::{
    extract::Path,
    http::header,
    response::{IntoResponse, Response},
};

use crate::error::{Error, Result};

pub const APP_CSS: &str = r#":root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #14171f;
  --muted: #5a6270;
  --border: #d8dee9;
  --surface: #f6f8fa;
  --accent: #1d4ed8;
  --badge-bg: #eef2ff;
  --badge-fg: #1e3a8a;
  --seal-bg: #fef3c7;
  --seal-fg: #92400e;
  --add-bg: #dcfce7;
  --add-fg: #14532d;
  --del-bg: #fee2e2;
  --del-fg: #7f1d1d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --fg: #e6edf3;
    --muted: #8b949e;
    --border: #30363d;
    --surface: #161b22;
    --accent: #58a6ff;
    --badge-bg: #1f2937;
    --badge-fg: #93c5fd;
    --seal-bg: #3b2a10;
    --seal-fg: #fcd34d;
    --add-bg: #122d1f;
    --add-fg: #86efac;
    --del-bg: #36181c;
    --del-fg: #fca5a5;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--fg);
  line-height: 1.5;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar {
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  padding: 0.65rem 1.25rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}
.brand { font-weight: 700; font-size: 1.05rem; color: var(--fg); }
.nav-tabs { display: flex; gap: 0.9rem; flex-wrap: wrap; align-items: center; }
.nav-tabs a.active { font-weight: 700; border-bottom: 2px solid var(--accent); }
.container { max-width: 1120px; margin: 1.25rem auto; padding: 0 1.25rem 3rem; }
.card {
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  margin-bottom: 1rem;
  overflow: hidden;
}
.card-header {
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  padding: 0.6rem 0.9rem;
  font-weight: 600;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
}
.card-body { padding: 0.9rem; }
.badge {
  display: inline-block;
  padding: 0.1rem 0.45rem;
  border-radius: 4px;
  font-size: 0.78rem;
  font-weight: 600;
  background: var(--badge-bg);
  color: var(--badge-fg);
}
.badge-sealed { background: var(--seal-bg); color: var(--seal-fg); }
.muted { color: var(--muted); font-size: 0.9rem; }
.mono, code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.86rem;
}
table.listing, table.code-table {
  width: 100%;
  border-collapse: collapse;
}
table.listing th, table.listing td {
  text-align: left;
  padding: 0.45rem 0.75rem;
  border-bottom: 1px solid var(--border);
}
table.code-table td {
  padding: 0.08rem 0.6rem;
  vertical-align: top;
  white-space: pre-wrap;
  word-break: break-word;
}
td.ln {
  width: 1%;
  white-space: nowrap;
  text-align: right;
  color: var(--muted);
  user-select: none;
  border-right: 1px solid var(--border);
}
tr.diff-add td { background: var(--add-bg); color: var(--add-fg); }
tr.diff-del td { background: var(--del-bg); color: var(--del-fg); }
.pager {
  display: flex;
  gap: 0.75rem;
  align-items: center;
  margin: 0.85rem 0;
}
.btn, button {
  padding: 0.38rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: 5px;
  background: var(--surface);
  color: var(--fg);
  cursor: pointer;
  font-size: 0.88rem;
}
input[type="text"], input[type="search"], textarea, select {
  padding: 0.4rem 0.6rem;
  border: 1px solid var(--border);
  border-radius: 5px;
  background: var(--bg);
  color: var(--fg);
  font-size: 0.9rem;
}
.form-row { display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center; margin: 0.5rem 0; }
textarea { width: 100%; min-height: 4.5rem; }
"#;

// Inline these helpers into each independent closure. The project controller
// loads before app.js, and each worker keeps its own imports and network policy.
macro_rules! browser_device_js {
    () => { r#"
  function b64urlDecode(s) {
    var pad = s.replace(/-/g, '+').replace(/_/g, '/');
    while (pad.length % 4) pad += '=';
    var bin = atob(pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64urlEncode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function deviceStore(mode, operation) {
    return new Promise(function (resolve, reject) {
      if (!window.indexedDB) return reject(new Error('IndexedDB unavailable'));
      var req = indexedDB.open('veil_web_devices', 1);
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains('devices')) {
          db.createObjectStore('devices', { keyPath: 'credential_id' });
        }
      };
      req.onerror = function () { reject(new Error('Cannot open browser device store')); };
      req.onsuccess = function () {
        var db = req.result;
        try {
          var tx = db.transaction('devices', mode);
          var request = operation(tx.objectStore('devices'));
          tx.oncomplete = function () { resolve(request.result); };
          tx.onabort = function () { reject(new Error('Browser device transaction failed')); };
        } catch (err) {
          reject(err);
        } finally {
          db.close();
        }
      };
    });
  }
"# };
}
pub(super) use browser_device_js;

macro_rules! worker_memory_js {
    () => { r#"
    var memory = null;
    var imports = {
      env: {
        veil_now_ms: function () { return Date.now(); },
        veil_random_fill: function (ptr, len) {
          for (var off = 0; off < len; off += 65536) {
            var n = Math.min(65536, len - off);
            crypto.getRandomValues(new Uint8Array(memory.buffer, ptr + off, n));
          }
          return 0;
        }
      }
    };
    var alloc, free;
    function putBytes(bytes) {
      if (!bytes.length) return [0, 0];
      var ptr = alloc(bytes.length);
      new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
      return [ptr, bytes.length];
    }

    function putStr(s) {
      return putBytes(new TextEncoder().encode(s || ''));
    }

    function zeroAndFree(pair) {
      if (pair[1] > 0) {
        new Uint8Array(memory.buffer, pair[0], pair[1]).fill(0);
        free(pair[0], pair[1]);
      }
    }

"# };
}
pub(super) use worker_memory_js;

/// Strict-CSP & Trusted-Types-compliant client script:
pub const APP_JS: &str = concat!(r#"'use strict';
(function () {
  var ttPolicy = null;
  if (window.trustedTypes && window.trustedTypes.createPolicy) {
    try {
      ttPolicy = window.trustedTypes.createPolicy('veil', {
        createHTML: function () { throw new TypeError('HTML sinks disabled'); },
        createScript: function () { throw new TypeError('eval disabled'); },
        createScriptURL: function (u) {
          if (u === '/static/app.js' || u === '/static/enroll-worker.js') return u;
          if (/^\/p\/[a-z0-9._-]+\/web\/secret(s|-worker)\.js$/.test(u)) return u;
          throw new TypeError('Blocked script URL');
        }
      });
    } catch (_) {}
  }
  window.__veilTrustedScriptURL = function (u) {
    return ttPolicy ? ttPolicy.createScriptURL(u) : u;
  };

  var navForm = document.getElementById('veil-goto-project');
  if (navForm) {
    navForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var inp = document.getElementById('veil-project-input');
      var name = inp ? inp.value.trim() : '';
      if (name) {
        window.location.assign('/p/' + encodeURIComponent(name));
      }
    });
  }

  // "Sign out" leaves the sealed key in place. Only a confirmed device
  // removal deletes it, and navigation waits for the IndexedDB commit.
  var removeForms = document.querySelectorAll('form.veil-remove-browser');
  for (var ri = 0; ri < removeForms.length; ri++) {
    removeForms[ri].addEventListener('submit', async function (ev) {
      var form = ev.currentTarget;
      var cred = form.getAttribute('data-credential');
      if (!cred || !window.indexedDB || !window.fetch || !window.URLSearchParams || !window.FormData) return;
      var fields = new URLSearchParams(new FormData(form));
      ev.preventDefault();
      var button = form.querySelector('button');
      if (button.disabled) return;
      button.disabled = true;
      var result;
      try {
        var response = await fetch(form.action, {
          method: 'POST', headers: { 'accept': 'application/json' }, body: fields, redirect: 'error'
        });
        result = await response.json();
        if (!response.ok || result.removed !== fields.get('fingerprint')) throw new Error();
      } catch (_) {
        button.disabled = false;
        window.alert('Removal could not be confirmed. Reload your devices and try again.');
        return;
      }
      try {
        await deviceStore('readwrite', function (store) { return store.delete(cred); });
      } catch (_) {
        window.alert('Browser removed. Clear site data to erase the local encrypted key.');
      }
      window.location.assign(result.signed_out ? '/login' : '/devices');
    });
  }
"#, browser_device_js!(), r#"
  function saveSealedDevice(rec) {
    return deviceStore('readwrite', function (store) { return store.put(rec); });
  }

  function postJson(path, body) {
    return fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'accept': 'application/json' },
      body: JSON.stringify(body)
    });
  }

  function sealBrowserDeviceInWorker(person, credId, prfBytes) {
    return new Promise(function (resolve, reject) {
      var copy = prfBytes.slice();
      var w = new Worker(window.__veilTrustedScriptURL('/static/enroll-worker.js'));
      w.onmessage = function (ev) {
        w.terminate();
        if (ev.data && ev.data.ok) resolve(ev.data.bundle);
        else reject(new Error((ev.data && ev.data.error) || 'Worker key generation failed'));
      };
      w.onerror = function () {
        w.terminate();
        reject(new Error('Enrollment Worker failed'));
      };
      w.postMessage({ person: person, credential_id: credId, prf_output: copy.buffer }, [copy.buffer]);
    });
  }

  var enrollForm = document.getElementById('veil-passkey-enroll-form');
  if (enrollForm) {
    enrollForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var statusEl = document.getElementById('veil-login-status');
      var codeInput = document.getElementById('veil-enroll-code');
      var code = codeInput ? codeInput.value.trim() : '';
      if (!code) return;
      if (!window.PublicKeyCredential || !navigator.credentials) {
        if (statusEl) statusEl.textContent = 'WebAuthn passkeys are not supported in this browser.';
        return;
      }
      if (statusEl) statusEl.textContent = 'Starting passkey registration…';
      var beginData = null;
      postJson('/web/passkey/register/begin', { code: code }).then(function (r) {
        return r.json().then(function (j) {
          if (!r.ok) throw new Error(j.message || 'Enrollment code rejected');
          beginData = j;
          var saltBytes = b64urlDecode(j.prf_salt);
          return navigator.credentials.create({
            publicKey: {
              challenge: b64urlDecode(j.challenge),
              rp: { name: 'Veil Hub', id: j.rp_id },
              user: {
                id: b64urlDecode(j.user_id),
                name: j.person,
                displayName: j.person
              },
              pubKeyCredParams: [
                { type: 'public-key', alg: -7 },
                { type: 'public-key', alg: -8 }
              ],
              authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
              attestation: 'none',
              extensions: { prf: { eval: { first: saltBytes } } }
            }
          });
        });
      }).then(function (cred) {
        var credId = b64urlEncode(new Uint8Array(cred.rawId));
        var resp = cred.response;
        var ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
        var first = ext && ext.prf && ext.prf.results && ext.prf.results.first;
        var prfPromise = first
          ? Promise.resolve(new Uint8Array(first))
          : (ext && ext.prf && ext.prf.enabled
              ? navigator.credentials.get({
                  publicKey: {
                    challenge: crypto.getRandomValues(new Uint8Array(32)),
                    rpId: beginData.rp_id,
                    allowCredentials: [{ type: 'public-key', id: new Uint8Array(cred.rawId) }],
                    userVerification: 'required',
                    extensions: { prf: { eval: { first: b64urlDecode(beginData.prf_salt) } } }
                  }
                }).then(function (a) {
                  var e2 = a.getClientExtensionResults ? a.getClientExtensionResults() : {};
                  var f2 = e2 && e2.prf && e2.prf.results && e2.prf.results.first;
                  return f2 ? new Uint8Array(f2) : null;
                })
              : Promise.resolve(null));

        return prfPromise.then(function (prfOut) {
          if (!prfOut) {
            return {
              credId: credId,
              resp: resp,
              prfSupported: false,
              publicIdentity: null
            };
          }
          return sealBrowserDeviceInWorker(beginData.person, credId, prfOut).then(function (bundle) {
            prfOut.fill(0);
            return saveSealedDevice({
              credential_id: credId,
              person: beginData.person,
              fingerprint: bundle.fingerprint,
              prf_salt: beginData.prf_salt,
              sealed_identity_hex: bundle.sealed_identity_hex
            }).then(function () {
              return {
                credId: credId,
                resp: resp,
                prfSupported: true,
                publicIdentity: bundle.public_identity
              };
            });
          });
        });
      }).then(function (step) {
        return postJson('/web/passkey/register/finish', {
          code: code,
          credential_id: step.credId,
          client_data_json: b64urlEncode(new Uint8Array(step.resp.clientDataJSON)),
          attestation_object: b64urlEncode(new Uint8Array(step.resp.attestationObject)),
          prf_supported: step.prfSupported,
          prf_salt: beginData.prf_salt,
          public_identity: step.publicIdentity
        });
      }).then(function (r) {
        return r.json().then(function (j) {
          if (!r.ok) throw new Error(j.message || 'Passkey registration failed');
          if (statusEl) statusEl.textContent = j.message || 'Passkey enrolled.';
          if (j.prf_supported) {
            // "Your devices" keeps showing the fingerprint to confirm.
            window.setTimeout(function () { window.location.assign('/devices'); }, 1500);
          }
        });
      }).catch(function (err) {
        if (statusEl) statusEl.textContent = String(err.message || err);
      });
    });
  }

  var loginForm = document.getElementById('veil-passkey-login-form');
  if (loginForm) {
    var personEl = document.getElementById('veil-passkey-person');
    var older = document.getElementById('veil-older-passkeys');
    var nextCredential = null;
    var loginPending = false;
    if (personEl && older) personEl.addEventListener('input', function () {
      nextCredential = null;
      older.hidden = true;
    });
    loginForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var statusEl = document.getElementById('veil-login-status');
      if (loginPending) return;
      var person = personEl ? personEl.value.trim() : '';
      if (!window.PublicKeyCredential || !navigator.credentials) {
        if (statusEl) statusEl.textContent = 'WebAuthn passkeys are not supported in this browser.';
        return;
      }
      var request = person ? { person: person } : {};
      if (older && ev.submitter === older && nextCredential) request.before_credential = nextCredential;
      if (older) older.hidden = true;
      loginPending = true;
      postJson('/web/passkey/login/begin', request).then(function (r) {
        return r.json().then(function (j) {
          if (!r.ok) throw new Error(j.message || 'Cannot start passkey sign-in');
          var allow = (j.allow_credentials || []).map(function (c) {
            return { type: 'public-key', id: b64urlDecode(c.id) };
          });
          if (person && !allow.length) throw new Error('Cannot start passkey sign-in');
          if (older && personEl && personEl.value.trim() === person) {
            nextCredential = j.next;
            older.hidden = !nextCredential;
          }
          return navigator.credentials.get({
            publicKey: {
              challenge: b64urlDecode(j.challenge),
              rpId: j.rp_id,
              allowCredentials: allow,
              userVerification: 'required'
            }
          });
        });
      }).then(function (assertion) {
        var resp = assertion.response;
        return postJson('/web/passkey/login/finish', {
          credential_id: b64urlEncode(new Uint8Array(assertion.rawId)),
          client_data_json: b64urlEncode(new Uint8Array(resp.clientDataJSON)),
          authenticator_data: b64urlEncode(new Uint8Array(resp.authenticatorData)),
          signature: b64urlEncode(new Uint8Array(resp.signature))
        });
      }).then(function (r) {
        return r.json().then(function (j) {
          if (!r.ok) throw new Error(j.message || 'Passkey sign-in refused');
          window.location.assign('/');
        });
      }).catch(function (err) {
        loginPending = false;
        if (statusEl) statusEl.textContent = String(err.message || err);
      });
    });
  }
})();
"#);

const ENROLL_WORKER_JS: &str = concat!(r#"'use strict';
(function () {
  var rawFetch = self.fetch.bind(self);
  self.fetch = function (url) {
    if (url !== '/static/veil_web.wasm') {
      return Promise.reject(new Error('Enrollment Worker only fetches /static/veil_web.wasm'));
    }
    return rawFetch(url, { method: 'GET', credentials: 'same-origin' });
  };

  self.onmessage = function (ev) {
    var msg = ev.data || {};
    var prfBytes = new Uint8Array(msg.prf_output || new ArrayBuffer(0));
"#, worker_memory_js!(), r#"
    self.fetch('/static/veil_web.wasm')
      .then(function (r) {
        if (!r.ok) throw new Error('WASM engine unavailable');
        return r.arrayBuffer();
      })
      .then(function (buf) { return WebAssembly.instantiate(buf, imports); })
      .then(function (inst) {
        memory = inst.instance.exports.memory;
        var ex = inst.instance.exports;
        alloc = ex.veil_web_alloc;
        free = ex.veil_web_free;
        var aPerson = putStr(msg.person || '');
        var aCred = putStr(msg.credential_id || '');
        var aPrf = putBytes(prfBytes);
        prfBytes.fill(0);
        var rc = ex.veil_web_seal_new_device(
          aPerson[0], aPerson[1],
          aCred[0], aCred[1],
          aPrf[0], aPrf[1]
        );
        var outPtr = ex.veil_web_out_ptr();
        var outLen = ex.veil_web_out_len();
        var outTxt = new TextDecoder().decode(new Uint8Array(memory.buffer, outPtr, outLen));
        zeroAndFree(aPerson);
        zeroAndFree(aCred);
        zeroAndFree(aPrf);
        if (rc !== 0) throw new Error(outTxt);
        self.postMessage({ ok: true, bundle: JSON.parse(outTxt) });
      })
      .catch(function (err) {
        prfBytes.fill(0);
        self.postMessage({ ok: false, error: String(err.message || err) });
      });
  };
})();
"#);

fn asset_response(mime: &'static str, body: impl IntoResponse) -> Response {
    ([(header::CONTENT_TYPE, mime)], body).into_response()
}

pub(super) async fn wasm_asset(override_path: Option<std::ffi::OsString>, file: &str, missing: &'static str) -> Result<Response> {
    let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let example = std::path::Path::new("wasm32-unknown-unknown/release/examples").join(file);
    let candidates = [
        override_path.map(std::path::PathBuf::from),
        Some(target.join("wasm-smoke").join(&example)),
        Some(target.join(example)),
    ];
    for path in candidates.into_iter().flatten() {
        if let Ok(bytes) = tokio::fs::read(path).await {
            return Ok(asset_response("application/wasm", bytes));
        }
    }
    Err(Error::not_found(missing))
}

pub async fn static_route(Path(asset): Path<String>) -> Result<Response> {
    const JS: &str = "text/javascript; charset=utf-8";
    let mut response = match asset.as_str() {
        "app.css" => asset_response("text/css; charset=utf-8", APP_CSS),
        "app.js" => asset_response(JS, APP_JS),
        "enroll-worker.js" => asset_response(JS, ENROLL_WORKER_JS),
        "veil_web.wasm" => wasm_asset(std::env::var_os("VEIL_WEB_WASM_PATH"), "web_wasm.wasm", "asset not found").await?,
        _ => return Err(Error::not_found("asset not found")),
    };
    response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("public, max-age=300"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wasm_override_and_absent_build_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worker.wasm");
        let name = "veil_missing_test_artifact.wasm";
        let missing = wasm_asset(Some(path.clone().into_os_string()), name, "missing").await;
        assert!(matches!(missing, Err(Error::Api { status: axum::http::StatusCode::NOT_FOUND, .. })));
        let bytes = b"\0asm\x01\0\0\0";
        std::fs::write(&path, bytes).unwrap();
        let asset = wasm_asset(Some(path.into_os_string()), name, "missing").await.unwrap();
        assert_eq!(asset.headers()[header::CONTENT_TYPE], "application/wasm");
        assert!(!asset.headers().contains_key(header::CACHE_CONTROL));
        let body = axum::body::to_bytes(asset.into_body(), bytes.len()).await.unwrap();
        assert_eq!(&body[..], bytes);
    }
}
