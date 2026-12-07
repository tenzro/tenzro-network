//! Browser-launch passkey ceremony endpoints.
//!
//! Serves the WebAuthn half of the CLI login flow (gcloud-style device
//! authorization): `tenzro passkey login` creates a pending session over
//! JSON-RPC, opens `/auth/passkey?session=<id>` in the user's browser, the
//! page below runs `navigator.credentials.create()` / `get()` against the
//! session's challenge and posts the ceremony outcome back, and the CLI
//! polls `tenzro_getPasskeySession` until the session is terminal.
//!
//! Endpoints on the public Web API (port 8080):
//!
//! - `GET  /auth/passkey` — HTML+JS ceremony page. Reads the session id
//!   from the `session` query parameter client-side. When the query
//!   parameter is present and well-formed, the server also renders an
//!   inline SVG QR code of the page's own URL so the user can hand the
//!   ceremony off to a phone (where the passkey usually lives). This is
//!   safe because the session is only claimed single-use at the
//!   completion POST — any number of devices may *view* the session;
//!   the first to complete wins and the page polls session state so the
//!   other devices learn the outcome.
//! - `GET  /auth/passkey/session/:id` — ceremony parameters for the page:
//!   kind and challenge.
//! - `GET  /auth/passkey/pq.js` — the key module the page derives and signs with.
//! - `POST /auth/passkey/session/:id/challenge` — the enrolment challenge the
//!   page's new keys sign.
//! - `POST /auth/passkey/session/:id/complete` — accepts the browser
//!   payload and drives `custody_rpc::complete_passkey_session`, which
//!   claims the session single-use and executes the underlying
//!   enrol handler. The payload carries the ML-DSA-65 and SLH-DSA public
//!   keys of the account and their signatures over the enrolment challenge;
//!   the passkey registers the credential that unlocks those keys and
//!   authorises nothing itself.
//!
//! The session id itself is the capability: 32 random bytes, 10-minute
//! TTL, single-use claim — the same trust model as an OAuth device code.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use serde_json::{Value, json};

use super::handlers::WebState;
use crate::rpc::JsonRpcError;

/// Map a JSON-RPC error from the passkey layer onto an HTTP response.
fn rpc_error_response(e: JsonRpcError) -> Response {
    let status = match e.code {
        -32404 => StatusCode::NOT_FOUND,
        -32602 => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": e.message, "code": e.code }))).into_response()
}

fn node_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "error": "node not attached to web server" })),
    )
        .into_response()
}

/// `GET /auth/passkey/session/:id` — ceremony parameters for the browser
/// page: the kind, the challenge (the page needs it to run the ceremony) and
/// the display name. Nothing else in `params` crosses to the browser.
pub async fn session_info(
    State(state): State<Arc<WebState>>,
    Path(session_id): Path<String>,
) -> Response {
    let Some(node) = state.node.as_ref() else {
        return node_unavailable();
    };
    let Some(store) = node.passkey_sessions() else {
        return node_unavailable();
    };
    let session = match store.get(&session_id) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return rpc_error_response(JsonRpcError {
                code: -32404,
                message: "Unknown or swept auth session".to_string(),
                data: None,
            });
        }
        Err(e) => return rpc_error_response(e),
    };

    let info = json!({
        "session_id": session.session_id,
        "kind": session.kind,
        "status": session.status,
        "challenge_b64": session.challenge_b64,
        "expires_at_ms": session.expires_at_ms,
        "display_name": session.params.get("display_name"),
        "label": session.params.get("label"),
    });

    (StatusCode::OK, Json(info)).into_response()
}

/// `POST /auth/passkey/session/:id/complete` — browser posts the ceremony
/// outcome. Claims the session (single-use) and runs the underlying
/// enroll handler; the result is persisted on the session row for
/// the CLI poller and also returned here so the page can render it.
pub async fn session_complete(
    State(state): State<Arc<WebState>>,
    Path(session_id): Path<String>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(node) = state.node.as_ref() else {
        return node_unavailable();
    };
    match crate::custody_rpc::complete_passkey_session(node, &session_id, payload).await {
        Ok(result) => (
            StatusCode::OK,
            Json(json!({ "status": "completed", "result": result })),
        )
            .into_response(),
        Err(e) => rpc_error_response(e),
    }
}

/// The browser's key module: derives the account keys from the passkey's PRF
/// output and signs the enrolment challenge. Built from
/// `web-src/passkey-pq` (`npm run build`).
const PASSKEY_PQ_JS: &str = include_str!("../../res/web/passkey_pq.js");

/// `GET /auth/passkey/pq.js`.
pub async fn pq_script() -> Response {
    (
        StatusCode::OK,
        [
            ("content-type", "text/javascript; charset=utf-8"),
            ("cache-control", "no-cache"),
        ],
        PASSKEY_PQ_JS,
    )
        .into_response()
}

/// `POST /auth/passkey/session/:id/challenge` — the digest the page's new
/// account keys must sign to be enrolled. Only a pending session may ask, and
/// only for the `enroll_key` operation over the key and credential it names.
pub async fn session_challenge(
    State(state): State<Arc<WebState>>,
    Path(session_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(node) = state.node.as_ref() else {
        return node_unavailable();
    };
    let Some(store) = node.passkey_sessions() else {
        return node_unavailable();
    };
    match store.get(&session_id) {
        Ok(Some(s)) if s.status == crate::custody_rpc::AuthSessionStatus::Pending => {}
        Ok(Some(_)) => {
            return rpc_error_response(JsonRpcError {
                code: -32602,
                message: "auth session is not pending".to_string(),
                data: None,
            });
        }
        Ok(None) => {
            return rpc_error_response(JsonRpcError {
                code: -32404,
                message: "Unknown or swept auth session".to_string(),
                data: None,
            });
        }
        Err(e) => return rpc_error_response(e),
    }
    let field = |key: &str| body.get(key).and_then(Value::as_str).map(str::to_string);
    let (Some(account), Some(credential)) =
        (field("account_public_key_hex"), field("credential_id_hex"))
    else {
        return rpc_error_response(JsonRpcError {
            code: -32602,
            message: "account_public_key_hex and credential_id_hex are required".to_string(),
            data: None,
        });
    };
    let params = json!({
        "account_address": account,
        "operation": "enroll_key",
        "target_hex": credential,
    });
    match crate::custody_rpc::handle_create_custody_challenge(node, Some(params)).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(e) => rpc_error_response(e),
    }
}

/// `GET /auth/passkey` — the ceremony page. Session-specific ceremony
/// data is fetched client-side from the session-info endpoint using the
/// `session` query parameter; the server-side templating is the
/// device-handoff QR code (rendered when a well-formed session id is
/// present so the user can continue the ceremony on a phone) and the
/// WebAuthn RP ID.
///
/// The RP ID is injected server-side rather than derived in the page,
/// because no client-side heuristic gets it right: "last two labels" is
/// correct for `example.org` and wrong for `nodes.example.org`. It must
/// also match what the server verifies against
/// (`WebAuthnRelyingParty::RegistrableDomain`), and a credential minted
/// under the wrong RP ID is unusable rather than merely misconfigured.
/// Falls back to `location.hostname` (the browser default) when the node
/// has no registrable-domain RP ID configured.
pub async fn passkey_page(
    headers: HeaderMap,
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Html<String> {
    let rp_id_block = {
        let configured = state
            .node
            .as_ref()
            .and_then(|node| node.login_relying_party())
            .and_then(|rp| match rp {
                tenzro_crypto::webauthn::WebAuthnRelyingParty::RegistrableDomain {
                    rp_id, ..
                } => Some(rp_id.clone()),
                // An exact-origin policy pins one host, which is what
                // `location.hostname` already yields — no override needed.
                tenzro_crypto::webauthn::WebAuthnRelyingParty::Origin(_) => None,
            });
        match configured {
            Some(rp_id) => format!(
                "<script>window.__TENZRO_RP_ID = {};</script>",
                serde_json::Value::String(rp_id)
            ),
            None => String::new(),
        }
    };

    let qr_block = query
        .get("session")
        .filter(|sid| sid.len() == 64 && sid.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|sid| {
            let url = format!(
                "{}/auth/passkey?session={}",
                super::oauth::derive_base_url(&headers)?,
                sid
            );
            qrcode::QrCode::new(url.as_bytes()).ok()
        })
        .map(|code| {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(168, 168)
                .quiet_zone(true)
                // `currentColor` for the modules and `transparent` for the
                // quiet zone lets one server-rendered SVG stay scannable in
                // both themes. The previous fixed pair was a light-on-dark
                // inversion that vanished against a light background — and an
                // unscannable QR silently breaks the phone hand-off, which is
                // the only path a user without a local authenticator has.
                .dark_color(qrcode::render::svg::Color("currentColor"))
                .light_color(qrcode::render::svg::Color("transparent"))
                .build();
            format!(
                "<div id=\"qr\">{}<p>Or scan with your phone to continue there.</p></div>",
                svg
            )
        })
        .unwrap_or_default();
    Html(
        PASSKEY_PAGE_HTML
            .replace("<!--QR-->", &qr_block)
            .replace("<!--RPID-->", &rp_id_block),
    )
}

const PASSKEY_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tenzro Passkey</title>
<style>
  /* Tenzro design language.
     Monochrome with one indigo accent; 0px radius throughout is a deliberate
     brand choice, not an oversight. Fonts degrade to the system stack rather
     than fetching Geist — this page is served by a node that may have no
     outbound network, and a blocked font request must not delay a security
     ceremony. */
  :root {
    color-scheme: light dark;
    --bg: #ffffff;
    --fg: #0a0c12;
    --muted: #f2f3f5;
    --muted-fg: #5b6070;
    --border: #e3e5ea;
    --accent: #6b79aa;
    --ok: #2f7d55;
    --err: #b4331f;
    --radius: 0px;
    --font-sans: "Geist", ui-sans-serif, system-ui, -apple-system, sans-serif;
    --font-mono: "Geist Mono", ui-monospace, SFMono-Regular, monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #000000;
      --fg: #ffffff;
      --muted: #14171f;
      --muted-fg: #8a8f9e;
      --border: #1c2030;
      --ok: #4ade80;
      --err: #f87171;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center;
    justify-content: center; padding: 1.5rem;
    background: var(--bg); color: var(--fg);
    font-family: var(--font-sans);
    -webkit-font-smoothing: antialiased;
  }
  .card {
    max-width: 26rem; width: 100%; padding: 2rem; border-radius: var(--radius);
    border: 1px solid var(--border); background: var(--bg);
  }
  .eyebrow {
    font-family: var(--font-mono); font-size: 0.6875rem; font-weight: 500;
    text-transform: uppercase; letter-spacing: 0.18em; color: var(--muted-fg);
    margin: 0 0 0.75rem;
  }
  h1 {
    font-size: 1.25rem; margin: 0 0 0.5rem; font-weight: 500;
    letter-spacing: -0.02em;
  }
  p { font-size: 0.9rem; line-height: 1.5; color: var(--muted-fg); margin: 0.5rem 0; }
  code {
    font-family: var(--font-mono); font-size: 0.8rem;
    color: var(--fg); word-break: break-all;
  }
  button {
    margin-top: 1.25rem; width: 100%; padding: 0.7rem 1rem;
    border-radius: var(--radius);
    border: 1px solid var(--fg); background: var(--fg); color: var(--bg);
    font-family: var(--font-sans); font-size: 0.9rem; font-weight: 500;
    cursor: pointer;
  }
  button:hover:not(:disabled) { opacity: 0.9; }
  button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  button:disabled { opacity: 0.4; cursor: default; }
  .ok { color: var(--ok); }
  .err { color: var(--err); }
  #qr { margin-top: 1.5rem; text-align: center; }
  #qr svg {
    border-radius: var(--radius); border: 1px solid var(--border);
    background: var(--bg); max-width: 100%; height: auto;
  }
  #qr p { font-size: 0.8rem; }
</style>
</head>
<body>
<div class="card">
  <p class="eyebrow">Tenzro</p>
  <h1 id="title">Passkey</h1>
  <p id="msg">Loading session&hellip;</p>
  <p id="detail"></p>
  <button id="go" hidden></button>
  <!--QR-->
</div>
<!--RPID-->
<script src="/auth/passkey/pq.js"></script>
<script>
(() => {
  const $ = (id) => document.getElementById(id);
  const msg = (t, cls) => { const el = $('msg'); el.textContent = t; el.className = cls || ''; };
  const detail = (t) => { $('detail').innerHTML = t; };

  const b64urlToBytes = (s) => {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64 + '='.repeat((4 - b64.length % 4) % 4);
    return Uint8Array.from(atob(pad), (c) => c.charCodeAt(0));
  };
  const hexToBytes = (h) => {
    const s = h.replace(/^0x/, '');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  };
  const bytesToHex = (buf) =>
    Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

  // The RP ID scopes the credential. Injected by the server when the node
  // uses a registrable-domain policy, so a passkey created while onboarding
  // one node authenticates at every other node under the same domain; when
  // absent, omitting rp.id/rpId lets the browser default to this exact
  // host, which is the correct behaviour for an origin-pinned node.
  const RP_ID = window.__TENZRO_RP_ID || null;

  const sessionId = new URLSearchParams(location.search).get('session');
  if (!sessionId) { msg('Missing session parameter in the URL.', 'err'); return; }
  if (!window.PublicKeyCredential) {
    msg('This browser does not support WebAuthn passkeys.', 'err'); return;
  }

  const infoUrl = `/auth/passkey/session/${encodeURIComponent(sessionId)}`;

  const run = async (info) => {
    const Pq = window.TenzroPq;
    if (!Pq) throw new Error('the key module did not load; reload the page');
    const challenge = b64urlToBytes(info.challenge_b64);
    if (info.kind !== 'enroll') throw new Error(`unsupported session kind ${info.kind}`);
    const name = info.display_name || 'Tenzro account';
    const label = Pq.ACCOUNT_KEY_LABEL;
    const prfSalt = Pq.prfSalt(label);
    const opts = {
      challenge,
      rp: RP_ID ? { name: 'Tenzro', id: RP_ID } : { name: 'Tenzro' },
      user: {
        id: hexToBytes(info.session_id).slice(0, 16),
        name,
        displayName: name,
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: { eval: { first: prfSalt } } },
      timeout: 120000,
    };
    const cred = await navigator.credentials.create({ publicKey: opts });
    // The passkey only unlocks the account keys: its PRF output is the secret
    // they derive from. Some authenticators answer the PRF at creation, the
    // rest at the first assertion.
    let prf = (cred.getClientExtensionResults().prf || {}).results;
    if (!prf || !prf.first) {
      msg('Unlock the passkey once more to derive your account keys…');
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          ...(RP_ID ? { rpId: RP_ID } : {}),
          allowCredentials: [{ type: 'public-key', id: cred.rawId }],
          userVerification: 'required',
          extensions: { prf: { eval: { first: prfSalt } } },
          timeout: 120000,
        },
      });
      prf = (assertion.getClientExtensionResults().prf || {}).results;
    }
    if (!prf || !prf.first) {
      throw new Error('This passkey cannot unlock Tenzro keys: it has no PRF support. Use another passkey or device.');
    }
    const keys = Pq.deriveAccountKeys(new Uint8Array(prf.first), label);
    const credentialIdHex = bytesToHex(cred.rawId);
    const accountKeyHex = Pq.toHex(keys.mlDsaPublicKey);
    // Proof that this page holds both keys: the node issues a challenge for
    // them and both sign it.
    const ch = await fetch(`${infoUrl}/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        account_public_key_hex: accountKeyHex,
        credential_id_hex: credentialIdHex,
      }),
    });
    const chBody = await ch.json();
    if (!ch.ok) throw new Error(chBody.error || `challenge failed (${ch.status})`);
    const signature = Pq.signChallenge(keys, hexToBytes(chBody.challenge_hex));
    return {
      credential_id_hex: credentialIdHex,
      account_public_key_hex: accountKeyHex,
      slh_dsa_public_key_hex: Pq.toHex(keys.slhDsaPublicKey),
      authorization: {
        challenge_id: chBody.challenge_id,
        credential_id_hex: credentialIdHex,
        signature,
      },
      // The node reads the credential's AAGUID and backup flags from it.
      registration_authenticator_data_hex: bytesToHex(cred.response.getAuthenticatorData()),
    };
  };

  // Another device (a phone that scanned the QR) may complete the
  // ceremony first. Poll session state so this page can report the
  // outcome instead of failing a doomed local attempt.
  let localDone = false;
  let poller = null;
  const stopPolling = () => { if (poller) { clearInterval(poller); poller = null; } };
  const hideQr = () => { const q = $('qr'); if (q) q.hidden = true; };
  const startPolling = () => {
    poller = setInterval(async () => {
      try {
        const res = await fetch(infoUrl);
        if (!res.ok) return;
        const s = await res.json();
        if (localDone || s.status === 'pending' || s.status === 'in_flight') return;
        stopPolling();
        hideQr();
        $('go').hidden = true;
        if (s.status === 'completed') {
          msg('Completed on another device. You can return to your terminal.', 'ok');
        } else {
          msg(`Session ${s.status} — start a new one from the CLI.`, 'err');
        }
      } catch (_) { /* transient network error — keep polling */ }
    }, 2500);
  };

  const start = async () => {
    const res = await fetch(infoUrl);
    const info = await res.json();
    if (!res.ok) throw new Error(info.error || `session lookup failed (${res.status})`);
    if (info.status !== 'pending') {
      hideQr();
      throw new Error(`session is ${info.status} — start a new one from the CLI`);
    }
    startPolling();

    const verbs = {
      enroll: 'Create a passkey to open your new Tenzro account.',
    };
    msg(verbs[info.kind] || 'Ready.');
    const go = $('go');
    go.hidden = false;
    go.textContent = 'Create passkey';
    go.onclick = async () => {
      go.disabled = true;
      msg('Waiting for your authenticator…');
      try {
        const payload = await run(info);
        msg('Submitting to the node…');
        const done = await fetch(`${infoUrl}/complete`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const body = await done.json();
        if (!done.ok) throw new Error(body.error || `completion failed (${done.status})`);
        localDone = true;
        stopPolling();
        hideQr();
        msg('Done. You can return to your terminal.', 'ok');
        const acct = body.result && (body.result.account_address || body.result.accountAddress);
        if (acct) detail(`Account: <code>${acct}</code>`);
        go.hidden = true;
      } catch (e) {
        msg(e.message || String(e), 'err');
        go.disabled = false;
      }
    };
  };

  start().catch((e) => msg(e.message || String(e), 'err'));
})();
</script>
</body>
</html>
"#;
