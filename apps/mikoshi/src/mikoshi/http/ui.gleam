import gleam/http.{Get}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/option.{type Option, None, Some}
import gleam/string

pub const strict_csp =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"

/// Serves minimal strict-CSP HTML UIs (`/invite`, `/login`, `/consent`, `/portal`)
/// and external static assets (`/assets/mikoshi.css`, `/assets/mikoshi.js`).
/// Zero inline scripts, zero inline styles, `textContent`-only DOM updates.
pub fn try_handle(
  portal_client_id: String,
  portal_redirect_uri: String,
  mitama_audience: String,
  req: Request(String),
) -> Option(Response(String)) {
  case req.method, req.path {
    Get, "/invite" -> Some(html_response(200, invite_html()))
    Get, "/login" -> Some(html_response(200, login_html()))
    Get, "/consent" -> Some(html_response(200, consent_html()))
    Get, "/portal" ->
      Some(html_response(
        200,
        portal_html(portal_client_id, portal_redirect_uri, mitama_audience),
      ))
    Get, "/assets/mikoshi.css" ->
      Some(asset_response("text/css; charset=utf-8", stylesheet()))
    Get, "/assets/mikoshi.js" ->
      Some(asset_response("text/javascript; charset=utf-8", script_js()))
    _, _ -> None
  }
}

fn invite_html() -> String {
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>招待の確認 | mikoshi</title><link rel=\"stylesheet\" href=\"/assets/mikoshi.css\"><script src=\"/assets/mikoshi.js\" defer></script></head><body data-page=\"invite\"><main class=\"card\"><h1>招待の確認</h1><p id=\"status\">招待情報を確認しています…</p><div id=\"invite-details\" hidden><p id=\"invite-notice\"></p><p id=\"invite-email\" class=\"muted\"></p><button id=\"continue-invite-btn\" type=\"button\">次へ進む</button></div><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn login_html() -> String {
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ログイン | mikoshi</title><link rel=\"stylesheet\" href=\"/assets/mikoshi.css\"><script src=\"/assets/mikoshi.js\" defer></script></head><body data-page=\"login\"><main class=\"card\"><h1>ログイン</h1><div id=\"ceremony-banner\" class=\"notice\" hidden><strong id=\"ceremony-title\"></strong><p id=\"ceremony-email\" class=\"muted\"></p></div><button id=\"google-login-btn\" type=\"button\">Google でログイン</button><button id=\"cancel-login-btn\" type=\"button\" class=\"secondary\">キャンセルしてアプリに戻る</button><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn consent_html() -> String {
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>アクセスの許可 | mikoshi</title><link rel=\"stylesheet\" href=\"/assets/mikoshi.css\"><script src=\"/assets/mikoshi.js\" defer></script></head><body data-page=\"consent\"><main class=\"card\"><h1>アクセスの許可</h1><p id=\"status\">リクエストを読み込んでいます…</p><div id=\"consent-details\" hidden><p id=\"consent-client\"></p><ul id=\"consent-scopes\"></ul><div class=\"actions\"><button id=\"approve-btn\" type=\"button\">許可する</button><button id=\"deny-btn\" type=\"button\" class=\"secondary\">拒否する</button></div></div><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn portal_html(
  client_id: String,
  redirect_uri: String,
  audience: String,
) -> String {
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ポータル | mikoshi</title><link rel=\"stylesheet\" href=\"/assets/mikoshi.css\"><script src=\"/assets/mikoshi.js\" defer></script></head><body data-page=\"portal\" data-client-id=\""
  <> escape_attr(client_id)
  <> "\" data-redirect-uri=\""
  <> escape_attr(redirect_uri)
  <> "\" data-audience=\""
  <> escape_attr(audience)
  <> "\"><main class=\"card wide\"><h1>mikoshi ポータル</h1><div id=\"portal-guest\" hidden><p>アカウント情報・招待・組織の管理にはログインしてください。</p><button id=\"portal-login-btn\" type=\"button\">ログイン</button></div><div id=\"portal-app\" hidden><section id=\"pending-invite\" class=\"notice\" hidden><h2>未承諾の招待があります</h2><p id=\"pending-invite-text\"></p><div class=\"actions\"><button id=\"accept-invite-btn\" type=\"button\">現在のアカウントで承諾する</button><button id=\"switch-account-btn\" type=\"button\" class=\"secondary\">別のアカウントに切り替える</button></div></section><section><h2>アカウント</h2><p id=\"account-summary\"></p><ul id=\"membership-list\"></ul></section><section id=\"org-admin-section\" hidden><h2>管理中の組織</h2><div id=\"org-list\"></div></section><button id=\"portal-logout-btn\" type=\"button\" class=\"secondary\">ログアウト</button></div><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn stylesheet() -> String {
  "body{font-family:system-ui,-apple-system,sans-serif;background:#f5f7fa;color:#1b2430;margin:0;padding:24px;display:flex;justify-content:center}"
  <> ".card{background:#fff;border:1px solid #d9e0e8;border-radius:10px;padding:24px;width:100%;max-width:440px;box-shadow:0 2px 8px rgba(0,0,0,.04)}"
  <> ".card.wide{max-width:760px}"
  <> "h1{margin:0 0 16px;font-size:1.35rem}h2{font-size:1.05rem;margin:20px 0 8px}"
  <> "button{width:100%;padding:10px 14px;border:0;border-radius:6px;background:#1a56db;color:#fff;font-size:.95rem;cursor:pointer;margin-top:10px}"
  <> "button.secondary{background:#e5e9f0;color:#1b2430}"
  <> ".actions{display:flex;gap:8px}.notice{background:#eef4ff;border:1px solid #c3d5ff;border-radius:6px;padding:12px;margin-bottom:14px}"
  <> ".muted{color:#526071;font-size:.9rem}.error{color:#b42318;font-size:.9rem;margin-top:12px}"
}

fn script_js() -> String {
  "(function(){\"use strict\";"
  <> "const page=document.body.dataset.page;"
  <> "const showError=(msg)=>{const el=document.getElementById(\"error-msg\");if(el){el.textContent=msg;el.hidden=false;}};"
  <> "const parseHash=()=>{const h=window.location.hash.startsWith(\"#\")?window.location.hash.slice(1):\"\";return new URLSearchParams(h);};"
  <> "const clearHash=()=>{history.replaceState(null,\"\",window.location.pathname+window.location.search);};"
  <> "const qs=new URLSearchParams(window.location.search);"
  <> "if(page===\"invite\"){"
  <> "const hp=parseHash();const token=hp.get(\"token\");clearHash();"
  <> "const status=document.getElementById(\"status\");"
  <> "if(!token){status.textContent=\"招待トークンが見つかりません。\";return;}"
  <> "fetch(\"/login/invite/prepare\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({ticket:token})})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"招待を確認できませんでした\");}return d;})"
  <> ".then((d)=>{status.hidden=true;const c=d.ceremony;"
  <> "document.getElementById(\"invite-notice\").textContent=c.notice_kind===\"managed_binding\"?c.org_name+\" の組織管理アカウントに外部アカウントを紐づけます。\":c.org_name+\" へ参加します。\";"
  <> "document.getElementById(\"invite-email\").textContent=c.expected_email_hint?\"対象メール: \"+c.expected_email_hint:\"\";"
  <> "document.getElementById(\"invite-details\").hidden=false;"
  <> "document.getElementById(\"continue-invite-btn\").addEventListener(\"click\",()=>{window.location.assign(d.portal_authorize_url);});})"
  <> ".catch((e)=>{status.hidden=true;showError(e.message);});"
  <> "}else if(page===\"login\"){"
  <> "const flowId=qs.get(\"flow_id\")||\"\";let hasInv=false;"
  <> "fetch(\"/login/context?flow_id=\"+encodeURIComponent(flowId),{credentials:\"same-origin\"})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"ログイン情報を取得できませんでした\");}return d;})"
  <> ".then((d)=>{hasInv=Boolean(d.has_invitation);if(hasInv&&d.ceremony){const c=d.ceremony;"
  <> "document.getElementById(\"ceremony-title\").textContent=c.notice_kind===\"managed_binding\"?c.org_name+\" 管理アカウントの紐づけ\":c.org_name+\" への招待参加\";"
  <> "document.getElementById(\"ceremony-email\").textContent=c.expected_email_hint?\"対象メール: \"+c.expected_email_hint:\"\";"
  <> "document.getElementById(\"ceremony-banner\").hidden=false;}})"
  <> ".catch((e)=>showError(e.message));"
  <> "document.getElementById(\"google-login-btn\").addEventListener(\"click\",()=>{"
  <> "fetch(\"/login/google/start\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId,use_invitation:hasInv})})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"ログインを開始できませんでした\");}window.location.replace(d.redirect_to);})"
  <> ".catch((e)=>showError(e.message));});"
  <> "document.getElementById(\"cancel-login-btn\").addEventListener(\"click\",()=>{"
  <> "fetch(\"/oauth/login/cancel\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})})"
  <> ".then(async(r)=>{const d=await r.json();if(d.redirect_to){window.location.replace(d.redirect_to);}})"
  <> ".catch((e)=>showError(e.message));});"
  <> "}else if(page===\"login-rejected\"){"
  <> "const flowId=document.body.dataset.flowId||\"\";"
  <> "const btn=document.getElementById(\"cancel-flow-btn\");if(btn){btn.addEventListener(\"click\",()=>{"
  <> "fetch(\"/oauth/login/cancel\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})})"
  <> ".then(async(r)=>{const d=await r.json();if(d.redirect_to){window.location.replace(d.redirect_to);}})"
  <> ".catch((e)=>showError(e.message));});}"
  <> "}else if(page===\"consent\"){"
  <> "const flowId=qs.get(\"flow_id\")||\"\";const hp=parseHash();const csrf=hp.get(\"csrf_token\")||\"\";clearHash();"
  <> "const status=document.getElementById(\"status\");"
  <> "fetch(\"/oauth/consent?flow_id=\"+encodeURIComponent(flowId),{credentials:\"same-origin\"})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"同意情報を取得できませんでした\");}return d;})"
  <> ".then((d)=>{if(d.redirect_to){window.location.replace(d.redirect_to);return;}if(d.status===\"consent_satisfied\"){fetch(\"/oauth/consent/continue\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})}).then(async(r)=>{const res=await r.json();if(!r.ok){throw new Error(res.error_description||\"処理に失敗しました\");}window.location.replace(res.redirect_to);}).catch((e)=>{status.hidden=true;showError(e.message);});return;}status.hidden=true;"
  <> "let host=d.redirect_uri;try{host=new URL(d.redirect_uri).host;}catch(_){}"
  <> "document.getElementById(\"consent-client\").textContent=d.client_id+\" (\"+host+\")\";"
  <> "const ul=document.getElementById(\"consent-scopes\");(d.missing_permissions||d.requested_permissions||[]).forEach((p)=>{const li=document.createElement(\"li\");li.textContent=p.scope;ul.appendChild(li);});"
  <> "document.getElementById(\"consent-details\").hidden=false;})"
  <> ".catch((e)=>{status.hidden=true;showError(e.message);});"
  <> "const decide=(path)=>{fetch(path,{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\",\"x-kukuri-csrf-token\":csrf},body:JSON.stringify({csrf_token:csrf})})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"処理に失敗しました\");}window.location.replace(d.redirect_to);})"
  <> ".catch((e)=>showError(e.message));};"
  <> "document.getElementById(\"approve-btn\").addEventListener(\"click\",()=>decide(\"/oauth/consent/approve\"));"
  <> "document.getElementById(\"deny-btn\").addEventListener(\"click\",()=>decide(\"/oauth/consent/deny\"));"
  <> "}else if(page===\"portal\"){"
  <> "const cid=document.body.dataset.clientId;const redir=document.body.dataset.redirectUri;const aud=document.body.dataset.audience;"
  <> "const b64u=(buf)=>btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g,\"-\").replace(/\\//g,\"_\").replace(/=+$/,\"\");"
  <> "const startLogin=async()=>{const raw=crypto.getRandomValues(new Uint8Array(32));const verifier=b64u(raw);"
  <> "const ch=b64u(await crypto.subtle.digest(\"SHA-256\",new TextEncoder().encode(verifier)));"
  <> "const st=b64u(crypto.getRandomValues(new Uint8Array(16)));sessionStorage.setItem(\"mikoshi_pkce_verifier\",verifier);sessionStorage.setItem(\"mikoshi_oauth_state\",st);"
  <> "const u=new URL(\"/oauth/authorize\",window.location.origin);"
  <> "u.searchParams.set(\"response_type\",\"code\");u.searchParams.set(\"client_id\",cid);u.searchParams.set(\"redirect_uri\",redir);"
  <> "u.searchParams.set(\"scope\",\"openid profile email mitama:portal\");u.searchParams.set(\"resource\",aud);"
  <> "u.searchParams.set(\"state\",st);u.searchParams.set(\"code_challenge\",ch);u.searchParams.set(\"code_challenge_method\",\"S256\");"
  <> "window.location.assign(u.toString());};"
  <> "const renderPortal=async(tok)=>{document.getElementById(\"portal-app\").hidden=false;"
  <> "const inv=await fetch(\"/login/invite/current\",{credentials:\"same-origin\"}).then((r)=>r.json());"
  <> "if(inv.has_invitation&&inv.ceremony){document.getElementById(\"pending-invite-text\").textContent=inv.ceremony.org_name+\" からの招待があります。\";document.getElementById(\"pending-invite\").hidden=false;"
  <> "document.getElementById(\"accept-invite-btn\").onclick=async()=>{const r=await fetch(\"/mitama/invitations/accept\",{method:\"POST\",credentials:\"same-origin\",headers:{authorization:\"Bearer \"+tok,\"content-type\":\"application/json\"},body:\"{}\"});const d=await r.json();if(!r.ok){showError(d.error_description||\"承諾できませんでした\");return;}window.location.reload();};"
  <> "document.getElementById(\"switch-account-btn\").onclick=async()=>{await fetch(\"/oauth/logout\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:\"{}\"});sessionStorage.removeItem(\"mikoshi_access_token\");startLogin();};}"
  <> "const meRes=await fetch(\"/mitama/me\",{headers:{authorization:\"Bearer \"+tok}});"
  <> "if(!meRes.ok){if(meRes.status===401){sessionStorage.removeItem(\"mikoshi_access_token\");document.getElementById(\"portal-app\").hidden=true;document.getElementById(\"portal-guest\").hidden=false;document.getElementById(\"portal-login-btn\").onclick=startLogin;return;}showError(\"アカウント情報を読み込めませんでした\");return;}"
  <> "const me=await meRes.json();"
  <> "document.getElementById(\"account-summary\").textContent=me.subject+\" (\"+me.ownership+\")\";"
  <> "const ml=document.getElementById(\"membership-list\");ml.textContent=\"\";(me.memberships||[]).forEach((m)=>{const li=document.createElement(\"li\");li.textContent=m.org_name+\" [\"+m.role+\"]\";ml.appendChild(li);});"
  <> "document.getElementById(\"portal-logout-btn\").onclick=async()=>{await fetch(\"/oauth/logout\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:\"{}\"});sessionStorage.removeItem(\"mikoshi_access_token\");window.location.reload();};};"
  <> "const code=qs.get(\"code\");const st=qs.get(\"state\");"
  <> "if(code&&st&&st===sessionStorage.getItem(\"mikoshi_oauth_state\")){const v=sessionStorage.getItem(\"mikoshi_pkce_verifier\");sessionStorage.removeItem(\"mikoshi_oauth_state\");sessionStorage.removeItem(\"mikoshi_pkce_verifier\");history.replaceState(null,\"\",window.location.pathname);"
  <> "fetch(\"/oauth/token\",{method:\"POST\",headers:{\"content-type\":\"application/x-www-form-urlencoded\"},body:new URLSearchParams({grant_type:\"authorization_code\",code:code,client_id:cid,redirect_uri:redir,code_verifier:v,resource:aud})})"
  <> ".then(async(r)=>{const t=await r.json();if(r.ok&&t.access_token){sessionStorage.setItem(\"mikoshi_access_token\",t.access_token);renderPortal(t.access_token);}else{showError(\"ログインに失敗しました\");}})"
  <> ".catch(()=>{showError(\"ログインに失敗しました\");});"
  <> "}else{const saved=sessionStorage.getItem(\"mikoshi_access_token\");if(saved){renderPortal(saved);}else{document.getElementById(\"portal-guest\").hidden=false;document.getElementById(\"portal-login-btn\").addEventListener(\"click\",startLogin);}}"
  <> "}})();"
}

fn html_response(status: Int, html: String) -> Response(String) {
  response.new(status)
  |> response.set_header("content-type", "text/html; charset=utf-8")
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("content-security-policy", strict_csp)
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_header("referrer-policy", "no-referrer")
  |> response.set_body(html)
}

fn asset_response(content_type: String, body: String) -> Response(String) {
  response.new(200)
  |> response.set_header("content-type", content_type)
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_body(body)
}

fn escape_attr(raw: String) -> String {
  raw
  |> string.replace("&", "&amp;")
  |> string.replace("\"", "&quot;")
  |> string.replace("<", "&lt;")
  |> string.replace(">", "&gt;")
}
