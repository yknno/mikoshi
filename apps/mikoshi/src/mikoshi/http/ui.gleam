import gleam/http.{Get}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/option.{type Option, None, Some}
import gleam/string

pub const strict_csp =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"

/// Serves minimal strict-CSP HTML UIs (`<base>/invite`, `<base>/login`,
/// `<base>/consent`, `<base>/portal`) and external static assets
/// (`<base>/assets/mikoshi.css`, `<base>/assets/mikoshi.js`).
/// Zero inline scripts, zero inline styles, `textContent`-only DOM updates.
pub fn try_handle(
  base_path: String,
  portal_client_id: String,
  portal_redirect_uri: String,
  mitama_audience: String,
  req: Request(String),
) -> Option(Response(String)) {
  case strip_base_path(req.path, base_path) {
    Error(Nil) -> None
    Ok(rel_path) ->
      case req.method, rel_path {
        Get, "/invite" -> Some(html_response(200, invite_html(base_path)))
        Get, "/login" -> Some(html_response(200, login_html(base_path)))
        Get, "/consent" -> Some(html_response(200, consent_html(base_path)))
        Get, "/portal" ->
          Some(html_response(
            200,
            portal_html(
              base_path,
              portal_client_id,
              portal_redirect_uri,
              mitama_audience,
            ),
          ))
        Get, "/assets/mikoshi.css" ->
          Some(asset_response("text/css; charset=utf-8", stylesheet()))
        Get, "/assets/mikoshi.js" ->
          Some(asset_response("text/javascript; charset=utf-8", script_js()))
        _, _ -> None
      }
  }
}

fn strip_base_path(path: String, base_path: String) -> Result(String, Nil) {
  case base_path {
    "" -> Ok(path)
    prefix ->
      case path == prefix {
        True -> Ok("/")
        False ->
          case string.starts_with(path, prefix <> "/") {
            True -> Ok(string.drop_start(path, string.length(prefix)))
            False -> Error(Nil)
          }
      }
  }
}

fn invite_html(base_path: String) -> String {
  let b = escape_attr(base_path)
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>招待の確認 | mikoshi</title><link rel=\"stylesheet\" href=\""
  <> b
  <> "/assets/mikoshi.css\"><script src=\""
  <> b
  <> "/assets/mikoshi.js\" defer></script></head><body data-page=\"invite\" data-base-path=\""
  <> b
  <> "\"><main class=\"card\"><h1>招待の確認</h1><p id=\"status\">招待情報を確認しています…</p><div id=\"invite-details\" hidden><p id=\"invite-notice\"></p><p id=\"invite-email\" class=\"muted\"></p><button id=\"continue-invite-btn\" type=\"button\">次へ進む</button></div><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn login_html(base_path: String) -> String {
  let b = escape_attr(base_path)
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ログイン | mikoshi</title><link rel=\"stylesheet\" href=\""
  <> b
  <> "/assets/mikoshi.css\"><script src=\""
  <> b
  <> "/assets/mikoshi.js\" defer></script></head><body data-page=\"login\" data-base-path=\""
  <> b
  <> "\"><main class=\"card\"><h1>ログイン</h1><div id=\"ceremony-banner\" class=\"notice\" hidden><strong id=\"ceremony-title\"></strong><p id=\"ceremony-email\" class=\"muted\"></p></div><button id=\"google-login-btn\" type=\"button\" disabled>Google でログイン</button><button id=\"passkey-login-btn\" type=\"button\" class=\"secondary\" hidden>Passkey でログイン</button><button id=\"cancel-login-btn\" type=\"button\" class=\"secondary\">キャンセルしてアプリに戻る</button><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn consent_html(base_path: String) -> String {
  let b = escape_attr(base_path)
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>アクセスの許可 | mikoshi</title><link rel=\"stylesheet\" href=\""
  <> b
  <> "/assets/mikoshi.css\"><script src=\""
  <> b
  <> "/assets/mikoshi.js\" defer></script></head><body data-page=\"consent\" data-base-path=\""
  <> b
  <> "\"><main class=\"card\"><h1>アクセスの許可</h1><p id=\"status\">リクエストを読み込んでいます…</p><div id=\"consent-details\" hidden><p id=\"consent-client\"></p><ul id=\"consent-scopes\"></ul><div class=\"actions\"><button id=\"approve-btn\" type=\"button\">許可する</button><button id=\"deny-btn\" type=\"button\" class=\"secondary\">拒否する</button></div></div><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn portal_html(
  base_path: String,
  client_id: String,
  redirect_uri: String,
  audience: String,
) -> String {
  let b = escape_attr(base_path)
  "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ポータル | mikoshi</title><link rel=\"stylesheet\" href=\""
  <> b
  <> "/assets/mikoshi.css\"><script src=\""
  <> b
  <> "/assets/mikoshi.js\" defer></script></head><body data-page=\"portal\" data-base-path=\""
  <> b
  <> "\" data-client-id=\""
  <> escape_attr(client_id)
  <> "\" data-redirect-uri=\""
  <> escape_attr(redirect_uri)
  <> "\" data-audience=\""
  <> escape_attr(audience)
  <> "\"><main class=\"card wide\"><h1>mikoshi ポータル</h1><div id=\"portal-guest\" hidden><section id=\"guest-invite\" class=\"notice\" hidden><h2>未承諾の招待があります</h2><p id=\"guest-invite-text\"></p></section><p>アカウント情報・招待・組織の管理にはログインしてください。</p><button id=\"portal-login-btn\" type=\"button\">ログイン</button></div><div id=\"portal-app\" hidden><section id=\"pending-invite\" class=\"notice\" hidden><h2>未承諾の招待があります</h2><p id=\"pending-invite-text\"></p><div class=\"actions\"><button id=\"accept-invite-btn\" type=\"button\">現在のアカウントで承諾する</button><button id=\"switch-account-btn\" type=\"button\" class=\"secondary\">別のアカウントに切り替える</button></div></section><section><h2>アカウント</h2><p id=\"account-summary\"></p><ul id=\"membership-list\"></ul><h3>認証手段</h3><ul id=\"identity-list\" class=\"admin-list\"></ul><form id=\"passkey-register-form\" class=\"row-form\" hidden><input id=\"passkey-label-input\" type=\"text\" maxlength=\"42\" placeholder=\"Passkey 名 (例: MacBook Touch ID)\"><button id=\"register-passkey-btn\" type=\"submit\" class=\"small\">Passkey を追加</button></form></section><section id=\"org-admin-section\" hidden><h2>管理中の組織</h2><div id=\"org-list\"></div></section><button id=\"portal-logout-btn\" type=\"button\" class=\"secondary\">ログアウト</button></div><p id=\"notice-msg\" class=\"notice\" hidden></p><p id=\"error-msg\" class=\"error\" hidden></p></main></body></html>"
}

fn stylesheet() -> String {
  "body{font-family:system-ui,-apple-system,sans-serif;background:#f5f7fa;color:#1b2430;margin:0;padding:24px;display:flex;justify-content:center}"
  <> ".card{background:#fff;border:1px solid #d9e0e8;border-radius:10px;padding:24px;width:100%;max-width:440px;box-shadow:0 2px 8px rgba(0,0,0,.04)}"
  <> ".card.wide{max-width:860px}"
  <> "h1{margin:0 0 16px;font-size:1.35rem}h2{font-size:1.05rem;margin:20px 0 8px}h3{font-size:.98rem;margin:14px 0 6px}h4{font-size:.9rem;margin:12px 0 4px}"
  <> "button{width:100%;padding:10px 14px;border:0;border-radius:6px;background:#1a56db;color:#fff;font-size:.95rem;cursor:pointer;margin-top:10px}"
  <> "button.secondary{background:#e5e9f0;color:#1b2430}button.danger{background:#b42318;color:#fff}"
  <> "button.small{width:auto;padding:5px 10px;font-size:.82rem;margin:0}"
  <> "input,select{padding:6px 8px;border:1px solid #c5ced9;border-radius:6px;font-size:.88rem;max-width:100%}"
  <> ".actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row-form{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}"
  <> ".org-card{border:1px solid #d9e0e8;border-radius:8px;padding:14px;margin:12px 0;background:#fafbfd}"
  <> ".admin-list{list-style:none;padding:0;margin:6px 0}.admin-item{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 0;border-bottom:1px solid #e9eef4;font-size:.88rem}"
  <> ".badge{display:inline-block;padding:2px 6px;border-radius:4px;background:#e5e9f0;color:#1b2430;font-size:.78rem;margin-left:6px}"
  <> ".badge.warn{background:#fef0c7;color:#7a2e0e}.badge.danger{background:#fee4e2;color:#912018}.badge.ok{background:#d1fadf;color:#054f31}"
  <> ".notice{background:#eef4ff;border:1px solid #c3d5ff;border-radius:6px;padding:12px;margin-bottom:14px;word-break:break-all}"
  <> ".muted{color:#526071;font-size:.9rem}.error{color:#b42318;font-size:.9rem;margin-top:12px}"
}

fn script_js() -> String {
  "(function(){\"use strict\";"
  <> "const page=document.body.dataset.page;const base=document.body.dataset.basePath||\"\";"
  <> "const showError=(msg)=>{const el=document.getElementById(\"error-msg\");if(el){el.textContent=msg;el.hidden=false;}};"
  <> "const clearError=()=>{const el=document.getElementById(\"error-msg\");if(el){el.textContent=\"\";el.hidden=true;}};"
  <> "const showNotice=(msg)=>{const el=document.getElementById(\"notice-msg\");if(el){el.textContent=msg;el.hidden=false;}};"
  <> "const parseHash=()=>{const h=window.location.hash.startsWith(\"#\")?window.location.hash.slice(1):\"\";return new URLSearchParams(h);};"
  <> "const clearHash=()=>{history.replaceState(null,\"\",window.location.pathname+window.location.search);};"
  <> "const qs=new URLSearchParams(window.location.search);"
  <> "const inviteLabel=(c)=>c.notice_kind===\"managed_binding\"?c.org_name+\" の組織管理アカウントに外部アカウントを紐づけます。\":c.org_name+\" へ参加します。\";"
  <> "const mkEl=(tag,cls,txt)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(txt!==undefined&&txt!==null)e.textContent=String(txt);return e;};"
  <> "const mkBtn=(label,cls,onClick)=>{const b=mkEl(\"button\",cls?\"small \"+cls:\"small\",label);b.type=\"button\";b.addEventListener(\"click\",async()=>{if(b.disabled)return;b.disabled=true;try{await onClick();}finally{b.disabled=false;}});return b;};"
  <> "const b64u=(buf)=>{const b=new Uint8Array(buf);let s=\"\";for(let i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s).replace(/\\+/g,\"-\").replace(/\\//g,\"_\").replace(/=+$/,\"\");};"
  <> "const b64uToBytes=(s)=>{const p=s.replace(/-/g,\"+\").replace(/_/g,\"/\");const pad=p.length%4===0?\"\":\"=\".repeat(4-(p.length%4));const bin=atob(p+pad);const out=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);return out;};"
  <> "if(page===\"invite\"){"
  <> "const hp=parseHash();const token=hp.get(\"token\");clearHash();"
  <> "const status=document.getElementById(\"status\");"
  <> "if(!token){status.textContent=\"招待トークンが見つかりません。\";return;}"
  <> "fetch(base+\"/login/invite/prepare\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({ticket:token})})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"招待を確認できませんでした\");}return d;})"
  <> ".then((d)=>{status.hidden=true;const c=d.ceremony;"
  <> "document.getElementById(\"invite-notice\").textContent=inviteLabel(c);"
  <> "document.getElementById(\"invite-email\").textContent=c.expected_email_hint?\"対象メール: \"+c.expected_email_hint:\"\";"
  <> "document.getElementById(\"invite-details\").hidden=false;"
  <> "document.getElementById(\"continue-invite-btn\").addEventListener(\"click\",()=>{window.location.assign(d.portal_authorize_url);});})"
  <> ".catch((e)=>{status.hidden=true;showError(e.message);});"
  <> "}else if(page===\"login\"){"
  <> "const flowId=qs.get(\"flow_id\")||\"\";let hasInv=false;"
  <> "const pkBtn=document.getElementById(\"passkey-login-btn\");"
  <> "fetch(base+\"/login/context?flow_id=\"+encodeURIComponent(flowId),{credentials:\"same-origin\"})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"ログイン情報を取得できませんでした\");}return d;})"
  <> ".then((d)=>{hasInv=Boolean(d.has_invitation);if(hasInv&&d.ceremony){const c=d.ceremony;"
  <> "document.getElementById(\"ceremony-title\").textContent=c.notice_kind===\"managed_binding\"?c.org_name+\" 管理アカウントの紐づけ\":c.org_name+\" への招待参加\";"
  <> "document.getElementById(\"ceremony-email\").textContent=c.expected_email_hint?\"対象メール: \"+c.expected_email_hint:\"\";"
  <> "document.getElementById(\"ceremony-banner\").hidden=false;}document.getElementById(\"google-login-btn\").disabled=false;"
  <> "if(pkBtn&&Boolean(d.passkey_enabled)&&typeof window.PublicKeyCredential===\"function\"){pkBtn.hidden=false;}})"
  <> ".catch((e)=>showError(e.message));"
  <> "document.getElementById(\"google-login-btn\").addEventListener(\"click\",()=>{"
  <> "fetch(base+\"/login/google/start\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId,use_invitation:hasInv})})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"ログインを開始できませんでした\");}window.location.replace(d.redirect_to);})"
  <> ".catch((e)=>showError(e.message));});"
  <> "if(pkBtn){pkBtn.addEventListener(\"click\",async()=>{if(pkBtn.disabled)return;pkBtn.disabled=true;clearError();try{"
  <> "const sr=await fetch(base+\"/login/passkey/start\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})});"
  <> "const sd=await sr.json().catch(()=>({}));if(!sr.ok){throw new Error(sd.error_description||\"Passkey ログインを開始できませんでした\");}"
  <> "const pk=sd.public_key;const cred=await navigator.credentials.get({publicKey:{challenge:b64uToBytes(pk.challenge),rpId:pk.rpId,timeout:pk.timeout,userVerification:pk.userVerification}});"
  <> "if(!cred){throw new Error(\"Passkey 認証がキャンセルされました\");}"
  <> "const fr=await fetch(base+\"/login/passkey/finish\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId,attempt_id:sd.attempt_id,credential:{id:cred.id,rawId:b64u(cred.rawId),type:cred.type,response:{authenticatorData:b64u(cred.response.authenticatorData),clientDataJSON:b64u(cred.response.clientDataJSON),signature:b64u(cred.response.signature),userHandle:cred.response.userHandle?b64u(cred.response.userHandle):null}}})});"
  <> "const fd=await fr.json().catch(()=>({}));if(!fr.ok){throw new Error(fd.error_description||\"Passkey ログインに失敗しました\");}"
  <> "window.location.replace(fd.redirect_to);}"
  <> "catch(e){pkBtn.disabled=false;showError(e&&e.message?e.message:\"Passkey ログインに失敗しました\");}});}"
  <> "document.getElementById(\"cancel-login-btn\").addEventListener(\"click\",()=>{"
  <> "fetch(base+\"/oauth/login/cancel\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})})"
  <> ".then(async(r)=>{const d=await r.json().catch(()=>({}));if(!r.ok){throw new Error(d.error_description||\"キャンセルに失敗しました\");}if(d.redirect_to){window.location.replace(d.redirect_to);}})"
  <> ".catch((e)=>showError(e.message));});"
  <> "}else if(page===\"login-rejected\"){"
  <> "const flowId=document.body.dataset.flowId||\"\";"
  <> "const btn=document.getElementById(\"cancel-flow-btn\");if(btn){btn.addEventListener(\"click\",()=>{"
  <> "fetch(base+\"/oauth/login/cancel\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})})"
  <> ".then(async(r)=>{const d=await r.json().catch(()=>({}));if(!r.ok){throw new Error(d.error_description||\"キャンセルに失敗しました\");}if(d.redirect_to){window.location.replace(d.redirect_to);}})"
  <> ".catch((e)=>showError(e.message));});}"
  <> "}else if(page===\"consent\"){"
  <> "const flowId=qs.get(\"flow_id\")||\"\";const hp=parseHash();const csrf=hp.get(\"csrf_token\")||\"\";clearHash();"
  <> "const status=document.getElementById(\"status\");"
  <> "fetch(base+\"/oauth/consent?flow_id=\"+encodeURIComponent(flowId),{credentials:\"same-origin\"})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"同意情報を取得できませんでした\");}return d;})"
  <> ".then((d)=>{if(d.redirect_to){window.location.replace(d.redirect_to);return;}if(d.status===\"consent_satisfied\"){fetch(base+\"/oauth/consent/continue\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({flow_id:flowId})}).then(async(r)=>{const res=await r.json();if(!r.ok){throw new Error(res.error_description||\"処理に失敗しました\");}window.location.replace(res.redirect_to);}).catch((e)=>{status.hidden=true;showError(e.message);});return;}status.hidden=true;"
  <> "let host=d.redirect_uri;try{host=new URL(d.redirect_uri).host;}catch(_){}"
  <> "document.getElementById(\"consent-client\").textContent=d.client_id+\" (\"+host+\")\";"
  <> "const ul=document.getElementById(\"consent-scopes\");(d.missing_permissions||d.requested_permissions||[]).forEach((p)=>{const li=mkEl(\"li\",\"\",p.scope);ul.appendChild(li);});"
  <> "document.getElementById(\"consent-details\").hidden=false;})"
  <> ".catch((e)=>{status.hidden=true;showError(e.message);});"
  <> "const decide=(path)=>{fetch(base+path,{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\",\"x-kukuri-csrf-token\":csrf},body:JSON.stringify({csrf_token:csrf})})"
  <> ".then(async(r)=>{const d=await r.json();if(!r.ok){throw new Error(d.error_description||\"処理に失敗しました\");}window.location.replace(d.redirect_to);})"
  <> ".catch((e)=>showError(e.message));};"
  <> "document.getElementById(\"approve-btn\").addEventListener(\"click\",()=>decide(\"/oauth/consent/approve\"));"
  <> "document.getElementById(\"deny-btn\").addEventListener(\"click\",()=>decide(\"/oauth/consent/deny\"));"
  <> "}else if(page===\"portal\"){"
  <> "const cid=document.body.dataset.clientId;const redir=document.body.dataset.redirectUri;const aud=document.body.dataset.audience;"
  <> "const startLogin=async()=>{const raw=crypto.getRandomValues(new Uint8Array(32));const verifier=b64u(raw);"
  <> "const ch=b64u(await crypto.subtle.digest(\"SHA-256\",new TextEncoder().encode(verifier)));"
  <> "const st=b64u(crypto.getRandomValues(new Uint8Array(16)));sessionStorage.setItem(\"mikoshi_pkce_verifier\",verifier);sessionStorage.setItem(\"mikoshi_oauth_state\",st);"
  <> "const u=new URL(base+\"/oauth/authorize\",window.location.origin);"
  <> "u.searchParams.set(\"response_type\",\"code\");u.searchParams.set(\"client_id\",cid);u.searchParams.set(\"redirect_uri\",redir);"
  <> "u.searchParams.set(\"scope\",\"openid profile email mitama:portal\");u.searchParams.set(\"resource\",aud);"
  <> "u.searchParams.set(\"state\",st);u.searchParams.set(\"code_challenge\",ch);u.searchParams.set(\"code_challenge_method\",\"S256\");"
  <> "window.location.assign(u.toString());};"
  <> "const doLogout=async()=>{const r=await fetch(base+\"/oauth/logout\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:\"{}\"});if(!r.ok){showError(\"ログアウトに失敗しました\");return false;}sessionStorage.removeItem(\"mikoshi_access_token\");return true;};"
  <> "const fetchCurrentInvite=async()=>{const r=await fetch(base+\"/login/invite/current\",{credentials:\"same-origin\"});if(!r.ok)return{has_invitation:false};return r.json();};"
  <> "const showGuest=async()=>{document.getElementById(\"portal-app\").hidden=true;document.getElementById(\"portal-guest\").hidden=false;"
  <> "const lb=document.getElementById(\"portal-login-btn\");lb.onclick=startLogin;"
  <> "const inv=await fetchCurrentInvite();"
  <> "if(inv.has_invitation&&inv.ceremony){document.getElementById(\"guest-invite-text\").textContent=inviteLabel(inv.ceremony)+(inv.ceremony.expected_email_hint?\" (\"+inv.ceremony.expected_email_hint+\")\":\"\");document.getElementById(\"guest-invite\").hidden=false;}"
  <> "else{document.getElementById(\"guest-invite\").hidden=true;}};"
  <> "const apiPost=async(tok,path,body)=>{clearError();const r=await fetch(base+path,{method:\"POST\",credentials:\"same-origin\",headers:{authorization:\"Bearer \"+tok,\"content-type\":\"application/json\"},body:JSON.stringify(body||{})});const d=await r.json().catch(()=>({}));if(!r.ok){throw new Error(d.error_description||\"操作に失敗しました\");}return d;};"
  <> "const inviteUrl=(ticket)=>window.location.origin+base+\"/invite#token=\"+encodeURIComponent(ticket);"
  <> "const statusLabel=(st)=>{if(st===\"active\")return\"有効\";if(st===\"suspended_operator\")return\"運営停止中\";if(st===\"suspended_org\")return\"組織停止中\";if(st===\"terminated\")return\"回収/退会済\";return st;};"
  <> "const renderOrgs=(tok,orgs)=>{const sec=document.getElementById(\"org-admin-section\");const listEl=document.getElementById(\"org-list\");listEl.textContent=\"\";"
  <> "if(!orgs||orgs.length===0){sec.hidden=true;return;}sec.hidden=false;"
  <> "orgs.forEach((org)=>{const card=mkEl(\"div\",\"org-card\");"
  <> "const title=mkEl(\"h3\",\"\",org.name+\" (\"+org.org_id+\")\");if(org.dissolved){title.appendChild(mkEl(\"span\",\"badge danger\",\"解散済\"));}else if(org.suspended){title.appendChild(mkEl(\"span\",\"badge warn\",\"運営停止中\"));}card.appendChild(title);"
  <> "const orgEditable=!org.dissolved&&!org.suspended;"
  <> "const oid=encodeURIComponent(org.org_id);"
  <> "const empH=mkEl(\"h4\",\"\",\"管理アカウント（社員等）\");card.appendChild(empH);"
  <> "const empUl=mkEl(\"ul\",\"admin-list\");"
  <> "(org.employees||[]).forEach((e)=>{const li=mkEl(\"li\",\"admin-item\");const info=mkEl(\"span\");"
  <> "info.appendChild(mkEl(\"strong\",\"\",e.display_name||e.subject));"
  <> "info.appendChild(document.createTextNode(\" \"+(e.active_email||e.pending_invitation_email||\"(未紐づけ)\")));"
  <> "info.appendChild(mkEl(\"span\",\"badge\",e.role));"
  <> "info.appendChild(mkEl(\"span\",\"badge \"+(e.status===\"active\"?\"ok\":(e.status===\"terminated\"?\"danger\":\"warn\")),statusLabel(e.status)));"
  <> "info.appendChild(mkEl(\"span\",\"badge\",e.is_bound?\"紐づけ済\":\"未紐づけ\"));"
  <> "li.appendChild(info);const acts=mkEl(\"span\",\"actions\");const sub=encodeURIComponent(e.subject);"
  <> "if(orgEditable&&e.status!==\"terminated\"){"
  <> "if(e.status!==\"suspended_operator\"){"
  <> "if(e.status===\"active\"){acts.appendChild(mkBtn(\"停止\",\"secondary\",async()=>{const reason=window.prompt(\"停止理由\",\"admin_action\");if(!reason)return;try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/employees/\"+sub+\"/suspend\",{reason});await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "if(e.status===\"suspended_org\"){acts.appendChild(mkBtn(\"再開\",\"\",async()=>{try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/employees/\"+sub+\"/resume\",{});await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "if(!e.is_bound){acts.appendChild(mkBtn(\"招待再発行\",\"\",async()=>{const em=window.prompt(\"招待先メールアドレス\",e.pending_invitation_email||\"\");if(!em)return;try{const res=await apiPost(tok,\"/mitama/organizations/\"+oid+\"/employees/\"+sub+\"/reinvite\",{email:em});showNotice(\"招待リンク: \"+inviteUrl(res.onboarding_ticket));await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "else{acts.appendChild(mkBtn(\"ID解除・再招待\",\"secondary\",async()=>{const em=window.prompt(\"新しい招待先メールアドレス\",e.active_email||\"\");if(!em)return;try{const res=await apiPost(tok,\"/mitama/organizations/\"+oid+\"/employees/\"+sub+\"/rebind\",{email:em,reason:\"rebind\"});showNotice(\"再紐づけリンク: \"+inviteUrl(res.onboarding_ticket));await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "}"
  <> "acts.appendChild(mkBtn(\"回収\",\"danger\",async()=>{if(!window.confirm(\"このアカウントを完全に回収しますか？\"))return;try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/employees/\"+sub+\"/reclaim\",{});await renderPortal(tok);}catch(err){showError(err.message);}}));"
  <> "}li.appendChild(acts);empUl.appendChild(li);});card.appendChild(empUl);"
  <> "if(orgEditable){const pf=mkEl(\"form\",\"row-form\");const pEmail=mkEl(\"input\");pEmail.type=\"email\";pEmail.required=true;pEmail.placeholder=\"社員メール\";const pName=mkEl(\"input\");pName.type=\"text\";pName.placeholder=\"表示名\";const pRole=mkEl(\"select\");[\"member\",\"owner\"].forEach((r)=>{const o=mkEl(\"option\",\"\",r);o.value=r;pRole.appendChild(o);});const pSub=mkEl(\"button\",\"small\",\"社員を発行\");pSub.type=\"submit\";pf.append(pEmail,pName,pRole,pSub);"
  <> "pf.addEventListener(\"submit\",async(ev)=>{ev.preventDefault();try{const res=await apiPost(tok,\"/mitama/organizations/\"+oid+\"/employees\",{email:pEmail.value,display_name:pName.value||null,role:pRole.value});showNotice(\"招待リンク: \"+inviteUrl(res.onboarding_ticket));pEmail.value=\"\";pName.value=\"\";await renderPortal(tok);}catch(err){showError(err.message);}});card.appendChild(pf);}"
  <> "card.appendChild(mkEl(\"h4\",\"\",\"メンバーシップ\"));const memUl=mkEl(\"ul\",\"admin-list\");"
  <> "(org.members||[]).forEach((m)=>{const li=mkEl(\"li\",\"admin-item\");const info=mkEl(\"span\");"
  <> "info.appendChild(mkEl(\"strong\",\"\",m.display_name||m.subject));"
  <> "if(m.active_email)info.appendChild(document.createTextNode(\" \"+m.active_email));"
  <> "info.appendChild(mkEl(\"span\",\"badge\",m.basis));info.appendChild(mkEl(\"span\",\"badge\",m.role));"
  <> "li.appendChild(info);const acts=mkEl(\"span\",\"actions\");const sub=encodeURIComponent(m.subject);"
  <> "if(orgEditable&&m.account_status!==\"suspended_operator\"&&(m.basis===\"home\"||m.basis===\"direct\")){const nextRole=m.role===\"owner\"?\"member\":\"owner\";acts.appendChild(mkBtn(nextRole===\"owner\"?\"オーナーに昇格\":\"メンバーへ変更\",\"secondary\",async()=>{try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/members/\"+sub+\"/role\",{role:nextRole});await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "if(orgEditable&&m.basis!==\"home\"){acts.appendChild(mkBtn(\"除名\",\"danger\",async()=>{if(!window.confirm(\"このメンバーを除名しますか？\"))return;try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/members/\"+sub+\"/revoke\",{});await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "li.appendChild(acts);memUl.appendChild(li);});card.appendChild(memUl);"
  <> "card.appendChild(mkEl(\"h4\",\"\",\"外部契約（Engagement）\"));const engUl=mkEl(\"ul\",\"admin-list\");"
  <> "(org.engagements||[]).forEach((eg)=>{const li=mkEl(\"li\",\"admin-item\");const info=mkEl(\"span\");"
  <> "info.appendChild(mkEl(\"strong\",\"\",eg.label));"
  <> "info.appendChild(document.createTextNode(\" [\"+(eg.partner_kind===\"org\"?\"組織:\"+eg.partner_org_id:\"個人\")+\"]\"));"
  <> "const egLabel=eg.active?\"有効\":(eg.ended_at?\"終了\":(eg.partner_suspended?\"相手組織停止中\":\"期限切れ\"));"
  <> "info.appendChild(mkEl(\"span\",\"badge \"+(eg.active?\"ok\":\"warn\"),egLabel));"
  <> "li.appendChild(info);if(orgEditable&&!eg.ended_at){li.appendChild(mkBtn(\"契約終了\",\"danger\",async()=>{if(!window.confirm(\"この契約を終了しますか？\"))return;try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/engagements/\"+encodeURIComponent(eg.engagement_id)+\"/end\",{});await renderPortal(tok);}catch(err){showError(err.message);}}));}engUl.appendChild(li);});card.appendChild(engUl);"
  <> "if(orgEditable){const ef=mkEl(\"form\",\"row-form\");const eLabel=mkEl(\"input\");eLabel.type=\"text\";eLabel.required=true;eLabel.placeholder=\"契約ラベル\";const eKind=mkEl(\"select\");[\"individual\",\"org\"].forEach((k)=>{const o=mkEl(\"option\",\"\",k===\"org\"?\"組織\":\"個人\");o.value=k;eKind.appendChild(o);});const ePartner=mkEl(\"input\");ePartner.type=\"text\";ePartner.placeholder=\"相手組織ID (組織時)\";const eBtn=mkEl(\"button\",\"small\",\"契約作成\");eBtn.type=\"submit\";ef.append(eLabel,eKind,ePartner,eBtn);"
  <> "ef.addEventListener(\"submit\",async(ev)=>{ev.preventDefault();try{const body={label:eLabel.value,partner_kind:eKind.value,partner_org_id:eKind.value===\"org\"?ePartner.value:null};await apiPost(tok,\"/mitama/organizations/\"+oid+\"/engagements\",body);eLabel.value=\"\";ePartner.value=\"\";await renderPortal(tok);}catch(err){showError(err.message);}});card.appendChild(ef);}"
  <> "card.appendChild(mkEl(\"h4\",\"\",\"有効な招待\"));const invUl=mkEl(\"ul\",\"admin-list\");"
  <> "(org.pending_invitations||[]).forEach((iv)=>{const li=mkEl(\"li\",\"admin-item\");const info=mkEl(\"span\");"
  <> "info.appendChild(mkEl(\"strong\",\"\",iv.email));"
  <> "info.appendChild(mkEl(\"span\",\"badge\",iv.kind));"
  <> "if(iv.role)info.appendChild(mkEl(\"span\",\"badge\",iv.role));"
  <> "if(iv.target_subject)info.appendChild(document.createTextNode(\" \"+iv.target_subject));"
  <> "li.appendChild(info);if(orgEditable){li.appendChild(mkBtn(\"招待取消\",\"danger\",async()=>{try{await apiPost(tok,\"/mitama/organizations/\"+oid+\"/invitations/\"+encodeURIComponent(iv.invitation_id)+\"/revoke\",{});await renderPortal(tok);}catch(err){showError(err.message);}}));}invUl.appendChild(li);});card.appendChild(invUl);"
  <> "if(orgEditable){const inf=mkEl(\"form\",\"row-form\");const iEmail=mkEl(\"input\");iEmail.type=\"email\";iEmail.required=true;iEmail.placeholder=\"招待メール\";const iRole=mkEl(\"select\");[\"member\",\"owner\"].forEach((r)=>{const o=mkEl(\"option\",\"\",r);o.value=r;iRole.appendChild(o);});const iEng=mkEl(\"input\");iEng.type=\"text\";iEng.placeholder=\"契約ID (任意)\";const iBtn=mkEl(\"button\",\"small\",\"協力者を招待\");iBtn.type=\"submit\";inf.append(iEmail,iRole,iEng,iBtn);"
  <> "inf.addEventListener(\"submit\",async(ev)=>{ev.preventDefault();try{const body={email:iEmail.value,role:iRole.value,engagement_id:iEng.value?iEng.value:null};const res=await apiPost(tok,\"/mitama/organizations/\"+oid+\"/invitations\",body);showNotice(\"招待リンク: \"+inviteUrl(res.onboarding_ticket));iEmail.value=\"\";iEng.value=\"\";await renderPortal(tok);}catch(err){showError(err.message);}});card.appendChild(inf);}"
  <> "listEl.appendChild(card);});};"
  <> "const renderPortal=async(tok)=>{const meRes=await fetch(base+\"/mitama/me\",{headers:{authorization:\"Bearer \"+tok}});"
  <> "if(!meRes.ok){if(meRes.status===401){sessionStorage.removeItem(\"mikoshi_access_token\");await showGuest();return;}showError(\"アカウント情報を読み込めませんでした\");return;}"
  <> "document.getElementById(\"portal-guest\").hidden=true;document.getElementById(\"portal-app\").hidden=false;"
  <> "const inv=await fetchCurrentInvite();"
  <> "if(inv.has_invitation&&inv.ceremony){document.getElementById(\"pending-invite-text\").textContent=inviteLabel(inv.ceremony)+(inv.ceremony.expected_email_hint?\" (\"+inv.ceremony.expected_email_hint+\")\":\"\");document.getElementById(\"pending-invite\").hidden=false;"
  <> "const isBind=inv.ceremony.notice_kind===\"managed_binding\";const ab=document.getElementById(\"accept-invite-btn\");ab.hidden=isBind;"
  <> "ab.onclick=async()=>{clearError();const r=await fetch(base+\"/mitama/invitations/accept\",{method:\"POST\",credentials:\"same-origin\",headers:{authorization:\"Bearer \"+tok,\"content-type\":\"application/json\"},body:\"{}\"});if(r.status===401){sessionStorage.removeItem(\"mikoshi_access_token\");await showGuest();return;}const d=await r.json().catch(()=>({}));if(!r.ok){showError(d.error_description||\"承諾できませんでした\");return;}window.location.reload();};"
  <> "document.getElementById(\"switch-account-btn\").onclick=async()=>{if(await doLogout())startLogin();};}"
  <> "else{document.getElementById(\"pending-invite\").hidden=true;}"
  <> "const me=await meRes.json();"
  <> "document.getElementById(\"account-summary\").textContent=me.subject+\" (\"+me.ownership+\")\";"
  <> "const ml=document.getElementById(\"membership-list\");ml.textContent=\"\";(me.memberships||[]).forEach((m)=>{ml.appendChild(mkEl(\"li\",\"\",m.org_name+\" [\"+m.role+\"]\"+(m.org_dissolved?\" (解散済)\":(m.org_suspended?\" (運営停止中)\":\"\"))));});"
  <> "const idl=document.getElementById(\"identity-list\");if(idl){idl.textContent=\"\";(me.identities||[]).forEach((id)=>{const li=mkEl(\"li\",\"admin-item\");const info=mkEl(\"span\");"
  <> "info.appendChild(mkEl(\"span\",\"badge\",id.provider===\"passkey\"?\"Passkey\":id.provider));"
  <> "if(id.algorithm)info.appendChild(mkEl(\"span\",\"badge\",id.algorithm));"
  <> "info.appendChild(document.createTextNode(\" \"+(id.provider===\"passkey\"?(id.label||\"Passkey\"):(id.email||id.provider_sub))));"
  <> "li.appendChild(info);"
  <> "if(id.can_unlink){li.appendChild(mkBtn(\"解除\",\"danger\",async()=>{try{await apiPost(tok,\"/mitama/me/identities/\"+encodeURIComponent(String(id.id))+\"/unlink\",{});showNotice(\"認証手段を解除しました\");await renderPortal(tok);}catch(err){showError(err.message);}}));}"
  <> "idl.appendChild(li);});}"
  <> "const pkForm=document.getElementById(\"passkey-register-form\");"
  <> "if(pkForm){const pkOk=Boolean(me.passkey_enabled)&&typeof window.PublicKeyCredential===\"function\";pkForm.hidden=!pkOk;"
  <> "pkForm.onsubmit=async(ev)=>{ev.preventDefault();const regBtn=document.getElementById(\"register-passkey-btn\");if(regBtn&&regBtn.disabled)return;if(regBtn)regBtn.disabled=true;clearError();try{"
  <> "const labelEl=document.getElementById(\"passkey-label-input\");"
  <> "const startRes=await apiPost(tok,\"/mitama/me/passkeys/register/start\",{});"
  <> "const pk=startRes.public_key;"
  <> "const opts={challenge:b64uToBytes(pk.challenge),rp:pk.rp,user:{id:b64uToBytes(pk.user.id),name:pk.user.name,displayName:pk.user.displayName},pubKeyCredParams:pk.pubKeyCredParams,timeout:pk.timeout,attestation:pk.attestation,authenticatorSelection:pk.authenticatorSelection,excludeCredentials:(pk.excludeCredentials||[]).map((c)=>({type:c.type,id:b64uToBytes(c.id)}))};"
  <> "const cred=await navigator.credentials.create({publicKey:opts});"
  <> "if(!cred){throw new Error(\"Passkey 登録がキャンセルされました\");}"
  <> "await apiPost(tok,\"/mitama/me/passkeys/register/finish\",{challenge_id:startRes.challenge_id,label:(labelEl&&labelEl.value)||null,credential:{id:cred.id,rawId:b64u(cred.rawId),type:cred.type,response:{attestationObject:b64u(cred.response.attestationObject),clientDataJSON:b64u(cred.response.clientDataJSON)}}});"
  <> "if(labelEl)labelEl.value=\"\";showNotice(\"Passkey を登録しました\");await renderPortal(tok);}"
  <> "catch(err){showError(err&&err.message?err.message:\"Passkey 登録に失敗しました\");}"
  <> "finally{if(regBtn)regBtn.disabled=false;}};}"
  <> "renderOrgs(tok,me.managed_orgs||[]);"
  <> "document.getElementById(\"portal-logout-btn\").onclick=async()=>{if(await doLogout())window.location.reload();};};"
  <> "const code=qs.get(\"code\");const st=qs.get(\"state\");const oauthErr=qs.get(\"error\");const autostart=qs.get(\"autostart\")===\"1\";"
  <> "if(oauthErr){showError(qs.get(\"error_description\")||(\"認証エラー: \"+oauthErr));showGuest();}"
  <> "else if(code&&st&&st===sessionStorage.getItem(\"mikoshi_oauth_state\")){const v=sessionStorage.getItem(\"mikoshi_pkce_verifier\");sessionStorage.removeItem(\"mikoshi_oauth_state\");sessionStorage.removeItem(\"mikoshi_pkce_verifier\");history.replaceState(null,\"\",window.location.pathname);"
  <> "fetch(base+\"/oauth/token\",{method:\"POST\",headers:{\"content-type\":\"application/x-www-form-urlencoded\"},body:new URLSearchParams({grant_type:\"authorization_code\",code:code,client_id:cid,redirect_uri:redir,code_verifier:v,resource:aud})})"
  <> ".then(async(r)=>{const t=await r.json();if(r.ok&&t.access_token){sessionStorage.setItem(\"mikoshi_access_token\",t.access_token);renderPortal(t.access_token);}else{showError(\"ログインに失敗しました\");showGuest();}})"
  <> ".catch(()=>{showError(\"ログインに失敗しました\");showGuest();});"
  <> "}else{const saved=sessionStorage.getItem(\"mikoshi_access_token\");if(autostart){const nu=new URL(window.location.href);nu.searchParams.delete(\"autostart\");history.replaceState(null,\"\",nu.pathname+nu.search+nu.hash);}if(saved){renderPortal(saved);}else if(autostart){startLogin();}else{showGuest();}}"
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
