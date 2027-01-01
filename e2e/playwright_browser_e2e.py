#!/usr/bin/env python3
"""Playwright real-browser E2E test suite for mikoshi (HTTPS + __Host- cookies + strict CSP).

Runs three scenarios against a real single-BEAM mikoshi server wired exclusively
to the test-only mock_google server (no Google endpoint env overrides in prod code):
  1. Employee onboarding + consent hash-fragment scrubbing + employee provisioning
  2. Partner-org collaboration invitation via SSO into an existing browser session
  3. WebAuthn Passkey registration + logout + Passkey login (no mock Google) + unlink,
     plus operator GET inspection API and Prometheus /metrics assertions.
"""

from __future__ import annotations

import collections
import http.client
import http.server
import json
import os
from pathlib import Path
import queue
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
MIKOSHI_APP_DIR = REPO_ROOT / "apps" / "mikoshi"
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


def find_chromium_executable() -> str | None:
    for candidate in (
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def make_self_signed_cert(cert_dir: Path) -> tuple[Path, Path]:
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_https_proxy(
    upstream_box: list[int], cert_path: Path, key_path: Path
) -> tuple[_ThreadedHTTPServer, int, threading.Thread]:
    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            pass

        def _forward(self) -> None:
            content_len = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_len) if content_len > 0 else None

            out_headers: dict[str, str] = {}
            for k, v in self.headers.items():
                if k.lower() in HOP_BY_HOP:
                    continue
                out_headers[k] = v

            conn = http.client.HTTPConnection("127.0.0.1", upstream_box[0], timeout=15)
            try:
                conn.request(self.command, self.path, body=body, headers=out_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    kl = k.lower()
                    if kl in HOP_BY_HOP or kl == "content-length":
                        continue
                    # Preserve every Set-Cookie and Location header verbatim.
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and resp_body:
                    self.wfile.write(resp_body)
            finally:
                conn.close()

        def do_GET(self) -> None:
            self._forward()

        def do_POST(self) -> None:
            self._forward()

        def do_HEAD(self) -> None:
            self._forward()

    httpd = _ThreadedHTTPServer(("127.0.0.1", 0), ProxyHandler)
    listen_port = int(httpd.server_address[1])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, listen_port, thread


def http_json(
    method: str,
    url: str,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict]:
    headers: dict[str, str] = {}
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


def http_text(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8")


def metric_line(text: str, prefix: str) -> str:
    for line in text.splitlines():
        if line.startswith(prefix):
            return line
    raise AssertionError(f"metric line not found for prefix: {prefix}")


def attach_error_listeners(page, errors: list[str]) -> None:
    def on_pageerror(err) -> None:
        errors.append(f"pageerror: {err}")

    def on_console(msg) -> None:
        if msg.type == "error" and "Content Security Policy" in msg.text:
            errors.append(f"csp_console_error: {msg.text}")

    page.on("pageerror", on_pageerror)
    page.on("console", on_console)


def build_and_start_harness(issuer: str) -> tuple[subprocess.Popen[str], dict]:
    subprocess.run(
        ["gleam", "build", "--warnings-as-errors"],
        cwd=MIKOSHI_APP_DIR,
        check=True,
    )
    env = os.environ.copy()
    env["MIKOSHI_BROWSER_HARNESS_ISSUER"] = issuer
    env.setdefault(
        "MIKOSHI_TEST_DATABASE_URL",
        "postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi",
    )
    ebin_dirs = sorted(
        str(p) for p in (MIKOSHI_APP_DIR / "build" / "dev" / "erlang").glob("*/ebin")
    )
    proc = subprocess.Popen(
        [
            "erl",
            "-noshell",
            "-pa",
            *ebin_dirs,
            "-eval",
            "application:ensure_all_started(mikoshi), browser_harness:serve().",
        ],
        cwd=MIKOSHI_APP_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    stderr_tail: collections.deque[str] = collections.deque(maxlen=40)
    stdout_q: queue.Queue[str | None] = queue.Queue()

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            stderr_tail.append(line.rstrip("\n"))

    def _read_stdout() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            stdout_q.put(line)
        stdout_q.put(None)

    threading.Thread(target=_drain_stderr, daemon=True).start()
    threading.Thread(target=_read_stdout, daemon=True).start()

    ready_line: str | None = None
    deadline = time.monotonic() + 15.0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            proc.kill()
            proc.wait(timeout=5)
            tail = "\n".join(stderr_tail)
            raise RuntimeError(
                f"Timed out waiting for browser_harness ready JSON. stderr:\n{tail}"
            )
        try:
            item = stdout_q.get(timeout=remaining)
        except queue.Empty:
            proc.kill()
            proc.wait(timeout=5)
            tail = "\n".join(stderr_tail)
            raise RuntimeError(
                f"Timed out waiting for browser_harness ready JSON. stderr:\n{tail}"
            )
        if item is None:
            proc.wait(timeout=5)
            tail = "\n".join(stderr_tail)
            raise RuntimeError(
                f"browser_harness exited early ({proc.returncode}):\n{tail}"
            )
        stripped = item.strip()
        if stripped.startswith("{") and '"ready":true' in stripped:
            ready_line = stripped
            break
    return proc, json.loads(ready_line)


def enqueue_mock_google(mock_port: int, sub: str, email: str) -> None:
    status, _ = http_json(
        "POST",
        f"http://127.0.0.1:{mock_port}/__control/enqueue",
        body={"sub": sub, "email": email},
    )
    assert status == 200, f"enqueue failed: {status}"


def run_scenarios() -> None:
    harness_proc: subprocess.Popen[str] | None = None
    proxy_srv: _ThreadedHTTPServer | None = None
    upstream_box = [0]

    with tempfile.TemporaryDirectory(prefix="mikoshi_pw_") as tmp:
        cert_path, key_path = make_self_signed_cert(Path(tmp))
        try:
            proxy_srv, proxy_port, _ = start_https_proxy(
                upstream_box, cert_path, key_path
            )
            issuer = f"https://localhost:{proxy_port}"
            harness_proc, info = build_and_start_harness(issuer)
            pub_port = int(info["public_port"])
            upstream_box[0] = pub_port
            int_port = int(info["internal_port"])
            ops_port = int(info["ops_port"])
            mock_port = int(info["mock_google_port"])
            op_token = str(info["operator_token"])
            int_base = f"http://127.0.0.1:{int_port}"

            # Create org-pw-a with initial managed owner.
            st, org_a = http_json(
                "POST",
                f"{int_base}/internal/mitama/organizations",
                body={
                    "org_id": "org-pw-a",
                    "name": "Playwright Corp A",
                    "initial_owner_kind": "managed",
                    "owner_display_name": "Owner A",
                    "owner_email": "owner-a@pwa.example",
                },
                token=op_token,
            )
            assert st == 201, f"create org-pw-a failed: {st} {org_a}"
            owner_a_ticket = org_a["onboarding_ticket"]

            # Create org-pw-b with initial managed owner.
            st, org_b = http_json(
                "POST",
                f"{int_base}/internal/mitama/organizations",
                body={
                    "org_id": "org-pw-b",
                    "name": "Playwright Partner B",
                    "initial_owner_kind": "managed",
                    "owner_display_name": "Owner B",
                    "owner_email": "owner-b@pwb.example",
                },
                token=op_token,
            )
            assert st == 201, f"create org-pw-b failed: {st} {org_b}"
            owner_b_ticket = org_b["onboarding_ticket"]

            errors: list[str] = []
            launch_kwargs: dict = {
                "headless": True,
                "args": [
                    "--no-sandbox",
                    "--host-resolver-rules=MAP localhost 127.0.0.1",
                ],
            }
            exe = find_chromium_executable()
            if exe:
                launch_kwargs["executable_path"] = exe

            with sync_playwright() as p:
                browser = p.chromium.launch(**launch_kwargs)
                try:
                    # ---------------------------------------------------------
                    # Scenario 1: Owner A onboarding -> consent -> portal
                    #             -> provision employee
                    # ---------------------------------------------------------
                    ctx_a = browser.new_context(ignore_https_errors=True)
                    page_a = ctx_a.new_page()
                    attach_error_listeners(page_a, errors)

                    enqueue_mock_google(mock_port, "g-pw-owner-a", "owner-a@pwa.example")
                    page_a.goto(f"{issuer}/invite#token={urllib.parse.quote(owner_a_ticket, safe='')}")
                    page_a.wait_for_selector("#continue-invite-btn", state="visible")
                    assert "#token" not in page_a.url, f"#token leaked in URL: {page_a.url}"

                    page_a.click("#continue-invite-btn")
                    page_a.wait_for_selector("#ceremony-banner", state="visible")
                    # Wait until /login/context enables the Google login button.
                    page_a.wait_for_selector("#google-login-btn:not([disabled])")
                    assert page_a.locator("#passkey-login-btn").is_hidden(), (
                        "passkey button must stay hidden during managed onboarding"
                    )
                    page_a.click("#google-login-btn")

                    page_a.wait_for_selector("#consent-details", state="visible")
                    assert "#csrf_token" not in page_a.url, f"#csrf_token leaked in URL: {page_a.url}"
                    scopes_text = page_a.locator("#consent-scopes").inner_text()
                    assert "mitama:portal" in scopes_text, f"missing mitama:portal in {scopes_text}"

                    page_a.click("#approve-btn")
                    page_a.wait_for_selector("#portal-app", state="visible")
                    assert "code=" not in page_a.url and "#" not in page_a.url, f"dirty portal URL: {page_a.url}"

                    mem_text_a = page_a.locator("#membership-list").inner_text()
                    assert "Playwright Corp A [owner]" in mem_text_a, f"unexpected memberships: {mem_text_a}"

                    # Provision employee via portal UI form.
                    org_a_form = page_a.locator("#org-list .org-card form").first
                    org_a_form.locator('input[type="email"]').fill("emp1@pwa.example")
                    org_a_form.locator('input[type="text"]').fill("Employee One")
                    org_a_form.locator('button[type="submit"]').click()
                    page_a.wait_for_selector("#notice-msg", state="visible")
                    notice = page_a.locator("#notice-msg").inner_text()
                    assert "/invite#token=mit1." in notice, f"missing invite link in notice: {notice}"

                    # ---------------------------------------------------------
                    # Scenario 2: Owner B creates PartnerOrg(org-pw-a) engagement
                    #             & invites owner-a@pwa.example; Owner A accepts
                    #             in a second tab reusing existing SSO session.
                    # ---------------------------------------------------------
                    ctx_b = browser.new_context(ignore_https_errors=True)
                    page_b = ctx_b.new_page()
                    attach_error_listeners(page_b, errors)

                    enqueue_mock_google(mock_port, "g-pw-owner-b", "owner-b@pwb.example")
                    page_b.goto(f"{issuer}/invite#token={urllib.parse.quote(owner_b_ticket, safe='')}")
                    page_b.wait_for_selector("#continue-invite-btn", state="visible")
                    page_b.click("#continue-invite-btn")
                    page_b.wait_for_selector("#google-login-btn:not([disabled])")
                    page_b.click("#google-login-btn")
                    page_b.wait_for_selector("#approve-btn", state="visible")
                    page_b.click("#approve-btn")
                    page_b.wait_for_selector("#portal-app", state="visible")

                    # Create PartnerOrg engagement targeting org-pw-a.
                    eng_form = page_b.locator("#org-list .org-card form").nth(1)
                    eng_form.locator('input[placeholder="契約ラベル"]').fill("Corp A Collaboration")
                    eng_form.locator("select").select_option("org")
                    eng_form.locator('input[placeholder="相手組織ID (組織時)"]').fill("org-pw-a")
                    eng_form.locator('button[type="submit"]').click()
                    page_b.wait_for_selector("#org-list .org-card:has-text('Corp A Collaboration')")

                    # Fetch engagement_id via operator GET API so we invite accurately.
                    st, org_b_detail = http_json(
                        "GET",
                        f"{int_base}/internal/mitama/organizations/org-pw-b",
                        token=op_token,
                    )
                    assert st == 200, f"GET org-pw-b failed: {st} {org_b_detail}"
                    assert len(org_b_detail["engagements"]) == 1
                    eng_id = org_b_detail["engagements"][0]["engagement_id"]

                    inv_form = page_b.locator("#org-list .org-card form").nth(2)
                    inv_form.locator('input[type="email"]').fill("owner-a@pwa.example")
                    inv_form.locator("select").select_option("member")
                    inv_form.locator('input[placeholder="契約ID (任意)"]').fill(eng_id)
                    inv_form.locator('button[type="submit"]').click()
                    page_b.wait_for_selector("#notice-msg:has-text('/invite#token=mit1.')")
                    inv_notice = page_b.locator("#notice-msg").inner_text()
                    marker = "/invite#token="
                    collab_ticket = urllib.parse.unquote(inv_notice.split(marker, 1)[1].strip())

                    # Open second tab in Owner A's context (reusing existing SSO cookie).
                    page_a2 = ctx_a.new_page()
                    attach_error_listeners(page_a2, errors)
                    page_a2.goto(f"{issuer}/invite#token={urllib.parse.quote(collab_ticket, safe='')}")
                    page_a2.wait_for_selector("#continue-invite-btn", state="visible")
                    assert "#token" not in page_a2.url
                    page_a2.click("#continue-invite-btn")

                    # Silent SSO should land directly on /portal with pending invitation controls.
                    page_a2.wait_for_selector("#pending-invite", state="visible")
                    page_a2.wait_for_selector("#accept-invite-btn", state="visible")
                    page_a2.wait_for_selector("#switch-account-btn", state="visible")
                    page_a2.click("#accept-invite-btn")

                    # Reload triggers after accept; verify both memberships appear.
                    page_a2.wait_for_selector("#membership-list:has-text('Playwright Partner B [member]')")
                    page_a2.reload()
                    page_a2.wait_for_selector("#portal-app", state="visible")
                    final_mems = page_a2.locator("#membership-list").inner_text()
                    assert "Playwright Corp A [owner]" in final_mems, f"missing Corp A in {final_mems}"
                    assert "Playwright Partner B [member]" in final_mems, f"missing Partner B in {final_mems}"

                    # ---------------------------------------------------------
                    # Scenario 3: WebAuthn Passkey registration -> logout ->
                    #             Passkey login (no mock Google) -> unlink
                    # ---------------------------------------------------------
                    page_a2.close()
                    cdp_a = ctx_a.new_cdp_session(page_a)
                    cdp_a.send("WebAuthn.enable")
                    cdp_a.send(
                        "WebAuthn.addVirtualAuthenticator",
                        {
                            "options": {
                                "protocol": "ctap2",
                                "transport": "internal",
                                "hasResidentKey": True,
                                "hasUserVerification": True,
                                "isUserVerified": True,
                                "automaticPresenceSimulation": True,
                            }
                        },
                    )
                    page_a.reload()
                    page_a.wait_for_selector("#portal-app", state="visible")
                    page_a.wait_for_selector("#passkey-register-form", state="visible")
                    owner_a_summary = page_a.locator("#account-summary").inner_text()

                    page_a.fill("#passkey-label-input", "Playwright Touch ID")
                    page_a.click("#register-passkey-btn")
                    page_a.wait_for_selector("#notice-msg:has-text('Passkey を登録しました')")
                    page_a.wait_for_selector("#identity-list:has-text('Playwright Touch ID')")
                    assert "ES256" in page_a.locator("#identity-list").inner_text(), (
                        "expected ES256 algorithm badge on registered Passkey"
                    )
                    unlink_btns = page_a.locator("#identity-list button:has-text('解除')")
                    assert unlink_btns.count() == 1, (
                        f"expected only Passkey to be unlinkable, got {unlink_btns.count()} buttons"
                    )

                    # Log out and sign back in using ONLY the Passkey (no mock_google enqueue).
                    st, metrics_before_pk = http_text(f"http://127.0.0.1:{ops_port}/metrics")
                    assert st == 200
                    google_exchanges_before = metric_line(
                        metrics_before_pk, "yata_google_token_exchange_duration_ms_count"
                    )
                    page_a.click("#portal-logout-btn")
                    page_a.wait_for_selector("#portal-guest", state="visible")
                    page_a.click("#portal-login-btn")
                    page_a.wait_for_selector("#passkey-login-btn", state="visible")
                    page_a.click("#passkey-login-btn")

                    page_a.wait_for_selector("#portal-app", state="visible")
                    st, metrics_after_pk = http_text(f"http://127.0.0.1:{ops_port}/metrics")
                    assert st == 200
                    assert (
                        metric_line(
                            metrics_after_pk,
                            "yata_google_token_exchange_duration_ms_count",
                        )
                        == google_exchanges_before
                    ), "Passkey login unexpectedly triggered a Google token exchange"
                    assert 'yata_passkey_assertions_total{outcome="ok"} 1' in metrics_after_pk
                    assert page_a.locator("#account-summary").inner_text() == owner_a_summary
                    assert "Playwright Touch ID" in page_a.locator("#identity-list").inner_text()

                    # Unlink the Passkey and verify Google remains linked.
                    page_a.locator("#identity-list button:has-text('解除')").click()
                    page_a.wait_for_selector("#notice-msg:has-text('認証手段を解除しました')")
                    page_a.wait_for_function(
                        "() => !document.getElementById('identity-list').innerText.includes('Playwright Touch ID')"
                    )
                    remaining_ids = page_a.locator("#identity-list").inner_text()
                    assert "owner-a@pwa.example" in remaining_ids, (
                        f"Google identity disappeared after unlink: {remaining_ids}"
                    )
                    assert page_a.locator("#identity-list button:has-text('解除')").count() == 0, (
                        "expected no unlink button remaining after Passkey unlink"
                    )

                    ctx_a.close()
                    ctx_b.close()
                finally:
                    browser.close()

            assert not errors, f"browser errors encountered: {errors}"

            # Verify operator GET APIs reflect the full browser flow.
            st, org_b_final = http_json(
                "GET",
                f"{int_base}/internal/mitama/organizations/org-pw-b",
                token=op_token,
            )
            assert st == 200
            assert len(org_b_final["members"]) == 2
            assert len(org_b_final["engagements"]) == 1
            assert org_b_final["engagements"][0]["active"] is True

            st, audit_page = http_json(
                "GET",
                f"{int_base}/internal/mitama/audit-events?org_id=org-pw-b&limit=20",
                token=op_token,
            )
            assert st == 200
            actions = [ev["action"] for ev in audit_page["events"]]
            assert "organization.created" in actions
            assert "engagement.created" in actions
            assert all(isinstance(ev["detail"], dict) for ev in audit_page["events"])

            # Verify Prometheus metrics endpoint includes mitama + yata + passkey series.
            st, metrics_text = http_text(f"http://127.0.0.1:{ops_port}/metrics")
            assert st == 200
            assert "mitama_login_resolutions_total" in metrics_text
            assert "yata_google_token_exchange_duration_ms_count" in metrics_text
            assert 'yata_passkey_registrations_total{outcome="ok"} 1' in metrics_text
            assert 'yata_passkey_assertions_total{outcome="ok"} 1' in metrics_text
            print("Playwright browser E2E passed (3 scenarios + operator API + /metrics)")
        finally:
            if proxy_srv is not None:
                proxy_srv.shutdown()
                proxy_srv.server_close()
            if harness_proc is not None:
                harness_proc.terminate()
                try:
                    harness_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    harness_proc.kill()
                    harness_proc.wait(timeout=5)


if __name__ == "__main__":
    try:
        run_scenarios()
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
