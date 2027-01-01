import gleam/list
import gleam/option.{None, Some}
import gleam/order
import gleam/string
import gleeunit
import mikoshi_kernel
import mikoshi_kernel/credential

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn identifiers_round_trip_test() {
  let assert Ok(subject) = mikoshi_kernel.new_subject("user-123")
  assert mikoshi_kernel.subject_to_string(subject) == "user-123"

  let assert Ok(client_id) = mikoshi_kernel.new_client_id("client-abc")
  assert mikoshi_kernel.client_id_to_string(client_id) == "client-abc"

  let assert Ok(auth_flow_id) = mikoshi_kernel.new_auth_flow_id("flow-1")
  assert mikoshi_kernel.auth_flow_id_to_string(auth_flow_id) == "flow-1"

  let assert Ok(session_id) = mikoshi_kernel.new_session_id("sess-1")
  assert mikoshi_kernel.session_id_to_string(session_id) == "sess-1"

  let assert Ok(grant_id) = mikoshi_kernel.new_grant_id("grant-1")
  assert mikoshi_kernel.grant_id_to_string(grant_id) == "grant-1"

  let assert Ok(rt_id) = mikoshi_kernel.new_refresh_token_id("rt-1")
  assert mikoshi_kernel.refresh_token_id_to_string(rt_id) == "rt-1"

  let assert Ok(key_id) = mikoshi_kernel.new_key_id("key-2026-01")
  assert mikoshi_kernel.key_id_to_string(key_id) == "key-2026-01"
}

pub fn identifiers_reject_empty_and_untrimmed_whitespace_test() {
  assert mikoshi_kernel.new_subject("")
    == Error(mikoshi_kernel.EmptyIdentifier("subject"))
  assert mikoshi_kernel.new_client_id("   ")
    == Error(mikoshi_kernel.EmptyIdentifier("client_id"))
  assert mikoshi_kernel.new_auth_flow_id(" flow-1")
    == Error(mikoshi_kernel.EmptyIdentifier("auth_flow_id"))
  assert mikoshi_kernel.new_session_id("sess-1\n")
    == Error(mikoshi_kernel.EmptyIdentifier("session_id"))
  assert mikoshi_kernel.new_grant_id("")
    == Error(mikoshi_kernel.EmptyIdentifier("grant_id"))
  assert mikoshi_kernel.new_refresh_token_id("\t")
    == Error(mikoshi_kernel.EmptyIdentifier("refresh_token_id"))
  assert mikoshi_kernel.new_key_id(" key-1 ")
    == Error(mikoshi_kernel.EmptyIdentifier("key_id"))
}

pub fn resource_uri_valid_cases_test() {
  let assert Ok(uri1) =
    mikoshi_kernel.new_resource_uri("https://api.example.com")
  assert mikoshi_kernel.resource_uri_to_string(uri1)
    == "https://api.example.com"

  let assert Ok(uri2) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/v1/items?env=prod")
  assert mikoshi_kernel.resource_uri_to_string(uri2)
    == "https://api.example.com/v1/items?env=prod"

  let assert Ok(uri3) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/items?a=%2F")
  assert mikoshi_kernel.resource_uri_compare(uri1, uri2) == order.Lt
  assert mikoshi_kernel.resource_uri_compare(uri3, uri2) == order.Lt
}

pub fn resource_uri_invalid_cases_test() {
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("http://localhost:8080/api")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("ftp://api.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https:///path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://:8080/path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com:")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com:0/path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com:65536/path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://user:pass@api.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://@api.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com#section")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/a b")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/\n")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/\r")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/\t")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/\u{0000}")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/\u{007F}")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/日本語")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/a\\b")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/\"q\"")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/<tag>")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/a%2")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/a%ZZ")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/[x]")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://-bad.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://bad-.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://a..b.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://bad_host.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://[::1/path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://[bad:ip]/path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://[:::]")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://[1:2:3:4:5:6:7:8:9]")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://999.999.999.999")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://0177.0.0.1")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://127.1")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://2130706433")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://0x7f000001")
}

pub fn issuer_uri_validation_test() {
  let assert Ok(iss1) = mikoshi_kernel.new_issuer_uri("https://id.example.com")
  assert mikoshi_kernel.issuer_uri_to_string(iss1) == "https://id.example.com"
  assert mikoshi_kernel.resource_uri_to_string(
      mikoshi_kernel.issuer_uri_to_resource_uri(iss1),
    )
    == "https://id.example.com"

  let assert Ok(iss2) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com/tenant1")
  assert mikoshi_kernel.issuer_uri_to_string(iss2)
    == "https://id.example.com/tenant1"

  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("http://id.example.com")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com?a=1")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com#frag")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://user@id.example.com")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://@id.example.com")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https:///path")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://:443/path")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com:0")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com/a b")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com/\n")
  let assert Error(mikoshi_kernel.InvalidIssuerUri(_)) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com/\u{0000}")
}

pub fn redirect_uri_validation_test() {
  let assert Ok(https_cb) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com/cb")
  assert mikoshi_kernel.redirect_uri_to_string(https_cb)
    == "https://app.example.com/cb"
  let assert Ok(_) = mikoshi_kernel.new_redirect_uri("http://localhost:8080/cb")
  let assert Ok(_) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1:49152/cb")
  let assert Ok(_) = mikoshi_kernel.new_redirect_uri("http://[::1]:54321/cb")
  let assert Ok(native_single) =
    mikoshi_kernel.new_redirect_uri("com.example.app:/oauth/cb")
  let assert Ok(native_double) =
    mikoshi_kernel.new_redirect_uri("com.example.app://callback")
  assert mikoshi_kernel.redirect_uri_to_string(native_single)
    == "com.example.app:/oauth/cb"
  assert mikoshi_kernel.redirect_uri_to_string(native_double)
    == "com.example.app://callback"

  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("https:///cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("http:///cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("http://app.example.com/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.2/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("http://[::ffff:127.0.0.1]/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("javascript:alert(1)")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("data:text/html,x")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("custom:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("1.example.app:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("a.-b:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("a.b+c:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri(".bad.scheme:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("bad..scheme:/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("com.example.app:")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("com.example.app:relative")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("com.example.app://-bad")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("https://user@app.example.com/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("https://@app.example.com/cb")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com/cb#frag")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com/cb a")
  let assert Error(mikoshi_kernel.InvalidRedirectUri(_)) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com/cb\n")
}

pub fn redirect_uri_loopback_matching_test() {
  let assert Ok(https_cb) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com/cb")
  let assert Ok(https_p1) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com:8443/cb")
  let assert Ok(https_p2) =
    mikoshi_kernel.new_redirect_uri("https://app.example.com:9443/cb")
  let assert Ok(lh_cb) =
    mikoshi_kernel.new_redirect_uri("http://localhost:8080/cb")
  let assert Ok(lh_upper_cb) =
    mikoshi_kernel.new_redirect_uri("http://LOCALHOST:8080/cb")
  let assert Ok(lh_noport) =
    mikoshi_kernel.new_redirect_uri("http://localhost/cb")
  let assert Ok(lh_dyn) =
    mikoshi_kernel.new_redirect_uri("http://localhost:54321/cb")
  let assert Ok(lh_upper_dyn) =
    mikoshi_kernel.new_redirect_uri("http://LOCALHOST:54321/cb")
  let assert Ok(lh_https) =
    mikoshi_kernel.new_redirect_uri("https://localhost:54321/cb")
  let assert Ok(v4_reg) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1:8080/cb")
  let assert Ok(v4_noport) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1/cb")
  let assert Ok(v4_dyn) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1:49152/cb")
  let assert Ok(v4_other_path) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1:49152/other")
  let assert Ok(v4_query) =
    mikoshi_kernel.new_redirect_uri("http://127.0.0.1:49152/cb?x=1")
  let assert Ok(v6_reg) =
    mikoshi_kernel.new_redirect_uri("http://[::1]:8080/cb")
  let assert Ok(v6_noport) = mikoshi_kernel.new_redirect_uri("http://[::1]/cb")
  let assert Ok(v6_dyn) =
    mikoshi_kernel.new_redirect_uri("http://[::1]:54321/cb")
  let assert Ok(v6_full_dyn) =
    mikoshi_kernel.new_redirect_uri("http://[0:0:0:0:0:0:0:1]:54321/cb")

  assert mikoshi_kernel.redirect_uri_matches_registered(https_cb, https_cb)
  assert mikoshi_kernel.redirect_uri_matches_registered(v4_noport, v4_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(v4_reg, v4_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(v6_noport, v6_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(v6_reg, v6_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(v6_reg, v6_full_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(lh_noport, lh_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(lh_noport, lh_upper_dyn)
  assert mikoshi_kernel.redirect_uri_matches_registered(lh_cb, lh_upper_cb)
  assert !mikoshi_kernel.redirect_uri_matches_registered(lh_cb, lh_dyn)
  assert !mikoshi_kernel.redirect_uri_matches_registered(v4_noport, lh_dyn)
  assert !mikoshi_kernel.redirect_uri_matches_registered(v4_noport, v6_dyn)
  assert !mikoshi_kernel.redirect_uri_matches_registered(v4_reg, v4_other_path)
  assert !mikoshi_kernel.redirect_uri_matches_registered(v4_reg, v4_query)
  assert !mikoshi_kernel.redirect_uri_matches_registered(lh_noport, lh_https)
  assert !mikoshi_kernel.redirect_uri_matches_registered(https_p1, https_p2)
}

pub fn backchannel_logout_uri_validation_test() {
  let assert Ok(bcl) =
    mikoshi_kernel.new_backchannel_logout_uri("https://app.example.com/bcl")
  assert mikoshi_kernel.backchannel_logout_uri_to_string(bcl)
    == "https://app.example.com/bcl"

  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("http://app.example.com/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://localhost/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://foo.localhost/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://127.0.0.1/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://127.0.0.2/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://127.1/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://2130706433/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://0x7f000001/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://0177.0.0.1/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://0.0.0.0/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[::1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[0:0:0:0:0:0:0:1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[::]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[::ffff:127.0.0.1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[::ffff:7f00:1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri(
      "https://user@app.example.com/bcl",
    )
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://app.example.com/bcl#f")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://app.example.com/bcl\t")

  // Public IPv4/IPv6 and boundary neighbors outside non-public ranges are allowed.
  let allowed = [
    "https://93.184.216.34/bcl",
    "https://172.15.255.254/bcl",
    "https://172.32.0.1/bcl",
    "https://100.63.255.254/bcl",
    "https://100.128.0.1/bcl",
    "https://192.167.1.1/bcl",
    "https://[2606:2800:220:1:248:1893:25c8:1946]/bcl",
    "https://[::ffff:93.184.216.34]/bcl",
  ]
  list.each(allowed, fn(raw) {
    let assert Ok(_) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  })

  // Private, link-local, metadata, CGNAT, special-use, IPv4-mapped, NAT64, ULA, and .invalid hosts are rejected.
  let disallowed = [
    "https://10.0.0.1/bcl",
    "https://172.16.0.1/bcl",
    "https://172.31.255.254/bcl",
    "https://192.168.1.1/bcl",
    "https://169.254.169.254/bcl",
    "https://[fd00:ec2::254]/bcl",
    "https://[fe80::1]/bcl",
    "https://100.64.0.1/bcl",
    "https://100.127.255.254/bcl",
    "https://192.0.0.1/bcl",
    "https://192.0.2.1/bcl",
    "https://198.18.0.1/bcl",
    "https://198.19.255.254/bcl",
    "https://198.51.100.1/bcl",
    "https://203.0.113.1/bcl",
    "https://224.0.0.1/bcl",
    "https://255.255.255.255/bcl",
    "https://[::ffff:10.0.0.1]/bcl",
    "https://[::ffff:169.254.169.254]/bcl",
    "https://[64:ff9b::169.254.169.254]/bcl",
    "https://[64:ff9b:1::1]/bcl",
    "https://[fc00::1]/bcl",
    "https://[ff02::1]/bcl",
    "https://[2001:db8::1]/bcl",
    "https://[100::1]/bcl",
    "https://invalid/bcl",
    "https://rp.invalid/bcl",
  ]
  list.each(disallowed, fn(raw) {
    let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
      mikoshi_kernel.new_backchannel_logout_uri(raw)
  })
}

pub fn scope_validation_and_predicates_test() {
  let assert Ok(s1) = mikoshi_kernel.new_scope("openid")
  assert mikoshi_kernel.scope_to_string(s1) == "openid"
  let assert Ok(s2) = mikoshi_kernel.new_scope("items:read")
  assert mikoshi_kernel.scope_to_string(s2) == "items:read"
  let assert Ok(s3) = mikoshi_kernel.new_scope("api/v1.read_write-all")
  assert mikoshi_kernel.scope_to_string(s3) == "api/v1.read_write-all"
  let assert Ok(s4) = mikoshi_kernel.new_scope("!#[]~")
  assert mikoshi_kernel.scope_to_string(s4) == "!#[]~"
  assert mikoshi_kernel.scope_compare(s2, s1) == order.Lt

  let assert Ok(profile) = mikoshi_kernel.new_scope("profile")
  let assert Ok(email) = mikoshi_kernel.new_scope("email")
  let assert Ok(address) = mikoshi_kernel.new_scope("address")
  let assert Ok(phone) = mikoshi_kernel.new_scope("phone")
  let assert Ok(offline) = mikoshi_kernel.new_scope("offline_access")

  assert mikoshi_kernel.is_openid_scope(s1)
  assert !mikoshi_kernel.is_openid_scope(profile)
  assert mikoshi_kernel.is_identity_scope(s1)
  assert mikoshi_kernel.is_identity_scope(profile)
  assert mikoshi_kernel.is_identity_scope(email)
  assert mikoshi_kernel.is_identity_scope(address)
  assert mikoshi_kernel.is_identity_scope(phone)
  assert !mikoshi_kernel.is_identity_scope(offline)
  assert !mikoshi_kernel.is_identity_scope(s2)
  assert mikoshi_kernel.is_offline_access_scope(offline)
  assert !mikoshi_kernel.is_offline_access_scope(s1)
  assert !mikoshi_kernel.has_api_scope([
    s1,
    profile,
    email,
    address,
    phone,
    offline,
  ])
  assert mikoshi_kernel.has_api_scope([s1, s2])

  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope(" ")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope(" openid")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("read offline_access admin:all")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("read\toffline_access")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("read\"write")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("read\\write")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("read\nwrite")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("read\u{007F}write")
  let assert Error(mikoshi_kernel.InvalidScope(_)) =
    mikoshi_kernel.new_scope("スコープ")
}

pub fn timestamp_arithmetic_and_comparison_test() {
  assert mikoshi_kernel.timestamp_from_unix_seconds(-1)
    == Error(mikoshi_kernel.NegativeTimestamp(-1))

  let assert Ok(t0) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(t1) = mikoshi_kernel.timestamp_add_seconds(t0, 10)

  assert mikoshi_kernel.timestamp_to_unix_seconds(t1) == 1_700_000_010
  assert mikoshi_kernel.timestamp_diff_seconds(t1, t0) == 10
  assert mikoshi_kernel.timestamp_diff_seconds(t0, t1) == -10
  assert mikoshi_kernel.timestamp_add_seconds(t0, -1_700_000_001)
    == Error(mikoshi_kernel.NegativeTimestamp(-1))

  assert mikoshi_kernel.timestamp_compare(t0, t1) == order.Lt
  assert mikoshi_kernel.timestamp_compare(t1, t0) == order.Gt
  assert mikoshi_kernel.timestamp_compare(t0, t0) == order.Eq
  assert mikoshi_kernel.timestamp_is_before(t0, t1)
  assert mikoshi_kernel.timestamp_is_after(t1, t0)
  assert mikoshi_kernel.timestamp_is_at_or_after(t0, t0)
  assert mikoshi_kernel.timestamp_is_at_or_after(t1, t0)
  assert mikoshi_kernel.timestamp_min(t0, t1) == t0
  assert mikoshi_kernel.timestamp_min(t1, t0) == t0
  assert mikoshi_kernel.timestamp_max(t0, t1) == t1
  assert mikoshi_kernel.timestamp_max(t1, t0) == t1
}

pub fn token_hash_round_trip_and_validation_test() {
  let bytes = <<
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
    22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
  >>
  let assert Ok(hash) = mikoshi_kernel.token_hash_from_bytes(bytes)
  assert mikoshi_kernel.token_hash_to_bytes(hash) == bytes

  let hex = mikoshi_kernel.token_hash_to_hex(hash)
  assert hex
    == "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

  let assert Ok(from_lower) = mikoshi_kernel.token_hash_from_hex(hex)
  assert from_lower == hash

  let assert Ok(from_upper) =
    mikoshi_kernel.token_hash_from_hex(string.uppercase(hex))
  assert from_upper == hash

  assert mikoshi_kernel.token_hash_from_bytes(<<1, 2, 3>>)
    == Error(mikoshi_kernel.InvalidTokenHashLength(
      expected_bytes: 32,
      actual_bytes: 3,
    ))
  assert mikoshi_kernel.token_hash_from_bytes(<<0:255>>)
    == Error(mikoshi_kernel.InvalidTokenHashLength(
      expected_bytes: 32,
      actual_bytes: 32,
    ))
  assert mikoshi_kernel.token_hash_from_hex("abcd")
    == Error(mikoshi_kernel.InvalidTokenHashHex)
  assert mikoshi_kernel.token_hash_from_hex(string.repeat("z", 64))
    == Error(mikoshi_kernel.InvalidTokenHashHex)
}

pub fn composite_credentials_round_trip_and_isolation_test() {
  let assert Ok(fid) = mikoshi_kernel.new_auth_flow_id("flow-abc_123")
  let assert Ok(sid) = mikoshi_kernel.new_session_id("sess-xyz_456")
  let assert Ok(gid) = mikoshi_kernel.new_grant_id("grant-g_789")
  let assert Ok(rtid) = mikoshi_kernel.new_refresh_token_id("rt-r_012")
  let sec = "AbCdEf0123456789-_XYZ"

  // Cookie names
  assert credential.session_cookie_name == "__Host-kukuri_session"
  assert credential.flow_browser_cookie_name(fid)
    == Ok("__Host-kukuri_flow_flow-abc_123")

  // Round-trip all 7 composite credential types
  let assert Ok(fc) = credential.new_flow_browser_cookie(fid, sec)
  let fc_raw = credential.flow_browser_cookie_to_string(fc)
  assert fc_raw == "kfc1.flow-abc_123." <> sec
  assert credential.parse_flow_browser_cookie(fc_raw) == Ok(fc)
  assert credential.flow_browser_cookie_flow_id(fc) == fid
  assert credential.flow_browser_cookie_secret(fc) == sec

  let assert Ok(sc) = credential.new_session_cookie(sid, sec)
  let sc_raw = credential.session_cookie_to_string(sc)
  assert sc_raw == "ksc1.sess-xyz_456." <> sec
  assert credential.parse_session_cookie(sc_raw) == Ok(sc)
  assert credential.parse_optional_session_cookie(Some(sc_raw)) == Some(sc)
  assert credential.parse_optional_session_cookie(None) == None
  assert credential.parse_optional_session_cookie(Some(fc_raw)) == None
  assert credential.session_cookie_session_id(sc) == sid
  assert credential.session_cookie_secret(sc) == sec

  let assert Ok(pu) = credential.new_par_request_uri(fid, sec)
  let pu_raw = credential.par_request_uri_to_string(pu)
  assert pu_raw == "urn:ietf:params:oauth:request_uri:kpr1.flow-abc_123." <> sec
  assert credential.parse_par_request_uri(pu_raw) == Ok(pu)
  assert credential.par_request_uri_flow_id(pu) == fid
  assert credential.par_request_uri_secret(pu) == sec

  let assert Ok(lv) = credential.new_login_verifier(fid, sec)
  let lv_raw = credential.login_verifier_to_string(lv)
  assert lv_raw == "klv1.flow-abc_123." <> sec
  assert credential.parse_login_verifier(lv_raw) == Ok(lv)
  assert credential.login_verifier_flow_id(lv) == fid
  assert credential.login_verifier_secret(lv) == sec

  let assert Ok(cc) = credential.new_consent_csrf_token(fid, sec)
  let cc_raw = credential.consent_csrf_token_to_string(cc)
  assert cc_raw == "kcc1.flow-abc_123." <> sec
  assert credential.parse_consent_csrf_token(cc_raw) == Ok(cc)
  assert credential.consent_csrf_token_flow_id(cc) == fid
  assert credential.consent_csrf_token_secret(cc) == sec

  let assert Ok(ac) = credential.new_authorization_code(fid, sec)
  let ac_raw = credential.authorization_code_to_string(ac)
  assert ac_raw == "kac1.flow-abc_123." <> sec
  assert credential.parse_authorization_code(ac_raw) == Ok(ac)
  assert credential.authorization_code_flow_id(ac) == fid
  assert credential.authorization_code_secret(ac) == sec

  let assert Ok(rt) = credential.new_refresh_token(gid, rtid, sec)
  let rt_raw = credential.refresh_token_to_string(rt)
  assert rt_raw == "krt1.grant-g_789.rt-r_012." <> sec
  assert credential.parse_refresh_token(rt_raw) == Ok(rt)
  assert credential.refresh_token_grant_id(rt) == gid
  assert credential.refresh_token_id(rt) == rtid
  assert credential.refresh_token_secret(rt) == sec

  // Cross-prefix confusion is strictly rejected across all parsers
  assert credential.parse_flow_browser_cookie(sc_raw)
    == Error(credential.InvalidCredentialFormat("flow_browser_cookie"))
  assert credential.parse_session_cookie(fc_raw)
    == Error(credential.InvalidCredentialFormat("session_cookie"))
  assert credential.parse_par_request_uri(ac_raw)
    == Error(credential.InvalidCredentialFormat("par_request_uri"))
  assert credential.parse_login_verifier(cc_raw)
    == Error(credential.InvalidCredentialFormat("login_verifier"))
  assert credential.parse_consent_csrf_token(lv_raw)
    == Error(credential.InvalidCredentialFormat("consent_csrf_token"))
  assert credential.parse_authorization_code(pu_raw)
    == Error(credential.InvalidCredentialFormat("authorization_code"))
  assert credential.parse_refresh_token(fc_raw)
    == Error(credential.InvalidCredentialFormat("refresh_token"))

  // Invalid segments: dot, empty, space, semicolon, quote, non-ASCII, >128 bytes
  let assert Ok(dot_fid) = mikoshi_kernel.new_auth_flow_id("flow.bad")
  assert credential.flow_browser_cookie_name(dot_fid)
    == Error(credential.InvalidCredentialSegment("auth_flow_id"))
  assert credential.new_flow_browser_cookie(dot_fid, sec)
    == Error(credential.InvalidCredentialSegment("auth_flow_id"))
  assert credential.new_flow_browser_cookie(fid, "bad.secret")
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_flow_browser_cookie(fid, "")
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_flow_browser_cookie(fid, "bad secret")
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_flow_browser_cookie(fid, "bad;secret")
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_flow_browser_cookie(fid, "bad\"secret")
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_flow_browser_cookie(fid, "日本語")
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_flow_browser_cookie(fid, string.repeat("a", 129))
    == Error(credential.InvalidCredentialSegment("secret"))
  let assert Ok(_) =
    credential.new_flow_browser_cookie(fid, string.repeat("a", 128))
  assert credential.parse_flow_browser_cookie(fc_raw <> ".extra")
    == Error(credential.InvalidCredentialFormat("flow_browser_cookie"))
  assert credential.parse_refresh_token("krt1.grant-g_789.rt-r_012")
    == Error(credential.InvalidCredentialFormat("refresh_token"))

  // Wave 1 review additions: invalid IDs, parse-time segment chars, segment counts, bare prefix, empty optional, oversized raw
  let assert Ok(bad_gid) = mikoshi_kernel.new_grant_id("grant.bad")
  let assert Ok(bad_rtid) = mikoshi_kernel.new_refresh_token_id("rt;bad")
  assert credential.new_refresh_token(bad_gid, rtid, sec)
    == Error(credential.InvalidCredentialSegment("grant_id"))
  assert credential.new_refresh_token(gid, bad_rtid, sec)
    == Error(credential.InvalidCredentialSegment("refresh_token_id"))
  assert credential.parse_session_cookie("ksc1.bad;id." <> sec)
    == Error(credential.InvalidCredentialSegment("session_id"))
  assert credential.parse_refresh_token("krt1.g1.rt;1." <> sec)
    == Error(credential.InvalidCredentialSegment("refresh_token_id"))
  assert credential.parse_refresh_token("krt1.g1.rt1." <> sec <> ".extra")
    == Error(credential.InvalidCredentialFormat("refresh_token"))
  assert credential.parse_flow_browser_cookie(rt_raw)
    == Error(credential.InvalidCredentialFormat("flow_browser_cookie"))
  assert credential.parse_par_request_uri("kpr1.flow-1." <> sec)
    == Error(credential.InvalidCredentialFormat("par_request_uri"))
  assert credential.parse_optional_session_cookie(Some("")) == None
  assert credential.parse_flow_browser_cookie(
      "kfc1.flow-1." <> string.repeat("a", 505),
    )
    == Error(credential.InvalidCredentialFormat("flow_browser_cookie"))
  assert credential.parse_session_cookie(
      "ksc1.sess-1." <> string.repeat("a", 505),
    )
    == Error(credential.InvalidCredentialFormat("session_cookie"))
  assert credential.parse_refresh_token(
      "krt1.g1.rt1." <> string.repeat("a", 505),
    )
    == Error(credential.InvalidCredentialFormat("refresh_token"))
  // Exact max_raw_bytes boundary: 512 bytes passes length cap (fails segment length), 513 fails format cap.
  assert credential.parse_flow_browser_cookie(
      "kfc1.flow-1." <> string.repeat("a", 500),
    )
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.parse_flow_browser_cookie(
      "kfc1.flow-1." <> string.repeat("a", 501),
    )
    == Error(credential.InvalidCredentialFormat("flow_browser_cookie"))
}

pub fn issuer_origin_matches_test() {
  let assert Ok(iss) =
    mikoshi_kernel.new_issuer_uri("https://auth.example.com/tenant1")
  let assert Ok(iss_443) =
    mikoshi_kernel.new_issuer_uri("https://auth.example.com:443/tenant1")
  let assert Ok(iss_8443) =
    mikoshi_kernel.new_issuer_uri("https://auth.example.com:8443")

  assert mikoshi_kernel.issuer_origin_matches(iss, "https://auth.example.com")
  assert mikoshi_kernel.issuer_origin_matches(iss, "HTTPS://AUTH.EXAMPLE.COM")
  assert mikoshi_kernel.issuer_origin_matches(
    iss,
    "https://auth.example.com:443",
  )
  assert mikoshi_kernel.issuer_origin_matches(
    iss_443,
    "https://auth.example.com",
  )
  assert mikoshi_kernel.issuer_origin_matches(
    iss_8443,
    "https://auth.example.com:8443",
  )

  assert !mikoshi_kernel.issuer_origin_matches(
    iss_8443,
    "https://auth.example.com",
  )
  assert !mikoshi_kernel.issuer_origin_matches(
    iss,
    "https://auth.example.com:8443",
  )
  assert !mikoshi_kernel.issuer_origin_matches(iss, "https://blog.example.com")
  assert !mikoshi_kernel.issuer_origin_matches(iss, "http://auth.example.com")
  assert !mikoshi_kernel.issuer_origin_matches(iss, "https://auth.example.com/")
  assert !mikoshi_kernel.issuer_origin_matches(
    iss,
    "https://auth.example.com/tenant1",
  )
  assert !mikoshi_kernel.issuer_origin_matches(iss, "null")
  assert !mikoshi_kernel.issuer_origin_matches(iss, "")
  assert !mikoshi_kernel.issuer_origin_matches(iss, " https://auth.example.com")
}

pub fn public_ip_address_validation_test() {
  let assert Ok(v4) = mikoshi_kernel.parse_public_ip("93.184.216.34")
  assert mikoshi_kernel.public_ip_to_string(v4) == "93.184.216.34"
  assert mikoshi_kernel.public_ip_to_uri_host(v4) == "93.184.216.34"
  assert !mikoshi_kernel.public_ip_is_ipv6(v4)

  let assert Ok(v6) =
    mikoshi_kernel.parse_public_ip("[2606:2800:0220:0001:0248:1893:25C8:1946]")
  assert mikoshi_kernel.public_ip_to_string(v6)
    == "2606:2800:220:1:248:1893:25c8:1946"
  assert mikoshi_kernel.public_ip_to_uri_host(v6)
    == "[2606:2800:220:1:248:1893:25c8:1946]"
  assert mikoshi_kernel.public_ip_is_ipv6(v6)

  let assert Ok(v6_unbracketed) =
    mikoshi_kernel.parse_public_ip("2606:2800:220:1:248:1893:25c8:1946")
  assert v6_unbracketed == v6

  // Public IPv4-mapped IPv6, NAT64 targeting public IPv4, public 6to4, and just past 3fff::/20 are accepted.
  let assert Ok(_) = mikoshi_kernel.parse_public_ip("::ffff:93.184.216.34")
  let assert Ok(_) = mikoshi_kernel.parse_public_ip("64:ff9b::93.184.216.34")
  let assert Ok(_) = mikoshi_kernel.parse_public_ip("2002:5db8:d822::1")
  let assert Ok(_) = mikoshi_kernel.parse_public_ip("3fff:1000::1")

  // Non-public IPv4 and IPv6 ranges are strictly rejected.
  let non_public = [
    "0.0.0.0", "0.255.255.255", "10.0.0.1", "100.64.0.1", "100.127.255.254",
    "127.0.0.1", "127.255.255.254", "169.254.169.254", "172.16.0.1",
    "172.31.255.254", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
    "198.18.0.1", "198.19.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
    "240.0.0.1", "255.255.255.255", "::", "::1", "::192.168.1.1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
    "::ffff:0:169.254.169.254", "::ffff:0:127.0.0.1", "::ffff:0:93.184.216.34",
    "64:ff9b::169.254.169.254", "64:ff9b:1::1", "100::1", "2001::1", "2001:2::1",
    "2001:db8::1", "2002:7f00:1::", "2002:a00:1::", "3fff::1", "3fff:fff::1",
    "fc00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
  ]
  list.each(non_public, fn(raw) {
    assert mikoshi_kernel.parse_public_ip(raw)
      == Error(mikoshi_kernel.NonPublicIpAddress)
  })

  // Malformed, whitespace-padded, DNS, and alternative-radix forms are rejected.
  let invalid = [
    "", " 93.184.216.34", "93.184.216.34 ", "example.com", "127.1", "0177.0.0.1",
    "2130706433", "0x7f000001", "[93.184.216.34]", "[::1", "::1]",
    "93.184.216.256",
  ]
  list.each(invalid, fn(raw) {
    assert mikoshi_kernel.parse_public_ip(raw)
      == Error(mikoshi_kernel.InvalidIpAddress)
  })

  // BCL URI validation also rejects the newly added non-public ranges.
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://192.88.99.1/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[2001::1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[2001:2::1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[2002:7f00:1::]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri(
      "https://[::ffff:0:169.254.169.254]/bcl",
    )
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri(
      "https://[::ffff:0:127.0.0.1]/bcl",
    )
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri(
      "https://[::ffff:0:93.184.216.34]/bcl",
    )
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[3fff::1]/bcl")
  let assert Error(mikoshi_kernel.InvalidBackChannelLogoutUri(_)) =
    mikoshi_kernel.new_backchannel_logout_uri("https://[3fff:fff::1]/bcl")
}

pub fn phase2_credentials_roundtrip_and_cross_prefix_test() {
  let assert Ok(aid) = mikoshi_kernel.new_login_attempt_id("att-42")
  assert mikoshi_kernel.login_attempt_id_to_string(aid) == "att-42"
  let assert Ok(tid) = mikoshi_kernel.new_onboarding_ticket_id("inv-99")
  assert mikoshi_kernel.onboarding_ticket_id_to_string(tid) == "inv-99"

  assert credential.invite_staging_cookie_name == "__Host-yata_invite"
  assert credential.login_attempt_cookie_name(aid)
    == Ok("__Host-yata_login_att-42")

  let assert Ok(cookie) =
    credential.new_login_attempt_cookie(aid, "sec_0123456789abcdef")
  let cookie_wire = credential.login_attempt_cookie_to_string(cookie)
  assert cookie_wire == "yac1.att-42.sec_0123456789abcdef"
  assert credential.parse_login_attempt_cookie(cookie_wire) == Ok(cookie)

  let assert Ok(state) =
    credential.new_login_state_token(aid, "st_0123456789abcdef")
  let state_wire = credential.login_state_token_to_string(state)
  assert state_wire == "yas1.att-42.st_0123456789abcdef"
  assert credential.parse_login_state_token(state_wire) == Ok(state)

  let assert Ok(ticket) =
    credential.new_onboarding_ticket(tid, "tk_0123456789abcdef")
  let ticket_wire = credential.onboarding_ticket_to_string(ticket)
  assert ticket_wire == "mit1.inv-99.tk_0123456789abcdef"
  assert credential.parse_onboarding_ticket(ticket_wire) == Ok(ticket)

  // Cross-prefix rejection.
  assert credential.parse_login_attempt_cookie(state_wire)
    == Error(credential.InvalidCredentialFormat("login_attempt_cookie"))
  assert credential.parse_login_state_token(ticket_wire)
    == Error(credential.InvalidCredentialFormat("login_state_token"))
  assert credential.parse_onboarding_ticket(cookie_wire)
    == Error(credential.InvalidCredentialFormat("onboarding_ticket"))

  // Rejects oversized and non-segment characters.
  let long_seg = string.repeat("a", 129)
  assert credential.new_onboarding_ticket(tid, long_seg)
    == Error(credential.InvalidCredentialSegment("secret"))
  assert credential.new_login_attempt_cookie(aid, "bad.secret")
    == Error(credential.InvalidCredentialSegment("secret"))
}
