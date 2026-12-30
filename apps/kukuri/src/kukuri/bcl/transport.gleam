import kukuri/internal/bcl_https
import kukuri/port/bcl_client.{
  type BclTransportPort, type DnsResolverPort, type PinnedBclRequest,
  BclTransportPort, DnsResolverPort,
}
import mikoshi_kernel

/// Returns a DNS resolver port backed by Erlang `inet:getaddrs/2` (IPv4 + IPv6,
/// deduplicated). All returned addresses are still validated by `bcl_client`
/// against `mikoshi_kernel.parse_public_ip` before any connection is made (R-15).
pub fn erlang_dns_resolver() -> DnsResolverPort {
  DnsResolverPort(resolve_host: bcl_https.resolve_host)
}

/// Returns an R-15 SSRF-safe pinned HTTPS transport port trusting the OS root
/// CA bundle loaded via OTP `public_key:cacerts_get/0`.
pub fn erlang_https_transport() -> Result(BclTransportPort, String) {
  case bcl_https.system_cacerts() {
    Ok(certs) -> erlang_https_transport_with_der_cacerts(certs)
    Error(reason) -> Error(reason)
  }
}

/// Returns an R-15 SSRF-safe pinned HTTPS transport port trusting the provided
/// non-empty list of DER-encoded CA certificates.
pub fn erlang_https_transport_with_der_cacerts(
  der_cacerts: List(BitArray),
) -> Result(BclTransportPort, String) {
  case der_cacerts {
    [] -> Error("empty_ca_bundle")
    _ ->
      Ok(
        BclTransportPort(send_pinned_https: fn(req: PinnedBclRequest) {
          bcl_https.send_raw(
            bcl_https.RawPinnedRequest(
              ip: mikoshi_kernel.public_ip_to_string(bcl_client.pinned_ip(req)),
              tls_server_name: bcl_client.tls_server_name(req),
              tls_server_is_dns_name: bcl_client.tls_server_is_dns_name(req),
              port: bcl_client.request_port(req),
              path_and_query: bcl_client.request_path_and_query(req),
              headers: bcl_client.request_headers(req),
              body: bcl_client.request_body(req),
              timeout_ms: bcl_client.request_timeout_ms(req),
              max_response_bytes: bcl_client.request_max_response_bytes(req),
            ),
            der_cacerts,
          )
        }),
      )
  }
}
