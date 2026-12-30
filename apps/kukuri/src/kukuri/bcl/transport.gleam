import kukuri/internal/bcl_https
import kukuri/port/bcl_client.{
  type BclTransportPort, type DnsResolverPort, type PinnedBclRequest,
  BclTransportPort, DnsResolverPort,
}

/// Returns a DNS resolver port backed by parallel Erlang `inet:getaddrs/3`
/// (IPv4 + IPv6, deduplicated) bounded by the caller's remaining deadline.
/// All returned addresses are still validated by `bcl_client` against
/// `mikoshi_kernel.parse_public_ip` before any connection is made (R-15).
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
          bcl_https.send_pinned(req, der_cacerts)
        }),
      )
  }
}
