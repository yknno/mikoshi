import gleam/bit_array
import gleam/http/request.{type Request}
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri/internal/http/wire.{type ParsedParams}
import mikoshi_kernel.{type ClientId}

pub type ExtractedClientAuth {
  ExtractedClientAuth(
    client_id: ClientId,
    raw_client_secret: Option(String),
    used_basic_header: Bool,
  )
}

pub type ClientAuthParseError {
  InvalidBasicHeader
  DualClientCredentials
  MissingOrInvalidClientId
}

/// Extracts client credentials from `Authorization: Basic ...` (RFC 6749 §2.3.1
/// form-url-decoded) or `application/x-www-form-urlencoded` body fields,
/// rejecting duplicate `Authorization` headers and dual credentials.
pub fn extract(
  req: Request(String),
  params: ParsedParams,
) -> Result(ExtractedClientAuth, ClientAuthParseError) {
  use auth_header_opt <- result.try(
    wire.get_single_header(req, "authorization")
    |> result.replace_error(InvalidBasicHeader),
  )
  let body_client_id_opt = case wire.get_unique_param(params, "client_id") {
    Ok(v) -> Ok(v)
    Error(Nil) -> Error(MissingOrInvalidClientId)
  }
  let has_body_secret = wire.has_param(params, "client_secret")
  case auth_header_opt {
    Some(auth_header) -> {
      use _ <- result.try(case has_body_secret {
        True -> Error(DualClientCredentials)
        False -> Ok(Nil)
      })
      use #(basic_id, basic_secret) <- result.try(parse_basic_header(
        auth_header,
      ))
      use body_cid <- result.try(body_client_id_opt)
      use _ <- result.try(case body_cid {
        None -> Ok(Nil)
        Some(raw_body_id) ->
          case raw_body_id == mikoshi_kernel.client_id_to_string(basic_id) {
            True -> Ok(Nil)
            False -> Error(DualClientCredentials)
          }
      })
      Ok(ExtractedClientAuth(
        client_id: basic_id,
        raw_client_secret: Some(basic_secret),
        used_basic_header: True,
      ))
    }
    None -> {
      use body_cid <- result.try(body_client_id_opt)
      use raw_cid <- result.try(case body_cid {
        Some(c) -> Ok(c)
        None -> Error(MissingOrInvalidClientId)
      })
      use _ <- result.try(case wire.is_valid_vschar_bounded(raw_cid, 256) {
        True -> Ok(Nil)
        False -> Error(MissingOrInvalidClientId)
      })
      use client_id <- result.try(
        mikoshi_kernel.new_client_id(raw_cid)
        |> result.replace_error(MissingOrInvalidClientId),
      )
      use raw_secret <- result.try(
        wire.get_unique_param(params, "client_secret")
        |> result.replace_error(MissingOrInvalidClientId),
      )
      Ok(ExtractedClientAuth(
        client_id: client_id,
        raw_client_secret: raw_secret,
        used_basic_header: False,
      ))
    }
  }
}

fn parse_basic_header(
  header: String,
) -> Result(#(ClientId, String), ClientAuthParseError) {
  let bytes = <<header:utf8>>
  case bit_array.byte_size(bytes) > 6 && bit_array.byte_size(bytes) <= 2048 {
    False -> Error(InvalidBasicHeader)
    True -> {
      use scheme_bytes <- result.try(
        bit_array.slice(bytes, 0, 6) |> result.replace_error(InvalidBasicHeader),
      )
      use scheme <- result.try(
        bit_array.to_string(scheme_bytes)
        |> result.replace_error(InvalidBasicHeader),
      )
      use _ <- result.try(case string.lowercase(scheme) == "basic " {
        True -> Ok(Nil)
        False -> Error(InvalidBasicHeader)
      })
      let rest_len = bit_array.byte_size(bytes) - 6
      use rest_bytes <- result.try(
        bit_array.slice(bytes, 6, rest_len)
        |> result.replace_error(InvalidBasicHeader),
      )
      use raw_b64 <- result.try(
        bit_array.to_string(rest_bytes)
        |> result.replace_error(InvalidBasicHeader),
      )
      use _ <- result.try(
        case raw_b64 != "" && !wire.invalid_utf8_or_whitespace(raw_b64) {
          True -> Ok(Nil)
          False -> Error(InvalidBasicHeader)
        },
      )
      use decoded_bytes <- result.try(
        bit_array.base64_decode(raw_b64)
        |> result.replace_error(InvalidBasicHeader),
      )
      use decoded <- result.try(
        bit_array.to_string(decoded_bytes)
        |> result.replace_error(InvalidBasicHeader),
      )
      use #(id_enc, secret_enc) <- result.try(
        string.split_once(decoded, ":")
        |> result.replace_error(InvalidBasicHeader),
      )
      use raw_id <- result.try(
        wire.decode_form_urlencoded_component(id_enc)
        |> result.replace_error(InvalidBasicHeader),
      )
      use raw_secret <- result.try(
        wire.decode_form_urlencoded_component(secret_enc)
        |> result.replace_error(InvalidBasicHeader),
      )
      use _ <- result.try(case wire.is_valid_vschar_bounded(raw_id, 256) {
        True -> Ok(Nil)
        False -> Error(InvalidBasicHeader)
      })
      use client_id <- result.try(
        mikoshi_kernel.new_client_id(raw_id)
        |> result.replace_error(InvalidBasicHeader),
      )
      Ok(#(client_id, raw_secret))
    }
  }
}
