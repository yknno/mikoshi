import gleam/bit_array
import gleam/list
import gleam/order
import gleam/string

/// Strips ASCII NUL and C0/DEL/C1 control characters (`0x00..0x1F`, `0x7F..0x9F`),
/// trims surrounding whitespace, substitutes `"unspecified_error"` when empty,
/// and truncates cleanly on UTF-8 codepoint boundaries so the result is
/// guaranteed to occupy `1..max_bytes` UTF-8 bytes (assuming `max_bytes >= 17`).
pub fn sanitize_error_reason(raw: String, max_bytes: Int) -> String {
  let cleaned =
    string.to_utf_codepoints(raw)
    |> list.filter(fn(cp) {
      let code = string.utf_codepoint_to_int(cp)
      code > 0x1F && { code < 0x7F || code > 0x9F }
    })
    |> string.from_utf_codepoints
  let trimmed = string.trim(cleaned)
  case trimmed {
    "" -> "unspecified_error"
    non_empty -> truncate_utf8_bytes(non_empty, max_bytes)
  }
}

/// Truncates `input` cleanly on UTF-8 codepoint boundaries so the encoded byte
/// length is `<= max_bytes`.
pub fn truncate_utf8_bytes(input: String, max_bytes: Int) -> String {
  case max_bytes <= 0 {
    True -> ""
    False -> {
      let encoded = <<input:utf8>>
      case bit_array.byte_size(encoded) <= max_bytes {
        True -> input
        False ->
          do_truncate(string.to_utf_codepoints(input), max_bytes, 0, [])
          |> list.reverse
          |> string.from_utf_codepoints
      }
    }
  }
}

fn do_truncate(
  codepoints: List(UtfCodepoint),
  max_bytes: Int,
  used: Int,
  acc: List(UtfCodepoint),
) -> List(UtfCodepoint) {
  case codepoints {
    [] -> acc
    [cp, ..rest] -> {
      let cp_bytes = utf8_codepoint_byte_size(string.utf_codepoint_to_int(cp))
      case used + cp_bytes > max_bytes {
        True -> acc
        False -> do_truncate(rest, max_bytes, used + cp_bytes, [cp, ..acc])
      }
    }
  }
}

fn utf8_codepoint_byte_size(code: Int) -> Int {
  case code {
    c if c <= 0x7F -> 1
    c if c <= 0x7FF -> 2
    c if c <= 0xFFFF -> 3
    _ -> 4
  }
}

/// Byte-for-byte UTF-8 comparison matching PostgreSQL `COLLATE "C"` ordering.
pub fn compare_utf8_bytes(a: String, b: String) -> order.Order {
  compare_bit_arrays(<<a:utf8>>, <<b:utf8>>)
}

fn compare_bit_arrays(a: BitArray, b: BitArray) -> order.Order {
  case a, b {
    <<>>, <<>> -> order.Eq
    <<>>, _ -> order.Lt
    _, <<>> -> order.Gt
    <<x:8, rest_a:bits>>, <<y:8, rest_b:bits>> ->
      case x < y, x > y {
        True, _ -> order.Lt
        _, True -> order.Gt
        False, False -> compare_bit_arrays(rest_a, rest_b)
      }
    _, _ -> order.Eq
  }
}

pub fn contains_nul(input: String) -> Bool {
  string.contains(input, "\u{0000}")
}

pub fn utf8_byte_size(input: String) -> Int {
  bit_array.byte_size(<<input:utf8>>)
}
