//// Pure Gleam RFC 8949 definite-length CBOR decoder for WebAuthn validation.
//// Intentionally bounded in input size, nesting depth, and collection length
//// with zero Erlang FFI.

import gleam/bit_array
import gleam/list
import gleam/result

pub const max_input_bytes = 16_384

pub const max_depth = 8

pub const max_collection_len = 64

const max_signed_i64 = 9_223_372_036_854_775_807

pub type CborValue {
  CborInt(Int)
  CborBytes(BitArray)
  CborText(String)
  CborArray(List(CborValue))
  CborMap(List(#(CborValue, CborValue)))
  CborBool(Bool)
  CborNull
}

pub type CborError {
  EmptyInput
  TruncatedInput
  IndefiniteLengthUnsupported
  UnsupportedSimpleOrFloat
  InputTooLarge
  MaxDepthExceeded
  CollectionTooLarge
  TrailingBytes
  InvalidUtf8Text
  DuplicateMapKey
  NonCanonicalEncoding
  UnsupportedTag
  MalformedHeader
}

/// Decodes a single CBOR data item, rejecting trailing bytes.
pub fn decode(data: BitArray) -> Result(CborValue, CborError) {
  use #(value, rest) <- result.try(decode_prefix(data))
  case bit_array.byte_size(rest) == 0 {
    True -> Ok(value)
    False -> Error(TrailingBytes)
  }
}

/// Decodes a single CBOR data item from the beginning of `data` and returns
/// the remaining unparsed bytes.
pub fn decode_prefix(
  data: BitArray,
) -> Result(#(CborValue, BitArray), CborError) {
  case bit_array.byte_size(data) {
    0 -> Error(EmptyInput)
    n if n > max_input_bytes -> Error(InputTooLarge)
    _ -> decode_item(data, 0)
  }
}

fn decode_item(
  data: BitArray,
  depth: Int,
) -> Result(#(CborValue, BitArray), CborError) {
  case depth > max_depth {
    True -> Error(MaxDepthExceeded)
    False ->
      case data {
        <<>> -> Error(TruncatedInput)
        <<major:unsigned-size(3), info:unsigned-size(5), rest:bits>> ->
          decode_major(major, info, rest, depth)
        _ -> Error(TruncatedInput)
      }
  }
}

fn decode_major(
  major: Int,
  info: Int,
  rest: BitArray,
  depth: Int,
) -> Result(#(CborValue, BitArray), CborError) {
  case major {
    0 -> {
      use #(arg, tail) <- result.try(read_uint(info, rest))
      case arg >= 0 && arg <= max_signed_i64 {
        True -> Ok(#(CborInt(arg), tail))
        False -> Error(InputTooLarge)
      }
    }
    1 -> {
      use #(arg, tail) <- result.try(read_uint(info, rest))
      case arg >= 0 && arg <= max_signed_i64 {
        True -> Ok(#(CborInt(-1 - arg), tail))
        False -> Error(InputTooLarge)
      }
    }
    2 -> {
      use #(len, tail) <- result.try(read_uint(info, rest))
      use #(bytes, after) <- result.try(take_bytes(tail, len))
      Ok(#(CborBytes(bytes), after))
    }
    3 -> {
      use #(len, tail) <- result.try(read_uint(info, rest))
      use #(bytes, after) <- result.try(take_bytes(tail, len))
      case bit_array.to_string(bytes) {
        Ok(text) -> Ok(#(CborText(text), after))
        Error(Nil) -> Error(InvalidUtf8Text)
      }
    }
    4 ->
      case depth >= max_depth {
        True -> Error(MaxDepthExceeded)
        False -> {
          use #(len, tail) <- result.try(read_uint(info, rest))
          case len >= 0 && len <= max_collection_len {
            False -> Error(CollectionTooLarge)
            True -> decode_array(tail, len, depth + 1, [])
          }
        }
      }
    5 ->
      case depth >= max_depth {
        True -> Error(MaxDepthExceeded)
        False -> {
          use #(len, tail) <- result.try(read_uint(info, rest))
          case len >= 0 && len <= max_collection_len {
            False -> Error(CollectionTooLarge)
            True -> decode_map(tail, len, depth + 1, [])
          }
        }
      }
    6 -> Error(UnsupportedTag)
    7 -> decode_simple(info, rest)
    _ -> Error(UnsupportedSimpleOrFloat)
  }
}

fn read_uint(info: Int, rest: BitArray) -> Result(#(Int, BitArray), CborError) {
  case info {
    n if n >= 0 && n <= 23 -> Ok(#(n, rest))
    24 ->
      case rest {
        <<n:unsigned-size(8), tail:bits>> if n >= 24 -> Ok(#(n, tail))
        <<_:unsigned-size(8), _:bits>> -> Error(NonCanonicalEncoding)
        _ -> Error(TruncatedInput)
      }
    25 ->
      case rest {
        <<n:unsigned-big-size(16), tail:bits>> if n >= 256 -> Ok(#(n, tail))
        <<_:unsigned-big-size(16), _:bits>> -> Error(NonCanonicalEncoding)
        _ -> Error(TruncatedInput)
      }
    26 ->
      case rest {
        <<n:unsigned-big-size(32), tail:bits>> if n >= 65_536 -> Ok(#(n, tail))
        <<_:unsigned-big-size(32), _:bits>> -> Error(NonCanonicalEncoding)
        _ -> Error(TruncatedInput)
      }
    27 ->
      case rest {
        <<n:unsigned-big-size(64), tail:bits>> if n >= 4_294_967_296 ->
          Ok(#(n, tail))
        <<n:unsigned-big-size(64), _:bits>> if n >= 0 ->
          Error(NonCanonicalEncoding)
        _ -> Error(TruncatedInput)
      }
    28 | 29 | 30 -> Error(MalformedHeader)
    31 -> Error(IndefiniteLengthUnsupported)
    _ -> Error(MalformedHeader)
  }
}

fn take_bytes(
  data: BitArray,
  len: Int,
) -> Result(#(BitArray, BitArray), CborError) {
  case len < 0 || len > max_input_bytes {
    True -> Error(InputTooLarge)
    False -> {
      let available = bit_array.byte_size(data)
      case len > available {
        True -> Error(TruncatedInput)
        False ->
          case bit_array.slice(data, 0, len) {
            Error(Nil) -> Error(TruncatedInput)
            Ok(slice) ->
              case bit_array.slice(data, len, available - len) {
                Error(Nil) -> Error(TruncatedInput)
                Ok(tail) -> Ok(#(slice, tail))
              }
          }
      }
    }
  }
}

fn decode_array(
  data: BitArray,
  remaining: Int,
  depth: Int,
  acc: List(CborValue),
) -> Result(#(CborValue, BitArray), CborError) {
  case remaining {
    0 -> Ok(#(CborArray(list.reverse(acc)), data))
    _ -> {
      use #(item, tail) <- result.try(decode_item(data, depth))
      decode_array(tail, remaining - 1, depth, [item, ..acc])
    }
  }
}

fn decode_map(
  data: BitArray,
  remaining: Int,
  depth: Int,
  acc: List(#(CborValue, CborValue)),
) -> Result(#(CborValue, BitArray), CborError) {
  case remaining {
    0 -> Ok(#(CborMap(list.reverse(acc)), data))
    _ -> {
      use #(k, after_k) <- result.try(decode_item(data, depth))
      case list.any(acc, fn(pair) { pair.0 == k }) {
        True -> Error(DuplicateMapKey)
        False -> {
          use #(v, after_v) <- result.try(decode_item(after_k, depth))
          decode_map(after_v, remaining - 1, depth, [#(k, v), ..acc])
        }
      }
    }
  }
}

fn decode_simple(
  info: Int,
  rest: BitArray,
) -> Result(#(CborValue, BitArray), CborError) {
  case info {
    20 -> Ok(#(CborBool(False), rest))
    21 -> Ok(#(CborBool(True), rest))
    22 -> Ok(#(CborNull, rest))
    31 -> Error(IndefiniteLengthUnsupported)
    _ -> Error(UnsupportedSimpleOrFloat)
  }
}
