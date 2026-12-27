import gleam/dict.{type Dict}
import gleam/json.{type Json}
import mikoshi_contracts.{type ClaimValue}

pub fn claims_to_json(claims_map: Dict(String, ClaimValue)) -> Json {
  json.dict(claims_map, fn(k) { k }, claim_value_to_json)
}

pub fn claim_value_to_json(value: ClaimValue) -> Json {
  case value {
    mikoshi_contracts.StringClaim(s) -> json.string(s)
    mikoshi_contracts.IntClaim(i) -> json.int(i)
    mikoshi_contracts.FloatClaim(f) -> json.float(f)
    mikoshi_contracts.BoolClaim(b) -> json.bool(b)
    mikoshi_contracts.ListClaim(items) -> json.array(items, claim_value_to_json)
    mikoshi_contracts.ObjectClaim(obj) ->
      json.dict(obj, fn(k) { k }, claim_value_to_json)
    mikoshi_contracts.NullClaim -> json.null()
  }
}
