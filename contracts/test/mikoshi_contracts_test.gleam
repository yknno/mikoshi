import gleam/dict
import gleam/option.{None, Some}
import gleeunit
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn claim_material_valid_nested_claims_test() {
  let claims =
    dict.from_list([
      #("email", mikoshi_contracts.StringClaim("alice@example.com")),
      #("email_verified", mikoshi_contracts.BoolClaim(True)),
      #("tier", mikoshi_contracts.IntClaim(2)),
      #("score", mikoshi_contracts.FloatClaim(0.75)),
      #("note", mikoshi_contracts.NullClaim),
      #(
        "roles",
        mikoshi_contracts.ListClaim([
          mikoshi_contracts.StringClaim("admin"),
          mikoshi_contracts.ObjectClaim(
            dict.from_list([#("tenant", mikoshi_contracts.StringClaim("t1"))]),
          ),
        ]),
      ),
      #(
        "profile",
        mikoshi_contracts.ObjectClaim(
          dict.from_list([#("locale", mikoshi_contracts.StringClaim("ja-JP"))]),
        ),
      ),
    ])

  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, claims)
  assert mikoshi_contracts.claim_material_schema_version(material) == 1
  assert mikoshi_contracts.claim_material_claims(material) == claims

  let assert Ok(restored) =
    mikoshi_contracts.claim_material_from_stored(1, claims)
  assert restored == material
}

pub fn claim_material_rejects_invalid_schema_version_and_keys_test() {
  let empty = dict.new()
  assert mikoshi_contracts.new_claim_material(0, empty)
    == Error(mikoshi_contracts.InvalidSchemaVersion(0))
  assert mikoshi_contracts.new_claim_material(-2, empty)
    == Error(mikoshi_contracts.InvalidSchemaVersion(-2))

  let bad_top = dict.from_list([#("  ", mikoshi_contracts.StringClaim("x"))])
  assert mikoshi_contracts.new_claim_material(1, bad_top)
    == Error(mikoshi_contracts.EmptyClaimKey)

  let bad_nested =
    dict.from_list([
      #(
        "profile",
        mikoshi_contracts.ObjectClaim(
          dict.from_list([#("", mikoshi_contracts.StringClaim("x"))]),
        ),
      ),
    ])
  assert mikoshi_contracts.new_claim_material(1, bad_nested)
    == Error(mikoshi_contracts.EmptyClaimKey)

  let bad_list_nested =
    dict.from_list([
      #(
        "items",
        mikoshi_contracts.ListClaim([
          mikoshi_contracts.ObjectClaim(
            dict.from_list([#(" ok", mikoshi_contracts.BoolClaim(True))]),
          ),
        ]),
      ),
    ])
  assert mikoshi_contracts.new_claim_material(1, bad_list_nested)
    == Error(mikoshi_contracts.EmptyClaimKey)
}

pub fn external_login_result_round_trip_and_validation_test() {
  let assert Ok(flow_id) = mikoshi_kernel.new_auth_flow_id("flow-1")
  let assert Ok(subject) = mikoshi_kernel.new_subject("user-1")
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())

  let assert Ok(login) =
    mikoshi_contracts.new_external_login_result(
      auth_flow_id: flow_id,
      subject: subject,
      authenticated_at: now,
      amr: ["pwd", "mfa"],
      acr: Some("urn:mikoshi:acr:aal2"),
      claim_material: material,
    )

  assert mikoshi_contracts.external_login_auth_flow_id(login) == flow_id
  assert mikoshi_contracts.external_login_subject(login) == subject
  assert mikoshi_contracts.external_login_authenticated_at(login) == now
  assert mikoshi_contracts.external_login_amr(login) == ["pwd", "mfa"]
  assert mikoshi_contracts.external_login_acr(login)
    == Some("urn:mikoshi:acr:aal2")
  assert mikoshi_contracts.external_login_claim_material(login) == material

  let assert Ok(clamped_at) =
    mikoshi_kernel.timestamp_from_unix_seconds(1_699_999_999)
  let clamped_login =
    mikoshi_contracts.with_external_login_authenticated_at(login, clamped_at)
  assert mikoshi_contracts.external_login_authenticated_at(clamped_login)
    == clamped_at
  assert mikoshi_contracts.external_login_auth_flow_id(clamped_login) == flow_id
  assert mikoshi_contracts.external_login_subject(clamped_login) == subject
  assert mikoshi_contracts.external_login_amr(clamped_login) == ["pwd", "mfa"]
  assert mikoshi_contracts.external_login_acr(clamped_login)
    == Some("urn:mikoshi:acr:aal2")
  assert mikoshi_contracts.external_login_claim_material(clamped_login)
    == material

  let assert Ok(_) =
    mikoshi_contracts.new_external_login_result(
      auth_flow_id: flow_id,
      subject: subject,
      authenticated_at: now,
      amr: [],
      acr: None,
      claim_material: material,
    )

  assert mikoshi_contracts.new_external_login_result(
      auth_flow_id: flow_id,
      subject: subject,
      authenticated_at: now,
      amr: ["pwd", ""],
      acr: None,
      claim_material: material,
    )
    == Error(mikoshi_contracts.EmptyAmrValue)

  assert mikoshi_contracts.new_external_login_result(
      auth_flow_id: flow_id,
      subject: subject,
      authenticated_at: now,
      amr: ["pwd"],
      acr: Some("   "),
      claim_material: material,
    )
    == Error(mikoshi_contracts.EmptyAcrValue)
}

pub fn account_status_notification_test() {
  let assert Ok(subject) = mikoshi_kernel.new_subject("user-2")
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_050)
  let event =
    mikoshi_contracts.AccountStatusNotification(
      subject: subject,
      status: mikoshi_contracts.AccountSuspended,
      occurred_at: now,
    )

  assert event.subject == subject
  assert event.status == mikoshi_contracts.AccountSuspended
  assert event.occurred_at == now
}

pub fn asserted_email_and_normalization_test() {
  assert mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.no_asserted_email(),
    )
    == mikoshi_contracts.NoEmailView

  let assert Ok(uv) = mikoshi_contracts.unverified_email("  Bob@Example.COM ")
  assert mikoshi_contracts.inspect_asserted_email(uv)
    == mikoshi_contracts.UnverifiedEmailView("Bob@Example.COM")

  // Gmail dots and plus tags are preserved verbatim (only ASCII lowercased).
  let assert Ok(ve) = mikoshi_contracts.verified_email("  A.B+tag@Gmail.COM ")
  assert mikoshi_contracts.inspect_asserted_email(ve)
    == mikoshi_contracts.VerifiedEmailView(
      raw: "A.B+tag@Gmail.COM",
      normalized: "a.b+tag@gmail.com",
    )

  assert mikoshi_contracts.normalize_email("")
    == Error(mikoshi_contracts.InvalidEmailFormat)
  assert mikoshi_contracts.normalize_email("no-at-sign")
    == Error(mikoshi_contracts.InvalidEmailFormat)
  assert mikoshi_contracts.normalize_email("a@b@c.com")
    == Error(mikoshi_contracts.InvalidEmailFormat)
  assert mikoshi_contracts.normalize_email("a b@example.com")
    == Error(mikoshi_contracts.InvalidEmailFormat)
  assert mikoshi_contracts.normalize_email("a@.example.com")
    == Error(mikoshi_contracts.InvalidEmailFormat)
  assert mikoshi_contracts.normalize_email("a@example..com")
    == Error(mikoshi_contracts.InvalidEmailFormat)
  assert mikoshi_contracts.normalize_email("a@example.com.")
    == Error(mikoshi_contracts.InvalidEmailFormat)
}

pub fn verified_external_identity_validation_test() {
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(email) = mikoshi_contracts.verified_email("alice@example.com")
  let assert Ok(id) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "Google",
      provider_sub: "12345",
      email: email,
      display_name: Some("  Alice  "),
      given_name: Some("   "),
      family_name: None,
      picture_url: Some("http://insecure.example.com/p.png"),
      locale: Some("ja"),
      authenticated_at: now,
      amr: ["ext_oidc"],
      acr: None,
    )
  assert mikoshi_contracts.verified_identity_provider(id) == "google"
  assert mikoshi_contracts.verified_identity_sub(id) == "12345"
  assert mikoshi_contracts.verified_identity_display_name(id) == Some("Alice")
  assert mikoshi_contracts.verified_identity_given_name(id) == None
  assert mikoshi_contracts.verified_identity_picture_url(id) == None
  assert mikoshi_contracts.verified_identity_locale(id) == Some("ja")

  assert mikoshi_contracts.new_verified_external_identity(
      provider: "google!",
      provider_sub: "12345",
      email: email,
      display_name: None,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: now,
      amr: [],
      acr: None,
    )
    == Error(mikoshi_contracts.InvalidProviderName)

  assert mikoshi_contracts.new_verified_external_identity(
      provider: "google",
      provider_sub: " ",
      email: email,
      display_name: None,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: now,
      amr: [],
      acr: None,
    )
    == Error(mikoshi_contracts.InvalidProviderSubject)
}
