//// Google OIDC RP and onboarding ceremony staging application (`yata`).
////
//// Contains zero dependencies on `kukuri` or `mitama`. Single-BEAM composition
//// roots (`apps/mikoshi`) inject `OnboardingInspectorPort`, `AccountResolverPort`,
//// and `LoginFlowPort`.

pub const package_name = "yata"
