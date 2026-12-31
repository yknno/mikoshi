//// Unified account, organization, engagement, membership, and invitation
//// lifecycle application (`mitama`).
////
//// Contains zero dependencies on `kukuri` or `yata`. Single-BEAM composition
//// roots (`apps/mikoshi`) inject `mitama/port.TxRunner` backed by
//// `kukuri/postgres/store.run_composed_write_tx` so account deactivations and
//// `kukuri.withdraw_subject_with_repos` execute in the exact same PostgreSQL
//// transaction.

pub const package_name = "mitama"
