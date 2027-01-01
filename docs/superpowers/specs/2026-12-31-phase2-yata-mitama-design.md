# Phase 2 設計・段階実装計画書 (v3): 認証層（`yata`）・統合アカウント／組織ライフサイクル層（`mitama`）・同一 BEAM IdP 統合（`mikoshi`）

- **対象リポジトリ**: `yknno/mikoshi`（Gleam 1.19.2 / Erlang/OTP 29.2 / PostgreSQL 18）
- **前提ベースライン**: `main` (`0caa345`) ＋ **PR #36**（`subject_withdrawals` による停止前進行中ログインのコールバック拒否・マイグレーション v2）
- **ステータス**: Specification v3（`mitama -> yata` 招待チケット連携・`AssertedEmail` 責務分離・Google 固有カラム排除を反映、Track 3B〜3D は保留）

---

## 0. エグゼクティブサマリと主要設計判断

**段階導入方針**: まず **「組織所有アカウント（社員）の招待オンボーディング〜ログイン〜同意〜トークン〜同一 TX 即時停止」の垂直スライス** をブラウザで完走させ（PR 1〜6、任意の Google アカウントで実機検証可能）、その上に **「契約（`Engagement`）・外部協力者招待・`check_access` API・管理ポータル」** を積み上げる（PR 7〜9）。

| 論点 | 採用方針 (v3) | 判断根拠 |
|---|---|---|
| **アカウントの所有権** | 作成時に `OwnedByOrg(org_id)`（1 組織所有）か `SelfOwned`（個人所有）に固定し、事後変更しない | アカウント自体を停止・回収できる権限者が常に一意に定まり、受入組織による個人アカウント乗っ取りが原理的に起きない |
| **オンボーディングと招待の方向** | 社員の初回紐づけ・再紐づけ・外部参加をすべて `mitama` の `Invitation` に統一し、**`mitama -> yata` へ不透明な `OnboardingTicket` と認証セレモニー要件（`AuthCeremonySpec`）を渡す** | `mitama` から Google 固有の `hd`・`allow_gmail_binding`・`awaiting_email` を完全排除しつつ、将来の Passkey/パスワード新規登録や組織別 SAML 誘導にそのまま拡張できる |
| **メール確認の責務分離** | **「メール所有の事実証明（`AssertedEmail` 生成）」は `yata`**、**「招待宛先との一致・許可判定」は `mitama`** に分離 | Google OIDC の `email_verified` 検証も将来のメール OTP 到達確認も `yata` で `VerifiedEmail` に正規化でき、業務ポリシー変更で `yata` を直す必要がない |
| **未登録ログインの扱い** | `OnboardingTicket` を伴わない通常 `/login` は**既紐づけアカウントのみ許可**（裏での孤児アカウント自動作成なし） | 誰でも無制限にアカウントを作れる状態と、他人のメール予約による無断取込の両方を防げる（将来の SAML 等の専属 IdP 自動連携は `OrgIdpConnection` として別軸で追加可能） |
| **組織間・個人契約** | 受入組織が単独で作成・終了できる `Engagement` を導入（相手組織の承認ワークフローや全員自動参加は入れない） | 契約を 1 件終了（または `ends_at` 到来）するだけで当該契約の外部協力者全員のアクセスが漏れなく止まり、相手組織所有アカウント以外の誤承諾も弾ける |
| **停止・回収・退会の整合** | **`mitama` 更新と `kukuri` の `withdraw_subject` 本体を同一 PostgreSQL トランザクションで合成確定**（Outbox は将来別 DB 分離時に導入） | 「停止したのに使える窓」も「再開後に遅れて届いた Outbox ジョブが新セッションを切る不具合」もゼロになる |
| **組織アクセスの判定** | トークンに組織クレームを入れず、RP が `client_credentials` トークンで `mitama` の `check_access(subject, org)` を呼ぶ | `kukuri` のテナント非依存を完全維持したまま、契約終了・除名・満了が次の API リクエストから即座に効く |
| **ログイン試行の保存** | PostgreSQL (`yata_login_attempts`) にハッシュのみ保存し、256-bit 乱数 Cookie から `PKCE code_verifier` と `nonce` を用途別 `HMAC-SHA256` で導出 | Pod 再起動・マルチ Pod に耐え、1 回限りの消費を保証し、DB 漏洩時も進行中ログインを再現できない |

### 即時失効の範囲
停止・回収・紐づけ解除・退会のトランザクションが確定した時点で、以下が**即時に止まる**：
1. **既存セッション・同意・Grant・Refresh Token**: 同一トランザクション内の `withdraw_subject_with_repos` により即時失効し、登録済み RP への Back-Channel Logout (`logout+jwt`) ジョブが `kagura` に積まれる。
2. **停止確定前に開始されていた進行中のログイン**: PR #36 の `subject_withdrawals.withdrawn_at` と `Account` ロック順序により、`/oauth/login/callback` で確実に拒否（`FlowTerminated`）される。
3. **OIDC UserInfo (`/oauth/userinfo`)**: [`oidc_userinfo_claims_with_active_user_loader`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/port/userinfo_claims.gleam#L97) により、`openid` 単体スコープを含む発行済み短命 `at+jwt` でも即座に `401 invalid_token` になる。
4. **`mitama` API / `check_access` を使う業務 API**: リクエストごとに DB 上のアカウント状態（`is_usable_account`）・所属・契約有効期限を検証するため、次のリクエストから即座に拒否される。
（※署名と `exp` のみをローカル検証し `mitama` に問い合わせないリソースサーバーでは、発行済み `at+jwt` の残り TTL［既定 300 秒］まで通過する。これはステートレス JWT の仕様どおりとする。）

---

## 1. 全体アーキテクチャ・パッケージ DAG・責務境界

### 1.1 パッケージ分割（既存 9 + 新規 5 = 14 パッケージ単方向 DAG）

`apps/kukuri`・`apps/yata`・`apps/mitama` は**互いに一切 import せず**、最上位の `apps/mikoshi` が関数（DI Port）を渡して同一 BEAM 上で配線する。本番 Erlang FFI は既存の **9 ファイルから 1 つも増やさない**。

```mermaid
flowchart TD
  kernel["kernel (mikoshi_kernel)"]
  contracts["contracts (mikoshi_contracts)"]
  kagura["kagura"]
  d_kukuri["domains/{keyring,client,session,grant,flow}"]
  d_authn["domains/authn (yata_authn)"]
  d_account["domains/account (mitama_account)"]
  a_kukuri["apps/kukuri"]
  a_yata["apps/yata"]
  a_mitama["apps/mitama"]
  a_mikoshi["apps/mikoshi (Composition Root)"]

  kernel --> contracts
  kernel --> kagura
  kernel --> d_kukuri
  contracts --> d_kukuri
  contracts --> d_authn
  contracts --> d_account
  kernel --> d_authn
  kernel --> d_account
  d_kukuri --> a_kukuri
  kagura --> a_kukuri
  d_authn --> a_yata
  contracts --> a_yata
  d_account --> a_mitama
  contracts --> a_mitama
  a_kukuri --> a_mikoshi
  a_yata --> a_mikoshi
  a_mitama --> a_mikoshi
  kagura --> a_mikoshi
```

### 1.2 境界に置く型（`mikoshi_contracts`）と DI Port

```gleam
// contracts/src/mikoshi_contracts.gleam に追加する境界型（概念定義）

/// yata が「メール所有の事実（IdP の email_verified == true、または将来の OTP 到達確認）」を
/// 検証したときだけ VerifiedEmail を構築できる ADT。UnverifiedEmail は照合キーを持たない。
pub type AssertedEmail {
  NoEmail
  UnverifiedEmail(raw: String)
  VerifiedEmail(raw: String, normalized: String)
}

/// yata が外部 IdP（将来は Passkey 等も含む認証手段）での本人確認後に生成する不透明契約型
pub opaque type VerifiedExternalIdentity

/// mitama が発行し yata が中身を解釈せず引き回す不透明オンボーディングチケット（mit1.<id>.<secret>）
pub opaque type OnboardingTicket

/// mitama がチケット検査時に yata へ返す「認証セレモニー要件」（組織・契約の内部構造は露出しない）
pub type AuthCeremonySpec {
  AuthCeremonySpec(
    ticket: OnboardingTicket,
    allowed_methods: List(AllowedAuthMethod), // Phase 2: [ExternalOidc("google")]
    expected_email_hint: Option(String),      // UI 表示および OIDC login_hint 用
    notice: CeremonyNotice,                   // 組織管理アカウント登録 vs 組織参加の明示同意ラベル
    expires_at: Timestamp,
  )
}

pub type CeremonyNotice {
  ManagedAccountBindingNotice(org_name: String)
  OrganizationJoinNotice(org_name: String)
}

pub type LoginResolution {
  LoginAllowed(subject: Subject, claim_material: ClaimMaterial)
  LoginRejected(audit_reason: String) // 画面・RP には一切出さない監査専用理由
}

pub type SubjectClaimsError {
  SubjectInactive
  ClaimsTemporarilyUnavailable(String)
  MalformedSubjectClaims(String)
}
```

| 配置先 | Port | 配線先（`apps/mikoshi` が注入） |
|---|---|---|
| `apps/yata` | `OnboardingInspectorPort` | `fn(OnboardingTicket) -> Result(AuthCeremonySpec, OnboardingError)`（`mitama.inspect_invitation` へ接続） |
| `apps/yata` | `AccountResolverPort` | `fn(VerifiedExternalIdentity, Option(OnboardingTicket)) -> Result(LoginResolution, ResolverError)`（`mitama.resolve_login` へ接続） |
| `apps/yata` | `LoginFlowPort` | `FlowBrowserCookie` を伴い `kukuri` の `extend_login_ttl` / `complete_external_login_with_cookie` / `cancel_login` に接続 |
| `apps/mitama` | `SubjectRevocationPort` | 同一 PG トランザクション（同一 `pog.Connection` + 同一時刻 `now`）で実行される `kukuri` の `withdraw_subject_with_repos` に接続 |

### 1.3 `apps/kukuri` に加える最小限の汎用拡張（計 6 点・テナント知識ゼロ）

[`apps/kukuri`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/app.gleam) には組織・招待・アカウント所有権の知識を一切足さず、同一 BEAM 合成に必要な以下 6 点のみを拡張する（既存の `SignedLoginAssertion` と `AccountStatusNotification` は別サービス分離用にそのまま残す）：

1. **起動・ルーティング合成口（[`kukuri/app.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/app.gleam)）**: DB プール作成後に外部構築の `AppPorts`・追加 HTTP ルート・追加 Supervised Child（`yata` JWKS Actor 等）を注入して単一 Supervision Tree で起動・Graceful Shutdown する口を追加。
2. **トランザクション合成口（[`kukuri/postgres/store.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/postgres/store.gleam) & [`admin_service.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/usecase/admin_service.gleam#L706)）**: 単一 `pgo` checkout・再入ガード・デッドロック再試行・コミット後 `kagura` 通知を共有したまま `#(tx_conn, repos)` を渡す実行関数を追加し、`withdraw_subject` 本体を `withdraw_subject_with_repos(repos, subject, now, ...)` として切り出す。
3. **`IdTokenClaimsPort` のエラー型拡張（[`id_token_claims.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/port/id_token_claims.gleam)）**: `UserInfoClaimsError` と同じく `SubjectInactive`（→ `400 invalid_grant`）と `TemporarilyUnavailable`（→ `503`）を扱えるようにし、SSO 時の `openid` 単体スコープでも生存確認を行うローダーコンストラクタを追加。
4. **メトリクス・ログ秘匿の拡張口（[`observability.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/observability.gleam)）**: `/metrics` への追加メトリクス出力フックと、OTP ロガー秘匿キー（招待チケット等）の追加。
5. **汎用 RFC 9068 `at+jwt` 検証関数の切り出し（[`userinfo_service.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/usecase/userinfo_service.gleam#L34-L87)）**: `aud` を引数化した `verify_access_token(deps, expected_audience: ResourceUri, raw_token)` を公開し、`mitama` API が `https://<issuer>/mitama` 向けトークンを検証できるようにする。
6. **`FlowBrowserCookie` 束縛ログイン完了関数（[`authorize_service.gleam`](file:///home/antigravity/yknno/mikoshi/apps/kukuri/src/kukuri/usecase/authorize_service.gleam#L425)）**: 既存の `extend_login_ttl`・`cancel_login` と対になる `complete_external_login_with_cookie(deps, FlowBrowserCookie, ExternalLoginSubmission)` を追加し、`flow_id` 漏洩時の Login CSRF と他者フローキャンセル DoS（R-65）を完全に防ぐ。

---

## 2. 統合 `mitama` ドメインモデル・状態遷移・不変条件

### 2.1 所有権・所属・契約・統一招待の構造

「アカウント自体を止められる人（所有権）」と「組織に入れるか（所属）」を別の軸に分け、すべての初期紐づけ・再紐づけ・組織参加を `Invitation` で統一表現する。

```gleam
// domains/account (mitama_account)
pub type AccountOwnership {
  OwnedByOrg(org_id: OrgId)
  SelfOwned
}

/// 稼働状態と外部 ID 紐づけ有無は直交して保持する。
/// 「紐づけ待ち社員」は OwnedByOrg + AccountActive + 有効 ExternalIdentity 0件 として表現される。
pub type AccountLifecycle {
  AccountActive
  AccountSuspended(suspended_at: Timestamp, reason: String)
  AccountTerminated(terminated_at: Timestamp, kind: TerminationKind)
}

pub type TerminationKind {
  ReclaimedByOrg
  WithdrawnBySelf
}

pub type OrgRole {
  OrgOwner
  OrgMember
}

pub type EngagementPartner {
  PartnerOrg(org_id: OrgId)
  PartnerIndividual
}

pub type MembershipBasis {
  /// OwnedByOrg(org) が所有組織 org に持つ不可分の所属（単独解除不可、回収時にのみ終了）
  HomeMembership
  /// 契約を介さない SelfOwned アカウントの直接参加（創業者・個人事業の共同オーナー等）
  DirectMembership
  /// 受入組織の Engagement に基づく外部協力者参加
  UnderEngagement(engagement_id: EngagementId)
}

/// 社員の初回紐づけ・再紐づけ・外部参加を統一する招待ターゲット
pub type InvitationTarget {
  /// 事前発行（または紐づけ解除済み）の OwnedByOrg アカウントへ認証手段を紐づける
  BindManagedAccount(target_subject: Subject)
  /// 既存アカウント（または未登録なら新規 SelfOwned アカウント）を受入組織へ参加させる
  JoinOrganization(basis: InviteMembershipBasis, role: OrgRole)
}

pub type InviteMembershipBasis {
  InviteDirect
  InviteUnderEngagement(engagement_id: EngagementId)
}
```

### 2.2 誰が何をできるか（認可マトリクス）

| 操作 | 実行できる主体 | `kukuri` への影響 |
|---|---|---|
| 社員アカウント発行（＋`BindManagedAccount` 招待同時発行）、停止、再開、回収、外部 ID 紐づけ解除（＋再紐づけ招待発行） | アカウント所有組織（`owner_org_id`）の `OrgOwner` | **停止・回収・紐づけ解除**で同一 TX 内 `withdraw_subject` |
| 外部協力者の招待（`JoinOrganization`）、所属解除（`revoke_membership`）、契約（`Engagement`）の作成・終了 | 受入組織の `OrgOwner` | **なし**（他組織や個人のセッション・Grant を巻き込まない） |
| 個人所有アカウントの退会（`withdraw`） | `SelfOwned` アカウント本人 | 同一 TX 内 `withdraw_subject` ＋ 全所属終了 |
| 組織からの自発的離脱（`leave_organization`） | 本人（ただし `HomeMembership` は離脱不可） | **なし** |
| 組織作成（初期社員 Owner 招待 または 初期 `Direct` Owner 招待を同時発行）、任意アカウントの緊急強制停止（理由記録必須）、ロックアウト組織への Owner 復旧招待発行 | 基盤の運用者（Internal Operator API） | 緊急停止時に同一 TX 内 `withdraw_subject` |

### 2.3 共通有効性条件 `is_usable_account` と組織アクセス判定 `check_access`

**共通のアカウント利用可能条件（`is_usable_account`）**:
`AccountLifecycle == AccountActive` **かつ** 有効な `ExternalIdentity`（`unlinked_at IS NULL`）が **1 件以上存在する**こと。
この同一条件を ①`check_access`、②`IdTokenClaimsPort` / `UserInfoClaimsPort`（満たさなければ `SubjectInactive` → `/oauth/userinfo` は `401`、SSO/RT は `400 invalid_grant`）、③`/mitama/*` Bearer API 認証、④`LastOwner` のログイン可能 Owner 数判定の **4 箇所すべてに統一適用**する（紐づけ解除直後の残り 300 秒の `at+jwt` でも即座に遮断される）。

**`check_access(subject, org_id, now)` の許可条件**:
業務アプリ（RP）が `client_credentials` トークン（`aud = https://<issuer>/mitama`, `scope = mitama:access_check`、クライアント別許可リスト検証つき）で問い合わせた際、次をすべて満たすときだけ `Allowed(role)` を返す：
1. `subject` が `is_usable_account` を満たす。
2. `Organization` が解散（`dissolved_at IS NOT NULL`）していない。
3. `(org_id, subject)` の `Membership` が有効（`ended_at IS NULL`）である。
4. `Membership.basis` が `UnderEngagement(eng_id)` の場合、対象 `Engagement` が終了しておらず（`ended_at IS NULL`）、かつ終了日時を過ぎていない（`ends_at IS NULL OR now < ends_at`）。

### 2.4 ドメイン不変条件（7 原則）

1. **単一アクティブ外部 ID**: 有効な `(provider, provider_sub)`（`unlinked_at IS NULL`）は、終了していない 1 つの `Account` にのみ属する。
2. **所有権の不変性**: `AccountOwnership` は作成後に変更しない。個人から組織社員へ移る場合は退会（または別外部アカウントを使用）して新しい `Subject` を受け取る。
3. **`Home` 所属の一貫性**: `OwnedByOrg(org)` アカウントは、終了するまで所有組織 `org` に `HomeMembership` を持ち、他組織に `HomeMembership` を持つことはできない。
4. **現役所属の一意性**: 同一 `(org_id, subject)` の有効な所属（`ended_at IS NULL`）は高々 1 件とする（契約満了後の新契約での再招待時は、承諾 TX 内で旧所属を閉じてから新所属を作る）。
5. **`OrgOwner` 適格制限（テナント間デッドロック防止）**: `OrgOwner` になれるのは、その組織の `HomeMembership`（自社所有アカウント）か、`SelfOwned` アカウントの `DirectMembership` のみ。`UnderEngagement` 参加者および他組織所有アカウントはなれない（他社社員が受入組織の唯一の Owner になり派遣元の退職停止処理をブロックする事態を防ぐ）。
6. **最後のログイン可能オーナー保護（`LastOwner`）**: 解散していない組織には、`is_usable_account` を満たす `OrgOwner` が常に 1 人以上いる（組織作成から最初の Owner が初回招待承諾を終えるまでの初期状態と、基盤運用者が理由を記録して強制停止した場合のみ例外）。降格・離脱・除名・停止・回収・紐づけ解除・退会のすべてにこの保護を掛ける。解散は他の `OwnedByOrg(org)` アカウントを先に回収した場合のみ許可し、解散 TX で最後の Owner・所属・契約・保留中招待を一括で閉じる。
7. **`Subject` 再利用の禁止**: 再入社・同名メール別人採用・退会後再登録では必ず新しい `Subject` を発行する。

### 2.5 不透明 `PendingAccountDeactivation` と OIDC 標準クレーム投影
- `domains/account` の停止・回収・紐づけ解除・退会は不透明型 `PendingAccountDeactivation` を返し、`SubjectRevocationPort` が発行する不透明 `SubjectRevocationReceipt` なしでは保存結果を確定できない型シグネチャとする。
- `ClaimMaterial` 投影時は [`claims.validate_oidc_claim_material`](file:///home/antigravity/yknno/mikoshi/domains/grant/src/kukuri_grant/claims.gleam#L171) に適合するよう、直近ログインの有効 `ExternalIdentity`（`VerifiedEmail` の場合のみ `email` / `email_verified: true` を投影）とアカウント属性から非 null の標準 OIDC クレームのみを出力する（プロバイダ固有クレームや `NullClaim` は含めない）。

---

## 3. PostgreSQL 18 スキーマ・部分ユニーク制約・同一 TX 失効整合

### 3.1 PostgreSQL 18 スキーマ（Google 固有カラムゼロ・複合 FK 検証設計）

```sql
-- M1: 組織（認証プロバイダ固有の列を持たない純粋な組織テーブル）
CREATE TABLE IF NOT EXISTS mitama_organizations (
  id TEXT COLLATE "C" PRIMARY KEY,
  name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 256),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  dissolved_at BIGINT CHECK (dissolved_at IS NULL OR dissolved_at >= created_at)
);

-- M2: 契約（Engagement: 受入組織が作成・終了）
CREATE TABLE IF NOT EXISTS mitama_engagements (
  id TEXT COLLATE "C" PRIMARY KEY,
  host_org_id TEXT COLLATE "C" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  partner_kind TEXT NOT NULL CHECK (partner_kind IN ('org', 'individual')),
  partner_org_id TEXT COLLATE "C" REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  label TEXT NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 256),
  ends_at BIGINT,
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  ended_at BIGINT CHECK (ended_at IS NULL OR ended_at >= created_at),
  UNIQUE (id, host_org_id),
  CONSTRAINT mitama_engagements_partner_chk CHECK (
    (partner_kind = 'org' AND partner_org_id IS NOT NULL AND partner_org_id <> host_org_id)
    OR (partner_kind = 'individual' AND partner_org_id IS NULL)
  )
);

CREATE INDEX IF NOT EXISTS mitama_engagements_host_org_idx
  ON mitama_engagements (host_org_id, id);

-- M3: アカウント（Subject = OIDC sub）
CREATE TABLE IF NOT EXISTS mitama_accounts (
  subject TEXT COLLATE "C" PRIMARY KEY,
  owner_org_id TEXT COLLATE "C" REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'terminated')),
  termination_kind TEXT CHECK (termination_kind IS NULL OR termination_kind IN ('reclaimed', 'withdrawn')),
  display_name TEXT,
  given_name TEXT,
  family_name TEXT,
  picture_url TEXT,
  locale TEXT,
  profile_updated_at BIGINT NOT NULL CHECK (profile_updated_at >= 0),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  suspended_at BIGINT,
  suspension_reason TEXT,
  terminated_at BIGINT,
  UNIQUE (subject, owner_org_id),
  CONSTRAINT mitama_accounts_status_chk CHECK (
    (status = 'active' AND suspended_at IS NULL AND suspension_reason IS NULL AND terminated_at IS NULL AND termination_kind IS NULL)
    OR (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND terminated_at IS NULL AND termination_kind IS NULL)
    OR (status = 'terminated' AND terminated_at IS NOT NULL AND termination_kind IS NOT NULL)
  ),
  CONSTRAINT mitama_accounts_term_kind_chk CHECK (
    termination_kind IS NULL
    OR (owner_org_id IS NOT NULL AND termination_kind = 'reclaimed')
    OR (owner_org_id IS NULL AND termination_kind = 'withdrawn')
  )
);

CREATE INDEX IF NOT EXISTS mitama_accounts_owner_org_idx
  ON mitama_accounts (owner_org_id, status, subject)
  WHERE owner_org_id IS NOT NULL;

-- M4: 外部アイデンティティ（1 Subject : N ExternalIdentities）
CREATE TABLE IF NOT EXISTS mitama_external_identities (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject TEXT COLLATE "C" NOT NULL REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
  provider TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider) BETWEEN 1 AND 64),
  provider_sub TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider_sub) BETWEEN 1 AND 255),
  email TEXT,
  normalized_email TEXT COLLATE "C",
  email_verified BOOLEAN NOT NULL,
  linked_at BIGINT NOT NULL CHECK (linked_at >= 0),
  last_login_at BIGINT NOT NULL CHECK (last_login_at >= linked_at),
  unlinked_at BIGINT CHECK (unlinked_at IS NULL OR unlinked_at >= linked_at),
  unlink_reason TEXT,
  CONSTRAINT mitama_ext_id_verified_norm_chk CHECK (
    (email_verified = TRUE AND email IS NOT NULL AND normalized_email IS NOT NULL)
    OR (email_verified = FALSE AND normalized_email IS NULL)
  )
);

-- 【部分ユニーク制約 1】1 アイデンティティ = 最大 1 アクティブアカウント
-- 退会・回収・紐づけ解除で unlinked_at が入れば、同一 (provider, provider_sub) を新しい Subject に紐づけ可能
CREATE UNIQUE INDEX IF NOT EXISTS mitama_identities_active_uniq
  ON mitama_external_identities (provider, provider_sub)
  WHERE unlinked_at IS NULL;

CREATE INDEX IF NOT EXISTS mitama_identities_subject_active_idx
  ON mitama_external_identities (subject, id)
  WHERE unlinked_at IS NULL;

CREATE INDEX IF NOT EXISTS mitama_identities_active_email_idx
  ON mitama_external_identities (normalized_email)
  WHERE unlinked_at IS NULL AND normalized_email IS NOT NULL;

-- M5: メンバーシップ（生成列 + 複合 FK で Home 所有組織一致と Engagement 組織一致を DB 強制）
CREATE TABLE IF NOT EXISTS mitama_memberships (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id TEXT COLLATE "C" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  subject TEXT COLLATE "C" NOT NULL REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
  basis TEXT NOT NULL CHECK (basis IN ('home', 'direct', 'under_engagement')),
  engagement_id TEXT COLLATE "C",
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  home_org_id TEXT COLLATE "C" GENERATED ALWAYS AS (
    CASE WHEN basis = 'home' THEN org_id END
  ) STORED,
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  ended_at BIGINT CHECK (ended_at IS NULL OR ended_at >= created_at),
  FOREIGN KEY (subject, home_org_id)
    REFERENCES mitama_accounts (subject, owner_org_id) ON DELETE RESTRICT,
  FOREIGN KEY (engagement_id, org_id)
    REFERENCES mitama_engagements (id, host_org_id) ON DELETE RESTRICT,
  CONSTRAINT mitama_memberships_basis_chk CHECK (
    (basis IN ('home', 'direct') AND engagement_id IS NULL)
    OR (basis = 'under_engagement' AND engagement_id IS NOT NULL AND role = 'member')
  )
);

-- 【部分ユニーク制約 2】同一組織への有効な所属は 1 アカウントにつき 1 件
CREATE UNIQUE INDEX IF NOT EXISTS mitama_memberships_active_uniq
  ON mitama_memberships (org_id, subject)
  WHERE ended_at IS NULL;

CREATE INDEX IF NOT EXISTS mitama_memberships_subject_active_idx
  ON mitama_memberships (subject, org_id)
  WHERE ended_at IS NULL;

-- M6: 統一招待（社員初回紐づけ・再紐づけ bind_managed と、組織参加 direct / under_engagement を一元管理）
CREATE TABLE IF NOT EXISTS mitama_invitations (
  id TEXT COLLATE "C" PRIMARY KEY,
  org_id TEXT COLLATE "C" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('bind_managed', 'join_direct', 'join_under_engagement')),
  target_subject TEXT COLLATE "C",
  engagement_id TEXT COLLATE "C",
  normalized_email TEXT COLLATE "C" NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
  expires_at BIGINT NOT NULL CHECK (expires_at >= 0),
  state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'revoked')),
  invited_by TEXT COLLATE "C",
  accepted_by TEXT COLLATE "C" REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  resolved_at BIGINT,
  -- bind_managed は必ず org_id が所有する OwnedByOrg アカウントのみを対象にできる複合 FK
  FOREIGN KEY (target_subject, org_id)
    REFERENCES mitama_accounts (subject, owner_org_id) ON DELETE RESTRICT,
  FOREIGN KEY (engagement_id, org_id)
    REFERENCES mitama_engagements (id, host_org_id) ON DELETE RESTRICT,
  CONSTRAINT mitama_invitations_kind_chk CHECK (
    (target_kind = 'bind_managed' AND target_subject IS NOT NULL AND engagement_id IS NULL)
    OR (target_kind = 'join_direct' AND target_subject IS NULL AND engagement_id IS NULL)
    OR (target_kind = 'join_under_engagement' AND target_subject IS NULL AND engagement_id IS NOT NULL AND role = 'member')
  )
);

-- 【部分ユニーク制約 3】同一組織・同一メールへの保留中招待は 1 件まで（退職・承諾・取消後は同名メールで再発行可能）
CREATE UNIQUE INDEX IF NOT EXISTS mitama_invitations_pending_email_uniq
  ON mitama_invitations (org_id, normalized_email)
  WHERE state = 'pending';

-- 【部分ユニーク制約 4】1 つの社員 Subject に対する保留中の紐づけ招待は高々 1 件まで
CREATE UNIQUE INDEX IF NOT EXISTS mitama_invitations_pending_subject_uniq
  ON mitama_invitations (target_subject)
  WHERE state = 'pending' AND target_subject IS NOT NULL;

-- check_access クライアント別許可リスト
CREATE TABLE IF NOT EXISTS mitama_access_check_clients (
  client_id TEXT COLLATE "C" NOT NULL,
  org_id TEXT COLLATE "C" NOT NULL REFERENCES mitama_organizations(id) ON DELETE CASCADE,
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  PRIMARY KEY (client_id, org_id)
);

-- 追記専用監査イベント
CREATE TABLE IF NOT EXISTS mitama_audit_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at BIGINT NOT NULL CHECK (occurred_at >= 0),
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('subject', 'operator', 'system')),
  actor_id TEXT COLLATE "C",
  action TEXT COLLATE "C" NOT NULL,
  org_id TEXT COLLATE "C",
  target_subject TEXT COLLATE "C",
  detail_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail_json) = 'object')
);
```

### 3.2 単方向 12 段ロック順序と同一 TX 失効合成（PR #36 連携）

```
[mitama]  M1: Organization -> M2: Engagement -> M3: Account -> M4: ExternalIdentity -> M5: Membership -> M6: Invitation
   ↓ (同一 pog.Connection トランザクション内で連結)
[kukuri]  K2.5: SubjectWithdrawal (advisory) -> K3: Session -> K4: Consent -> K5: Grant -> K6: RefreshToken -> K7: BclOutbox (kagura)
```

1. 対象者が `Owner` を務める組織一覧を事前読取し、操作対象組織と合わせて `M1 Organization` を ID 昇順 `FOR UPDATE` でロックする。
2. `M3 Account` を `FOR UPDATE` でロックし、Owner 所属組織が増えていればロールバックして 1 からやり直す。
3. 認可と `LastOwner`（残存 `is_usable_account` Owner 数 ≥ 1）を検証する。
4. **`Account` ロック取得後に `now = clock.now()` を確定する**（ログイン解決側も `Account` を `FOR NO KEY UPDATE` / `FOR SHARE` 以上でロックするため、停止前進行中ログインは必ず `flow.created_at ≤ withdrawn_at` となり PR #36 で拒否される）。
5. `Account`（および終了・解除時は `ExternalIdentity.unlinked_at = now`・`Membership.ended_at = now`・保留中招待の取消）を更新し、**同じ接続・同じ `now` で `withdraw_subject_with_repos` を実行**し、監査イベントを書いて確定する。確定後に `kagura` の `CommittedSignal` 通知を送る。

### 3.3 マイグレーションとアドバイザリロック分離
- 適用順: `kukuri`（内部で `kagura`、PR #36 が v2） → `mitama` → `yata` の順に別々のトランザクションで適用する。
- 履歴テーブルと 2 引数アドバイザリロック：`kukuri_schema_migrations` `(1801545586, 3)`、`mitama_schema_migrations` `(1835627617, 3)`（Purge `(1835627617, 2)`）、`yata_schema_migrations` `(2036429921, 3)`（Purge `(2036429921, 2)`）。

---

## 4. `yata`（Google OIDC RP）・招待オンボーディング連携・最小 UI 設計

### 4.1 招待リンクから `yata` へのチケット受け渡し（`kukuri` 無変更）

1. **招待 URL の形式**: `https://<issuer>/invite#token=mit1.<inv_id>.<secret>`（フラグメント `#` 渡しのため HTTP アクセスログや `Referer` に一切漏れない）。
2. **ステージング（`POST /login/invite/prepare`）**:
   - `/invite` の外出し JS が `#token` を読み取って即 `history.replaceState` で URL から消し、`POST /login/invite/prepare`（`Origin` + `Sec-Fetch-Site: same-origin`）へ送る。
   - `yata` は `OnboardingInspectorPort` でチケットが有効（`pending` かつ期限内）であることを事前確認し、短命の **`__Host-yata_invite` Cookie（`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`）** にセットしたうえで、ポータル（または対象 RP）の `/oauth/authorize` へブラウザを遷移させる。
3. **2 つの到達経路（未ログイン時 vs 既 SSO ログイン中）**:
   - **経路 A（未ログイン時 — 新入社員・新規協力者の標準経路）**: `kukuri` が `/login?flow_id=<F>` へ転送する。`yata` は `__Host-yata_invite` から `AuthCeremonySpec` を取得し、Login 画面に招待元組織名・宛先メールヒント・同意案内（「組織管理アカウントとして紐づける」または「外部協力者として参加する」）を表示する。ユーザーが明示承諾して Google ログインを開始すると、チケットを `yata_login_attempts` に束縛（`__Host-yata_invite` は消去）し、コールバック時に `mitama.resolve_login(verified_identity, Some(ticket))` で **本人確認と招待消費・紐づけを 1 トランザクションで完了**させる。
   - **経路 B（既に別組織等で SSO セッションがある場合）**: `kukuri` が `/login` をスキップして `/portal` へトークンを返す。`/portal` は未消費の招待チケットを検知し、「現在ログイン中のアカウントで招待を承諾する」ボタン（`POST /mitama/invitations/accept`）と「別のアカウントに切り替えて受ける」ボタン（`POST /oauth/logout` 後に経路 A へ入る）の両方を提示する。どちらの経路も `domains/account` の同一の招待承諾ロジックを通る。

### 4.2 `yata_login_attempts` の保存・HMAC 導出・Google OIDC 検証

- **平文秘密ゼロの PostgreSQL 保存**:
  - `yata_login_attempts` の列は `(id, flow_id, state_hash, cookie_hash, onboarding_ticket_enc_or_id, onboarding_token_hash, expires_at, consumed_at)`。
  - `__Host-yata_login_<attempt_id>` Cookie に 256-bit 乱数 `secret` を 1 つ入れ、`cookie_hash = SHA-256("yata:cookie-hash:v1:" || secret)` のみ DB 保存する。`PKCE code_verifier` と `nonce` は `secret` を鍵とする用途別 `HMAC-SHA256` で導出する（招待チケットが紐づく場合もトークン秘密部は `secret` 派生の鍵でマスクまたは Cookie 束縛し、DB ダンプ単体からの招待横取りを防ぐ）。
  - コールバック時は `SELECT ... FOR UPDATE` でロックし、定数時間で `cookie_hash` と `state_hash` を検証する。**Cookie 不一致時は `consumed_at` を更新せず `403` で拒否**し、正規タブの試行破壊を防ぐ。
- **Google OIDC ID Token 検証と `AssertedEmail` 生成**:
  - `gleam_httpc` 5.x（TLS 検証有効・リダイレクト無効・タイムアウト 5 秒・64 KiB 上限・新規 FFI 0）で固定 Google URL に接続。
  - RS256 署名（`kid` 必須・`crit` 拒否）、`iss`（`https://accounts.google.com` / `accounts.google.com`）、`aud`/`azp`、`nonce` 定数時間一致、`exp`/`iat`（ずれ 60 秒許容、`iat` 10 分超拒否）、`sub`（1..255 文字）、`authenticated_at = min(auth_time ?? iat, now)` を検証。
  - Google ID Token の `email` が非空かつ `email_verified == true` のときのみ `VerifiedEmail(raw, lowercase_trimmed)` を構築し、`email_verified == false` なら `UnverifiedEmail(raw)` を構築する。
  - JWKS は単一 OTP `actor` で `Cache-Control` キャッシュし、未知 `kid` 再取得は 60 秒に 1 回・single-flight に制限（通信障害時は既知 `kid` のみ最大 24 時間猶予）。
- **開始・完了・キャンセル時の `FlowBrowserCookie` 検証と CSP 設計**:
  - `POST /login/google/start` で `extend_login_ttl(flow_cookie)`、`GET /login/google/callback` 成功時に `complete_external_login_with_cookie(flow_cookie, ...)`、キャンセル／拒否後の「アプリに戻る」押下時に `cancel_login(flow_cookie)` を呼び、全遷移で `flow.browser_cookie_hash` を定数時間検証する。
  - Login UI・Consent UI・Portal はすべて外出し JS/CSS ＋ `CSP: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'` とし、`fetch` JSON `POST` → `window.location.replace(redirect_to)` で遷移させる（`form-action` による外部 RP / Google リダイレクト遮断を回避）。

---

## 5. ログイン解決規則・エッジケース対策・検証戦略

### 5.1 ログイン解決規則（`mitama.resolve_login(identity, ticket_opt)`）

ルールは「チケット有無 × 既存 `(provider, provider_sub)` 紐づけ有無」の直積で曖昧さなく定まる：

1. **チケットなし（`ticket_opt == None` — 通常のログイン）**:
   - `(provider, provider_sub)` に有効な紐づけ（`unlinked_at IS NULL`）があれば、対象 `Account` を `FOR NO KEY UPDATE` ロックし、最新プロファイル（`VerifiedEmail` の場合のみメール更新）を保存したうえで `AccountActive` なら `LoginAllowed`、`Suspended` / `Terminated` なら `LoginRejected` を返す。
   - 有効な紐づけがなければ即 `LoginRejected(UnregisteredIdentity)`（裏でのアカウント自動作成は一切しない）。
2. **社員紐づけチケットあり（`BindManagedAccount(target_subject)`）**:
   - 招待行を `FOR UPDATE` ロックし、`state == 'pending'`・期限内・`identity.email` が `VerifiedEmail(normalized)` かつ `normalized == invitation.normalized_email` であることを検証する。
   - `(provider, provider_sub)` が既に**別の**有効 `Account` に紐づいていれば `LoginRejected(IdentityAlreadyBoundToOtherAccount)` で拒否する（既存個人アカウントの暗黙乗っ取り防止）。
   - `target_subject` の `Account` をロックし、`AccountActive` であれば `ExternalIdentity` を紐づけ、招待を `accepted` にして `LoginAllowed` を返す。
3. **組織参加チケットあり（`JoinOrganization(basis, role)`）**:
   - 招待行（および `UnderEngagement` なら `Engagement`）を検証し、`VerifiedEmail(normalized)` が `invitation.normalized_email` と一致することを確かめる。
   - `(provider, provider_sub)` に既存の有効 `Account` がある場合：
     - `AccountActive` でなければ拒否。
     - `basis` が `PartnerOrg(partner_org_id)` の契約なら `account.ownership == OwnedByOrg(partner_org_id)` を必須とし、`PartnerIndividual` または `InviteDirect` なら `account.ownership == SelfOwned` を必須とする（社労士法人との組織契約に私用個人アカウントで紛れ込むミス等を防止）。
     - 満了済み契約の旧 `Membership` が残っていれば `ended_at = now` で閉じてから新 `Membership` を作成し、招待を `accepted` にして `LoginAllowed` を返す。
   - `(provider, provider_sub)` に既存の紐づけがない場合：
     - 個人対象招待（`InviteDirect` または `PartnerIndividual` の `UnderEngagement`）であれば、新規 `SelfOwned` アカウント作成 ＋ `ExternalIdentity` 紐づけ ＋ `Membership` 作成 ＋ 招待 `accepted` を **1 トランザクション**で確定し `LoginAllowed` を返す（`PartnerOrg` の組織契約招待では、先に派遣元組織での社員アカウント紐づけが必要なため未登録からの個人作成は拒否する）。

### 5.2 主要エッジケースと対策一覧

| ケース | 対策 |
|---|---|
| `email_verified == false` による事前乗っ取り | `yata` が `UnverifiedEmail` に分類するため、型レベルで招待照合・新規紐づけ・検証済みメール更新のすべてから排除される。 |
| 既存個人アカウントと同メールでの社員誤発行 / 現役社員への二重発行 | 社員発行時に `Organization` ロック下で自組織の現役社員 `ExternalIdentity.normalized_email` および保留中招待との重複を拒否。他所で既に個人アカウントを持つ Google アカウントで社員招待を踏んだ場合も `IdentityAlreadyBoundToOtherAccount` で明示拒否し、先に個人側の退会（または別アカウント選択）を求める。 |
| 2 タブ同時コールバック / 同一招待への同時アクセス | `yata_login_attempts` の 1 回消費、`mitama_invitations` の `FOR UPDATE` ロック、`mitama_identities_active_uniq` 部分ユニーク制約で直列化。 |
| Google アカウントの作り直し（同メール・別 `sub`） | メール一致による自動再紐づけは乗っ取り防止のため行わない。社員は `OrgOwner` が「紐づけ解除＋再紐づけ招待発行」（同一 TX で `withdraw_subject` 発効）を行い、新 `sub` で招待を受け直す。個人は新招待で新 `Subject` になる。 |
| 2 人の Owner が同時に互いを外す / 停止する | `M1 Organization FOR UPDATE` ロック後にログイン可能 Owner（`is_usable_account`）数を数えるため直列化され、後発は `LastOwner` で必ず拒否される。 |
| アカウント列挙防止・監査プライバシー | 拒否時の画面・HTTP ステータス・RP への `error=access_denied` を完全共通化する。監査ログには拒否理由を残すが、未登録者の生メールや `provider_sub` は保存しない。 |

### 5.3 検証・テスト戦略（5 層）
1. **ドメイン層（純粋 Gleam）**: 状態遷移・`AssertedEmail` 型境界・ランダム操作列による不変条件（Owner 数・所有権・紐づけ一意性）テスト。
2. **PostgreSQL 18 競合層**: 「停止 vs ログイン解決」「2 Owner 同時相互除名」「同一招待への同時承諾」を実ロック待ち込みの両順序で検証。
3. **偽 Google サーバー（Gleam + `mist` + `gose`）**: 鍵ローテーション、未知 `kid` 60 秒制限、不正署名、`azp` 不一致、通信遅延、二重コールバックを検証（接続先 URL はコンストラクタ引数のみで差し替え、環境変数口は作らない）。
4. **HTTP 統合層**: Cookie ジャー付きクライアントで招待ステージング → Google 認証 → 同意 → Token → UserInfo `200` → 停止後の `401`＆進行中ログイン拒否まで一気通貫検証。
5. **実ブラウザ層（Playwright 最小 2 本）**: `/invite#token=...` → `/login` → `/consent#csrf_token=...` の一連の JS 動作と、既ログイン状態での `/portal` 2 社目招待承諾の 2 本を検証。

---

## 6. 段階的 PR ロードマップ（PR #36 マージ後の全 9 PR）

PR 1・2・3 は並行着手可能。**6 本目で社員の招待登録〜ログイン〜停止即時失効がブラウザ（および任意の Google アカウント）で完走**し、**9 本目で組織間契約・外部協力者・ポータルを含む全シナリオが自動完走**する。

| PR | 段階 | 成果物 | 完了条件（テスト・検証） |
|:---:|:---:|---|---|
| **1** | **2A** | `contracts` 拡張（`AssertedEmail`, `VerifiedExternalIdentity`, `OnboardingTicket`, `AuthCeremonySpec`, `LoginResolution`, `SubjectClaimsError`）＋ `domains/account` 前半（`Account`, `Organization`, `Home` / `Direct` 所属, `BindManagedAccount` 招待, `is_usable_account`, `LastOwner` 保護, `PendingAccountDeactivation`） | 状態遷移・`AssertedEmail` 境界・`LastOwner` 保護・操作列不変条件・OIDC 標準 19 クレーム投影の単体テスト通過 |
| **2** | **2A** | `kernel/credential` 拡張（`yac1`, `yas1`, `mit1`）＋ `domains/authn`（ログイン試行・チケット束縛状態・HMAC 導出仕様・Google ID Token 検証と `AssertedEmail` 変換） | 検証表の全項目（`iss` 両表記・`aud`/`azp`・`crit`・`nonce`・`email_verified` 分岐・`auth_time` 丸め）のテスト通過 |
| **3** | **2B** | `apps/kukuri` の 6 つの汎用拡張（起動合成口・同一 TX `withdraw_subject_with_repos`・`IdTokenClaimsError` 拡張・メトリクス登録口・`verify_access_token` 切り出し・`complete_external_login_with_cookie`） | 既存テスト＋PR #36 テスト全通過。偽造 Flow Cookie 拒否、および外側 TX 失敗時に `withdraw_subject` も一緒にロールバックされることを確認 |
| **4** | **2B** | `apps/mitama` 前半（PG18 スキーマ・マイグレーション・ストア・組織作成・社員発行＆`BindManagedAccount` 招待・停止／再開／回収／再紐づけ・同一 TX 失効合成・監査記録） | PG18 上で「停止 vs ログイン解決」「2 Owner 同時操作」「同一招待への二重紐づけ拒否」を両順序のロック待ち込みで検証 |
| **5** | **2B** | `apps/yata`（Google クライアント・JWKS OTP Actor・`yata_login_attempts` PG 保存・`/invite` ステージングと `OnboardingInspectorPort` 連携・偽 Google サーバー） | 招待付き／通常ログイン、鍵交換、未知 `kid` 60 秒制限、Login CSRF 非破壊、二重コールバック拒否のテスト通過 |
| **6** | **2C** | `apps/mikoshi` 前半（同一 BEAM 起動・`/invite` / Login UI / Consent UI・Internal 運用者 API・Public `/mitama/*` `OrgOwner` Bearer API・クレーム Port 配線） | **【マイルストーン 1】** 組織作成→初期 Owner 招待登録→社員発行→招待ログイン→同意→Token→UserInfo `200`→停止→UserInfo `401`＆進行中ログイン拒否まで自動テスト完走。本物の Google OAuth（通常の Gmail でも Workspace でも可）で手動 1 回完走確認 |
| **7** | **2D** | `Engagement`（契約）・`JoinOrganization` 招待（外部協力者 `UnderEngagement` ＆個人 `Direct`）・新規 `SelfOwned` アカウント作成と既ログイン時の招待承諾 API | 契約作成・終了・`ends_at` 自然満了・満了後の新契約再招待・`PartnerOrg` への個人アカウント誤承諾拒否のテスト通過 |
| **8** | **2D** | `check_access` API（`client_credentials` + `verify_access_token` + クライアント別許可リスト）と検証用サンプル RP ハンドラ | 許可リスト外組織の問い合わせ拒否、契約終了・社員停止・紐づけ解除のそれぞれで次のリクエストから拒否されることを確認 |
| **9** | **2D** | 管理・招待承諾ポータル画面（`/portal`、既 SSO ログイン時の 2 社目招待承諾 UI 含む）＋ Playwright ブラウザテスト 2 本 ＋ 完成シナリオ自動統合テスト | **【マイルストーン 2】** 下記の完成シナリオ 1〜5 が全自動で通過、`mise run check` 全 14 パッケージ通過、`BAD_REPORTS=0`、本番 Erlang FFI 9 ファイル維持 |

### 最終完成シナリオ（PR 9 自動検証対象）
1. A 社の社員、社労士法人 X の社員、個人の監査人が、それぞれの招待リンクから Google で本人確認してアカウントを有効化する。
2. X の社員（組織間 `Engagement`）と個人の監査人（個人 `Engagement`）が、A 社からの招待を承諾して参加する。X の社員は B 社にも同様に参加する。
3. A 社が X との `Engagement` を終了する → X の社員は A 社の `check_access` で即座に拒否されるが、**同じセッションのまま B 社を引き続き利用できる**。個人の監査人は影響を受けない。
4. A 社のオーナーが X の社員のアカウント自体を停止しようとしても権限外として拒否される。
5. X のオーナーが自社社員を停止する → **同一トランザクションで全セッション・RT が失効し、B 社でも即座に使えなくなり、UserInfo は `401`、リフレッシュは `400 invalid_grant` となり、停止前に始まっていた進行中ログインも完了しない**。
