# 可用性分離（3 独立 DB プール＋Outbox）・単一アカウント認証（薄レルム）・メール確認（OTP）・パスワード認証 設計仕様書

- **作成日**: 2027-01-02（全面改訂）
- **対象リポジトリ**: `/home/antigravity/yknno/mikoshi`（ベースコミット: `8502db5` / PR #43 マージ済み）
- **ステータス**: 設計承認待ち（実装前レビュー対象）
- **前提**: 本番運用開始前のため、ユーザー合意のもと PostgreSQL スキーマの破壊的更新を許容する

---

## 1. 背景と設計転換（Intent & Why）

Phase 2（PR #37〜#41）、PR #43、および本 PR の初版（`YataSubject` 案）を通じて、次の 2 つの構造的なねじれが顕在化した。

1. **認証層への認可の混入**: 「組織管理アカウント（`OwnedByOrg`）」と「個人アカウント（`SelfOwned`）」を認証層（`yata`）で区別しようとした結果、`AuthorityManagedEmail` のような歪なフラグや `AllowedAuthMethod` の境界漏れ、あるいは「同一メールで複数レルムに別 `Subject` を持つ」アカウント切替の複雑さが次々に噴出した。
2. **共有 DB プール・共有トランザクションによる可用性喪失**: `kukuri`・`yata`・`mitama` が 1 つの PostgreSQL プールと共有トランザクション（`M -> Y -> K`）を握っているため、最も QPS が跳ねやすい `POST /mitama/access/check` で `mitama` が飽和した瞬間に、`yata`（ログイン）も `kukuri`（トークン更新・UserInfo）も巻き添えで共倒れする。

本仕様書ではこの 2 点を根本から解き直し、次の 3 本柱で再構成する。

1. **`yata`（純粋な認証・アカウント台帳）**: 全ユーザーを対等な **単一種類のアカウント（`Subject` = `usr_...`）** として扱う。一番外側に薄い **`realm_id` 名前空間**（`yata_realms`）だけ敷き、メール・外部 IdP の一意制約を `(realm_id, ...)` で切る。ただし **当面は全ユーザーを既定レルム `'default'` に入れ、ログイン時のレルム指定 UI やアカウント切替ピッカーは作らない**（将来の企業専用 SAML レルムや空間分離にスキーマ破壊なしで備えるための最小限の受け皿）。
2. **`mitama`（純粋な認可・組織・契約・`check_access`）**: 認証資格情報もアカウント所有権（`OwnedByOrg` / `SelfOwned`）も一切持たない。社員と外部協力者の違いは **`Membership`（`Direct` / `UnderEngagement`）と `Engagement`（`PartnerOrg` / `PartnerIndividual`）** だけで表す。派遣元組織 `X` がメンバーの `Direct` 所属を停止／解除すれば、`mitama.check_access` は `yata` や `kukuri` を一切待たずに **`0ms` で自 DB のみから `X` と派遣先 `A` / `B` を同時遮断** する。
3. **3 独立 DB プール＋`kagura` Outbox によるバルクヘッド隔離**: `kukuri_pool`・`yata_pool`・`mitama_pool` の 3 プールに完全分離し、**パッケージをまたぐ共有トランザクションを廃止** する（設定により別 DB インスタンス／別スキーマへそのまま分離可能）。サービス間の状態波及は既存 [`kagura`](../../../kagura/gleam.toml) の Outbox トピックと単調連番・カットオフ時刻で非同期・冪等に収束させる。

---

## 2. ゴール・非ゴール・アンチゴール

### ゴール
1. **障害隔離（バルクヘッド可用性）**
   - `mitama` DB が飽和・停止していても、既存ユーザーのログイン（Google / パスワード）、OTP メール変更、パスワード変更／リセット、認証手段追加／解除、`/oauth/token` リフレッシュ、`/oauth/userinfo` が動作し続けること。
   - `yata` DB や Google OIDC、メール送信が停止していても、有効な Access Token に対する `POST /mitama/access/check`（および `mitama` 内の組織管理操作）が動作し続けること。
   - `yata`・`mitama` が両方停止していても、`kukuri` 内の既存セッションによるトークン更新・UserInfo は動作し続けること（ただし停止直後の失効は Outbox 収束後になるトレードオフを受け入れる）。
2. **薄い `realm_id` 名前空間と単一アカウント台帳（`yata`）**
   - `yata_realms`（既定 `'default'` をマイグレーションで投入、`allow_open_registration = FALSE`）と単一種類の `yata_accounts`（共通 `Subject`、`confirmed_email`、`AccountProfile`、`security_version`、`projection_seq`）。
3. **純粋な認可モデル（`mitama`）**
   - `mitama_subject_projections`（ローカル投影）＋ `Organization` ＋ `Engagement` ＋ `Membership`（`Direct` / `UnderEngagement`、`active` / `suspended` / `ended`）＋ `Invitation`。
   - `PartnerOrg(X)` 契約経由のアクセスは、`X` 組織の `active` かつ本人の `X` における `Direct` 所属が `active` であることを `check_access` 時に必須とする。
4. **カットオフ時刻付き失効（`kukuri`）**
   - `withdraw_subject_at` / `revoke_subject_sessions_and_grants_at` を追加し、`created_at <= cutoff_at` のセッション・フロー・Grant・Consent のみを対象にする。Outbox の遅延リトライが再ログイン後の新しいセッションを誤爆しないことを保証する。
5. **メール確認（6 桁 OTP）・`MailSenderPort`・メールアドレス＋パスワード認証**
   - `MailSenderPort`（開発用 `dev_log_mail_sender` とテスト／E2E 用 `memory_capture_mail_sender`）を `yata` に定義。
   - HMAC-SHA256 署名付き **`RegistrationGrant`** により、`yata` は `/login` 登録時に `mitama` DB を叩かず招待メール適格性を CPU 検証する。
   - 確認済みメールアドレス変更、`1:N` 認証手段（Google OIDC / PBKDF2-HMAC-SHA256 パスワード）管理、招待登録、通常ログイン、OTP パスワードリセットを一貫して提供する。

### 非ゴール
- マルチレルム UI・組織ごとの専用レルム作成（当面は `'default'` 単一レルムのみ有効）。
- WebAuthn / Passkey（2FA パスキー・パスワードレスパスキーともに後続フェーズへ保留）。
- セッション単位の認証強度（`acr`）必須ポリシーおよび Step-up 再認証（2FA／パスキー導入時に改めて設計する）。
- 本番向け SMTP / SES / SendGrid 送信アダプタ（`MailSenderPort` の差し替え口のみ用意）。
- 組織オーナーによる招待作成時の招待メール自動送信（オーナーが `/invite#<ticket>` をコピーして渡す現行運用を維持）。
- 組織／契約単位のメールドメイン許可・拒否ポリシー。
- マジックリンクによるパスワードレスログイン。
- S2S 別プロセス HTTP 通信・`SignedLoginAssertion` の本番配線（同一 BEAM 内の 3 独立プール＋`kagura` Outbox とし、将来別プロセス化できるポート境界だけ保つ）。

### アンチゴール（満たせない場合は設計違反）
- **新規 `.erl` FFI ファイルの追加禁止**: 本番 `.erl` ファイル数は **`9`** を維持する（既存 [`log_redaction_ffi.erl`](../../../apps/kukuri/src/kukuri/internal/log_redaction_ffi.erl) の更新のみ許可）。`domains/*` および `apps/{yata,mitama,mikoshi}` への `@external` 追加禁止。
- **水平依存・共有 TX の禁止**: `apps/kukuri`・`apps/yata`・`apps/mitama` は互いに import せず、`kukuri_pool`・`yata_pool`・`mitama_pool` をまたぐ単一トランザクションや外部キー制約を一切張らない。
- **認証・認可の再混入禁止**: `yata` に組織・契約・ロール・アカウント所有権（`OwnedByOrg` / `AuthorityManagedEmail`）を持ち込まない。`mitama` に外部 IdP 名・`provider_sub`・パスワードハッシュ・OTP・`AllowedAuthMethod` を持ち込まない。
- **OTP 試行回数のロールバック禁止**: 不正な確認コード入力時の `attempt_count + 1` はエラー返却前に確実にコミットする。
- **アカウント列挙の禁止**: パスワードログイン、パスワードリセット開始、メール変更開始のレスポンス（HTTP ステータス・エラーコード・応答時間）からアカウント有無を判別できてはならない。

---

## 3. 採用したアプローチと検討経緯

| 案 | 内容 | 不採用／採用の理由 |
|---|---|---|
| 前案（`YataSubject` + `AuthorityManagedEmail` + 共有 TX） | `yata` に `YataSubject` とメール管理フラグを持たせ、`M -> Y -> K` 共有 TX で連動 | 認証に認可（個人／組織管理）が混入して座りが悪く、さらに `mitama` DB 飽和でログインまで共倒れするため不採用 |
| 組織 1:1 レルム・複数 `Subject` 切替案 | 組織ごとに `yata` のレルムを 1:1 で作り、同一メールで複数 `Subject` を並立させる | 企業専用アカウントの厳密分離は得られるが、パスワードログイン時のレルム指定やピッカー UX が重くなり、組織と認証が依然密結合になるため見送り |
| **本案（採用）: 単一アカウント＋薄 `realm_id`（`yata`）× 純粋認可（`mitama`）× 3 独立プール＋Outbox** | アカウントは 1 種類に統一し、`yata` に将来の逃げ道として薄い `realm_id = 'default'` だけ敷く。社員／委託の統制は `mitama` の所属・契約に閉じ込め、サービス間は `kagura` Outbox＋カットオフ時刻／単調連番で疎結合連携する | **境界が最も単純明快で、可用性分離（バルクヘッド）と将来の専用レルム／パスキー拡張の両方に耐えるため採用** |

### 共有 TX 廃止に伴うトレードオフ（明示）
- `mitama` での所属停止・契約終了は `check_access` に **即座（0ms）** に反映される。
- `yata` での退会・運営緊急停止・メール変更・パスワード変更・手段解除から `kukuri` セッション失効（および `mitama` 投影更新）までは、`kagura` Outbox 経由（平常時は即時ディスパッチ通知により数ミリ秒、相手 DB 障害時は復旧後に自動収束）となる。
- `kukuri` の `/oauth/userinfo` および `/oauth/token`（SSO / リフレッシュ）は `subject_claim_snapshots`（`kukuri` DB 内）を返すため、メール変更が既存 UserInfo に反映されるのも Outbox 収束後になる（メール変更時は `revoke_subject_sessions_and_grants_at` でセッション／RT が失効し、既に発行済みのステートレス `at+jwt` は短い TTL〔既定 300 秒〕まで新クレームで応答した後に再ログインが要求される）。

---

## 4. アーキテクチャ・パッケージ責務・型契約

### 4.1 3 独立 DB プールと設定（`apps/mikoshi`）
- [`apps/mikoshi/src/mikoshi/config.gleam`](../../../apps/mikoshi/src/mikoshi/config.gleam#L14-L25) を拡張し、次の環境変数を受け取る（未設定時は開発利便性のため `DATABASE_URL` を使うが、**コネクションプールは必ず 3 つ別々に起動する**）:
  - `DATABASE_URL`: `kukuri_pool`（必須、既存どおり）
  - `MIKOSHI_YATA_DATABASE_URL`: `yata_pool`（任意、既定は `DATABASE_URL`）
  - `MIKOSHI_MITAMA_DATABASE_URL`: `mitama_pool`（任意、既定は `DATABASE_URL`）
  - `MIKOSHI_REGISTRATION_GRANT_SECRET`: `RegistrationGrant` HMAC-SHA256 署名鍵（必須、32 バイト以上。`base64url` 形式）
  - `MIKOSHI_MAIL_ADAPTER`: `dev_log` のみ受理（未設定／未知値は起動エラー・フェイルクローズ）
- **同一 DB で 3 プールを動かすローカル開発／テスト時の分離規則**:
  - `kagura` のマイグレーションは 3 プールそれぞれで実行しても `CREATE TABLE IF NOT EXISTS` のため冪等。
  - 各サービスの Outbox ワーカーは **専用 `topic` 文字列のみを claim する**（`kukuri`: `"kukuri.bcl"`、`yata`: `"yata.to_kukuri"` / `"yata.to_mitama"`、`mitama`: `"mitama.account_withdrawal"`）。
  - テスト時のクリーンアップはトピック指定削除または全表 TRUNCATE を用いる。
  - 本番で別 DB インスタンス／別スキーマに割る際は環境変数を変えるだけでコード変更ゼロで分離できる。

### 4.2 `kernel`（`mikoshi_kernel`）
[`mikoshi_kernel.gleam`](../../../kernel/src/mikoshi_kernel.gleam#L27-L110) に `RealmId` を追加する。ユーザー識別子は全サービス共通で既存の **`Subject`（`usr_...`）** を使う（`YataSubject` の二重 ID は不要）。

```gleam
pub opaque type RealmId {
  RealmId(String)
}

pub fn new_realm_id(value: String) -> Result(RealmId, KernelError)
pub fn realm_id_to_string(realm_id: RealmId) -> String
pub fn default_realm_id() -> RealmId // "default"
```

### 4.3 `contracts`（`mikoshi_contracts`）
既存の `ClaimMaterial`・`ExternalLoginResult`・`AssertedEmail`・`VerifiedExternalIdentity`・`normalize_email` を維持しつつ、Phase 2 の `AuthCeremonySpec` / `LoginResolution` / `SubjectClaimsError` を次の疎結合契約へ整理する。

```gleam
/// `mitama` が `POST /mitama/invitations/prepare` で発行し、
/// `yata` が `mitama` DB へ一切触れずに CPU のみで招待登録適格性を検証するための署名付きトークン中身。
pub type RegistrationGrantClaims {
  RegistrationGrantClaims(
    realm_id: RealmId,
    invitation_id: String,
    expected_normalized_email: String,
    org_name: String,
    expires_at: Timestamp,
  )
}

/// `yata` から `mitama`（招待承諾時の同期取得、および `yata.to_mitama` Outbox）へ渡す最小投影。
pub type VerifiedSubjectSnapshot {
  VerifiedSubjectSnapshot(
    subject: Subject,
    realm_id: RealmId,
    confirmed_email: String,
    confirmed_normalized_email: String,
    display_name: Option(String),
    is_usable: Bool,
    projection_seq: Int,
  )
}
```

- **境界の純度**: `RegistrationGrantClaims` にはロール・契約・組織 ID を含めない。`VerifiedSubjectSnapshot` にはプロバイダ名・`provider_sub`・パスワードハッシュ・`amr`・`acr` を含めない。
- `AllowedAuthMethod` や `AuthCeremonySpec.allowed_methods` は存在しない。利用可能なログイン／登録手段の一覧は 100% `yata` が `/login/context` 等で返す。

### 4.4 `apps/kukuri` — カットオフ時刻付き失効とスナップショット完結
[`admin_service.gleam`](../../../apps/kukuri/src/kukuri/usecase/admin_service.gleam#L707-L853) を拡張し、遅延 Outbox リトライに安全なカットオフ付き失効関数を追加する。

```gleam
pub fn withdraw_subject_at(
  deps: Deps,
  subject: Subject,
  cutoff_at: Timestamp,
  session_reason: TerminationReason,
  grant_reason: grant.GrantRevocationReason,
) -> Result(SubjectWithdrawalStats, UsecaseError)

pub fn revoke_subject_sessions_and_grants_at(
  deps: Deps,
  subject: Subject,
  cutoff_at: Timestamp,
  session_reason: TerminationReason,
  grant_reason: grant.GrantRevocationReason,
) -> Result(SubjectWithdrawalStats, UsecaseError)
```

- **カットオフ規則**:
  1. `subject_withdrawals.withdrawn_at` は **`GREATEST(withdrawn_at, cutoff_at)`** で単調更新する（既存より古い `cutoff_at` が後から届いても後退させない）。
  2. `sessions` は `created_at <= cutoff_at` の `Active` 行のみ終了＋BCL ジョブ投入する。
  3. `grants`（および配下 `refresh_tokens`）は `created_at <= cutoff_at` の `Active` 行のみ失効させる。
  4. `consents`（`withdraw_subject_at` のみ）は `updated_at <= cutoff_at` の行のみ削除する（**ビルダー判断**: `cutoff_at` 後に再同意された行を古い Outbox ジョブで消さないため）。
  - 既存の `withdraw_subject` / `revoke_subject_sessions_and_grants` は `cutoff_at = deps.clock.now()` で維持する。
- **独立稼働のための `IdTokenClaimsPort` / `UserInfoClaimsPort` 配線（`apps/mikoshi`）**:
  - **ビルダー判断**: `apps/kukuri` 既存ポートの仕組みを活かすため、`apps/mikoshi` の [`app.gleam`](../../../apps/mikoshi/src/mikoshi/app.gleam#L218-L250) は `mitama` を一切呼ばず **`yata` のスナップショット読取も挟まない `default_oidc_userinfo_claims` / `default_oidc_id_token_claims` に近づけるか、`kukuri` 自身がログイン時の `ClaimMaterial` スナップショットを返す構成** とする。
  - **既存 `kukuri` コード確認に基づく重要な整理**:
    - [`id_token_claims.gleam`](../../../apps/kukuri/src/kukuri/port/id_token_claims.gleam#L31-L43) の `default_oidc_id_token_claims()` は `material_opt == Some(material)`（初回コード交換）をそのまま投影し、`None`（SSO / リフレッシュ）は空を返す。一方 [`userinfo_claims.gleam`](../../../apps/kukuri/src/kukuri/port/userinfo_claims.gleam#L40-L42) の `default_oidc_userinfo_claims()` は `sub` のみ返す。
    - したがって **`kukuri` の DB に `subject_claim_snapshots(subject, claim_material_json, updated_at)` テーブルを 1 枚追加するか、または `apps/kukuri` 側で `complete_external_login` 時に保存した最新 `claim_material` を `Session` / `Grant` から引く** 必要がある。
    - **ビルダー判断（最小変更・最高可用性・復活防止）**: `apps/kukuri` の Migration v3 として **`subject_claim_snapshots`（トゥームストーン兼クレーム投影）** を追加し、`complete_external_login` 時（`openid` のみの場合も含め全ログインで必須 upsert）と `yata.to_kukuri` Outbox（メール変更／プロフィール更新／停止／`withdraw_subject_at`）で更新する。
      - `status = 'retired'`（`retired_at` 設定・`claims_json = NULL`）の行は **物理削除せず最小のトゥームストーンとして保持** する。一度 `retired_at IS NOT NULL` になった `Subject` は再利用されないため、別トピック（`"yata.to_kukuri"` vs `"mitama.account_withdrawal"`）の遅延リトライが後から届いても、**PII の再挿入（ゾンビ復活）は原理的に起きない**。
      - `IdTokenClaimsPort` / `UserInfoClaimsPort` は、`subject_claim_snapshots` の行が存在しないか `status <> 'active'` の場合に **`SubjectInactive`**（`/oauth/userinfo` は `401 invalid_token`、`/oauth/token` は `400 invalid_grant`）を返す。メール変更時は `status = 'active'` のまま `claims_json` を更新し、`revoke_subject_sessions_and_grants_at` でセッション／RT を失効させる（発行済みのステートレス `at+jwt` は短い TTL〔既定 300 秒〕まで新クレームで応答する）。
      - これにより **`kukuri` は `yata` と `mitama` が両方停止していても、`/oauth/token`（SSO / リフレッシュ）と `/oauth/userinfo` で完全な標準クレームを返し続けられる**！

### 4.5 `domains/authn`（`yata_authn`）— 純粋 Gleam（0 FFI）
`yata` は単一種類の認証アカウントを完全に所有する。

1. **`yata_authn/account.gleam`**
   - `YataAccountStatus`: `YataAccountActive` | `YataAccountSuspended(suspended_at, reason)` | `YataAccountRetired(retired_at, reason)`
   - `YataAccount`: `realm_id`, `subject`, `confirmed_email`, `confirmed_normalized_email`, `status`, `profile`（`display_name`, `given_name`, `family_name`, `picture_url`, `locale`, `updated_at`）, `security_version`, `projection_seq`, `created_at`, `email_confirmed_at`。
   - `OidcCredential` / `PasswordCredential`（`1:N` 認証手段）。
   - 主な不変条件:
     - 作成（OIDC 経由）時は `VerifiedEmail` 必須。
     - 追加 OIDC 連携時は `YataAccountActive` であれば別メール（`UnverifiedEmail` / `NoEmail` 含む）でもログイン手段として連携可能だが、**`confirmed_email` は絶対に上書きしない**。
     - 認証手段の解除は、解除後に **有効かつ運営ブロックされていない** 手段が `>= 1` 残る場合のみ許可（`CannotUnlinkLastUsableFactor`）。
     - 確認済みメール変更は `YataAccountActive` であれば常に本人操作で可能（アカウント種別による分岐なし）。
     - `is_usable(account, active_unblocked_factors)`: `YataAccountActive` かつ `active_unblocked_factors >= 1`。
2. **`yata_authn/claims_projection.gleam`**（`domains/account` から移設）
   - `project_oidc_claims(account: YataAccount) -> Result(ClaimMaterial, ContractError)`: `account.profile` と `account.confirmed_email`（`email_verified: true`）を投影する（`NullClaim`・`hd` は禁止）。
3. **`yata_authn/registration_grant.gleam`**
   - `RegistrationGrantClaims` の JSON 化・HMAC-SHA256 署名（ドメイン分離 `"yata:reg-grant:v1:"`）・定数時間検証・期限判定（`now < expires_at`）を純粋 Gleam で実装。
4. **`yata_authn/otp.gleam`**
   - `OtpPurpose`: `RegisterAccount` | `ChangeEmail` | `ResetPassword`
   - 6 桁 ASCII 数字検証、ドメイン分離 SHA-256 ハッシュ `<<"yata:email-otp:v1:", realm_id:utf8, ":", challenge_id:utf8, ":", purpose:utf8, ":", code:utf8>>`。
   - **`expected_security_version: Option(Int)`**: 開始時点の `yata_accounts.security_version` を保存し、確定時に現在値と一致しない（途中でメール変更・パスワード変更・停止・退会が起きた）場合は **`OtpStaleSecurityVersion` で拒否** する。
   - TTL `600` 秒、`max_attempts = 5`、再送クールダウン `30` 秒、同一キーあたり `5` 回 / `600` 秒。
5. **`yata_authn/password.gleam`（PR 3）**
   - `PasswordCrypto` 注入（0 FFI）。UTF-8 バイト長 `12..128` バイト、NUL バイト禁止（trim しない）。
   - PHC 風形式: `"$pbkdf2-sha256$i=210000$<salt_b64url>$<dk_b64url>"`（salt 16B / dk 32B、`i=<N>` で将来無停止引き上げ可）。
   - 未登録・停止時も同 iterations の固定ダミーハッシュで `verify_or_dummy` を回す。
6. **`yata_authn/attempt.gleam`**
   - `AttemptIntent`: `LoginIntent(auth_flow_id: AuthFlowId, reg_grant_token: Option(String))` | `LinkOidcIntent(realm_id: RealmId, subject: Subject, expected_security_version: Int)`。

### 4.6 `domains/account`（`mitama_account`）— 純粋な認可ドメイン（0 FFI）
認証手段・所有権・`claims_projection`・`login_resolution`・`PendingAccountDeactivation`（`kukuri` 受領証）をすべて撤去し、次の 5 モジュールへ純化する。

1. **`organization.gleam`**: `Organization`（`OrganizationActive` | `OrganizationSuspended` | `OrganizationDissolved`）、`Engagement`（`PartnerOrg(org_id)` | `PartnerIndividual`、`ends_at`、`ended_at`）。
2. **`subject_projection.gleam`**: `SubjectProjection(subject, is_usable, display_email, withdrawn_at, yata_projection_seq)`。`apply_projection_update` は `incoming_seq > current_seq` のときのみ更新し、**かつ既に `withdrawn_at != None` の行は絶対に `is_usable = True` に戻さない**（退会処理中の古い `yata.to_mitama` イベントによるゾンビ復活を防止）。
3. **`membership.gleam`**:
   - `MembershipBasis`: `DirectMembership` | `UnderEngagement(engagement_id: EngagementId)`
   - `OrgRole`: `OrgOwner` | `OrgMember`（`OrgOwner` は `DirectMembership` のみ）
   - `MembershipStatus`: `MembershipActive` | `MembershipSuspended(suspended_at, reason)` | `MembershipEnded(ended_at)`
   - `suspend_membership` / `resume_membership` / `revoke_membership` / `leave_organization` / `change_role` / `dissolve_organization`。
   - **LastOwner 保護**: 解散前の非解散組織において、`DirectMembership`・`OrgOwner`・`MembershipActive`・かつ投影が `is_usable == True` かつ `withdrawn_at == None` のメンバーが常に 1 人以上残ることを強制（`suspend_membership` / `revoke_membership` / `leave_organization` / `change_role` / `withdraw_self` すべてに適用）。
   - **解散ルール**: `dissolve_organization` は、`DirectMembership` の他メンバーが残っていてもよいが（すべて `ended` 化する）、オーナーは本人のみ（LastOwner）でも可。`Organization` を `dissolved` にし、自組織 host / partner の全 `Engagement` を終了し、全 `Membership` を終了し、全保留 `Invitation` を取り消す。
4. **`invitation.gleam`**:
   - `InviteMembershipBasis`: `InviteDirect` | `InviteUnderEngagement(EngagementId)`（`BindManagedAccount` は撤廃）。
   - 状態機械: `InvitationPending` → `InvitationAccepted` | `InvitationRevoked` | `InvitationExpiredState`。
5. **`access.gleam`**:
   ```gleam
   pub fn check_access(
     subject_proj_opt subject_proj_opt: Option(SubjectProjection),
     host_org host_org: Organization,
     membership_opt membership_opt: Option(Membership),
     engagement_opt engagement_opt: Option(Engagement),
     partner_org_opt partner_org_opt: Option(Organization),
     partner_direct_membership_opt partner_direct_membership_opt: Option(Membership),
     now now: Timestamp,
   ) -> AccessDecision
   ```
   すべて満たすときだけ `AccessAllowed(role: membership.role)`:
   1. `subject_proj_opt` が `Some(p)` かつ `p.is_usable == True` かつ `p.withdrawn_at == None`
   2. `host_org` が `OrganizationActive`
   3. `membership_opt` が `Some(m)` で `(host_org.id, subject)` に一致し `MembershipActive`
   4. `m.basis == DirectMembership` なら許可
   5. `m.basis == UnderEngagement(eng_id)` なら、`eng` が有効（未終了かつ期限内）であり、さらに `eng.partner == PartnerOrg(pid)` の場合は **`partner_org` が `OrganizationActive` かつ `partner_direct_membership_opt` が `Some(pm)`（`pm.org_id == pid`、`pm.basis == DirectMembership`、`pm.status == MembershipActive`）** であること。満たさなければ `AccessDenied(PartnerMembershipInactiveOrMissing)`。

---

## 5. PostgreSQL 18 スキーマ（3 独立 DB、クロス FK ゼロ）

### 5.1 `kukuri` Migration v3（`subject_claim_snapshots`）
```sql
CREATE TABLE IF NOT EXISTS subject_claim_snapshots (
  subject TEXT COLLATE "C" PRIMARY KEY,
  status TEXT COLLATE "C" NOT NULL CHECK (status IN ('active', 'suspended', 'retired')),
  schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
  claims_json JSONB,
  projection_seq BIGINT NOT NULL DEFAULT 0 CHECK (projection_seq >= 0),
  updated_at BIGINT NOT NULL CHECK (updated_at >= 0),
  retired_at BIGINT,
  CONSTRAINT subject_claim_snapshots_status_chk CHECK (
    (status = 'active' AND claims_json IS NOT NULL AND jsonb_typeof(claims_json) = 'object' AND retired_at IS NULL)
    OR (status = 'suspended' AND retired_at IS NULL)
    OR (status = 'retired' AND claims_json IS NULL AND retired_at IS NOT NULL)
  )
);
```
- **単調更新・PII 非復活保証**:
  - `upsert_claim_snapshot` は **`WHERE subject_claim_snapshots.retired_at IS NULL AND EXCLUDED.projection_seq >= subject_claim_snapshots.projection_seq`** の条件付きで更新する（`retired_at IS NOT NULL` の行は二度と `'active'` に戻らず、`claims_json` も再挿入されない）。
  - `withdraw_subject_at`（退会時）は行を削除せず `status = 'retired', claims_json = NULL, retired_at = COALESCE(retired_at, cutoff_at)` を upsert する（PII は即消去しつつ、`purge_expired` に影響されない恒久トゥームストーンを残す）。`suspend` 時（運営停止）は `status = 'suspended'` へ更新する。

### 5.2 `yata` Migration v2（PR 1・PR 2）および v3（PR 3）
```sql
-- PR 1 (v2): 旧 v1 一時テーブルを置換
DROP TABLE IF EXISTS yata_login_attempts;

-- Y0: 薄いレルム名前空間（当面 'default' のみ使用）
CREATE TABLE yata_realms (
  id TEXT COLLATE "C" PRIMARY KEY CHECK (octet_length(id) BETWEEN 1 AND 64),
  status TEXT COLLATE "C" NOT NULL CHECK (status IN ('active', 'disabled')),
  allow_open_registration BOOLEAN NOT NULL DEFAULT FALSE,
  created_at BIGINT NOT NULL CHECK (created_at >= 0)
);
INSERT INTO yata_realms (id, status, allow_open_registration, created_at)
VALUES ('default', 'active', FALSE, 0)
ON CONFLICT (id) DO NOTHING;

-- Y1: 単一種類の認証アカウント台帳（認証系の競合はこの 1 行ロック + security_version で完結）
CREATE TABLE yata_accounts (
  subject TEXT COLLATE "C" PRIMARY KEY CHECK (octet_length(subject) BETWEEN 1 AND 128),
  realm_id TEXT COLLATE "C" NOT NULL REFERENCES yata_realms(id) ON DELETE RESTRICT,
  status TEXT COLLATE "C" NOT NULL CHECK (status IN ('active', 'suspended', 'retired')),
  confirmed_email TEXT NOT NULL CHECK (octet_length(confirmed_email) BETWEEN 3 AND 254),
  confirmed_normalized_email TEXT COLLATE "C" NOT NULL CHECK (octet_length(confirmed_normalized_email) BETWEEN 3 AND 254),
  display_name TEXT,
  given_name TEXT,
  family_name TEXT,
  picture_url TEXT,
  locale TEXT,
  profile_updated_at BIGINT NOT NULL CHECK (profile_updated_at >= 0),
  email_confirmed_at BIGINT NOT NULL CHECK (email_confirmed_at >= 0),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  suspended_at BIGINT,
  suspension_reason TEXT,
  retired_at BIGINT,
  retire_reason TEXT,
  operator_hold_at BIGINT,
  operator_hold_reason TEXT,
  security_version BIGINT NOT NULL DEFAULT 1 CHECK (security_version >= 1),
  projection_seq BIGINT NOT NULL DEFAULT 1 CHECK (projection_seq >= 1),
  CONSTRAINT yata_accounts_status_chk CHECK (
    (status = 'active' AND suspended_at IS NULL AND suspension_reason IS NULL AND retired_at IS NULL AND retire_reason IS NULL AND operator_hold_at IS NULL AND operator_hold_reason IS NULL)
    OR (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND retired_at IS NULL AND retire_reason IS NULL)
    OR (status = 'retired' AND retired_at IS NOT NULL AND retire_reason IS NOT NULL AND suspended_at IS NULL AND suspension_reason IS NULL)
  ),
  CONSTRAINT yata_accounts_op_hold_chk CHECK (
    (operator_hold_at IS NULL AND operator_hold_reason IS NULL)
    OR (operator_hold_at IS NOT NULL AND operator_hold_reason IS NOT NULL AND octet_length(operator_hold_reason) BETWEEN 1 AND 512)
  )
);
CREATE UNIQUE INDEX yata_accounts_realm_email_uniq
  ON yata_accounts (realm_id, confirmed_normalized_email)
  WHERE status <> 'retired';

-- Y2a: 外部 OIDC 認証手段
CREATE TABLE yata_oidc_credentials (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  realm_id TEXT COLLATE "C" NOT NULL REFERENCES yata_realms(id) ON DELETE RESTRICT,
  subject TEXT COLLATE "C" NOT NULL REFERENCES yata_accounts(subject) ON DELETE RESTRICT,
  provider TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider) BETWEEN 1 AND 64),
  provider_sub TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider_sub) BETWEEN 1 AND 255),
  provider_email TEXT,
  provider_normalized_email TEXT COLLATE "C",
  provider_email_verified BOOLEAN NOT NULL,
  linked_at BIGINT NOT NULL CHECK (linked_at >= 0),
  last_login_at BIGINT NOT NULL CHECK (last_login_at >= linked_at),
  unlinked_at BIGINT CHECK (unlinked_at IS NULL OR unlinked_at >= linked_at),
  unlink_reason TEXT,
  CONSTRAINT yata_oidc_verified_norm_chk CHECK (
    (provider_email_verified = TRUE AND provider_email IS NOT NULL AND provider_normalized_email IS NOT NULL)
    OR (provider_email_verified = FALSE AND provider_normalized_email IS NULL)
  )
);
CREATE UNIQUE INDEX yata_oidc_active_uniq
  ON yata_oidc_credentials (realm_id, provider, provider_sub)
  WHERE unlinked_at IS NULL;
CREATE INDEX yata_oidc_subject_active_idx
  ON yata_oidc_credentials (subject, id)
  WHERE unlinked_at IS NULL;

-- Y3: 運営による外部 IdP 隔離ブロック（source_subject は停止トリガーの Subject）
CREATE TABLE yata_operator_identity_blocks (
  realm_id TEXT COLLATE "C" NOT NULL REFERENCES yata_realms(id) ON DELETE RESTRICT,
  provider TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider) BETWEEN 1 AND 64),
  provider_sub TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider_sub) BETWEEN 1 AND 255),
  source_subject TEXT COLLATE "C" NOT NULL REFERENCES yata_accounts(subject) ON DELETE RESTRICT,
  blocked_at BIGINT NOT NULL CHECK (blocked_at >= 0),
  reason TEXT NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 512),
  PRIMARY KEY (realm_id, provider, provider_sub, source_subject)
);
CREATE INDEX yata_op_id_blocks_source_idx ON yata_operator_identity_blocks (source_subject);

-- 短期 OIDC 試行
CREATE TABLE yata_login_attempts (
  id TEXT COLLATE "C" PRIMARY KEY,
  intent TEXT COLLATE "C" NOT NULL CHECK (intent IN ('login', 'link')),
  realm_id TEXT COLLATE "C" NOT NULL REFERENCES yata_realms(id) ON DELETE RESTRICT,
  flow_id TEXT COLLATE "C",
  link_subject TEXT COLLATE "C",
  expected_security_version BIGINT,
  reg_grant_token TEXT,
  state_hash BYTEA NOT NULL CHECK (octet_length(state_hash) = 32),
  cookie_hash BYTEA NOT NULL CHECK (octet_length(cookie_hash) = 32),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  expires_at BIGINT NOT NULL CHECK (expires_at >= created_at),
  consumed_at BIGINT CHECK (consumed_at IS NULL OR consumed_at >= created_at),
  CONSTRAINT yata_attempts_intent_chk CHECK (
    (intent = 'login' AND flow_id IS NOT NULL AND link_subject IS NULL AND expected_security_version IS NULL)
    OR (intent = 'link' AND flow_id IS NULL AND link_subject IS NOT NULL AND expected_security_version IS NOT NULL AND reg_grant_token IS NULL)
  )
);
CREATE INDEX yata_login_attempts_expires_idx ON yata_login_attempts (expires_at);

-- Y4 (PR 2): 短期メール確認 OTP チャレンジ
CREATE TABLE yata_email_confirmations (
  id TEXT COLLATE "C" PRIMARY KEY,
  realm_id TEXT COLLATE "C" NOT NULL REFERENCES yata_realms(id) ON DELETE RESTRICT,
  purpose TEXT COLLATE "C" NOT NULL CHECK (purpose IN ('register', 'email_change', 'password_reset')),
  subject TEXT COLLATE "C" REFERENCES yata_accounts(subject) ON DELETE RESTRICT,
  expected_security_version BIGINT,
  flow_id TEXT COLLATE "C",
  reg_grant_token TEXT,
  target_raw_email TEXT NOT NULL CHECK (octet_length(target_raw_email) BETWEEN 3 AND 254),
  target_normalized_email TEXT COLLATE "C" NOT NULL CHECK (octet_length(target_normalized_email) BETWEEN 3 AND 254),
  pending_password_hash TEXT,
  cookie_hash BYTEA CHECK (cookie_hash IS NULL OR octet_length(cookie_hash) = 32),
  code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0 AND attempt_count <= max_attempts),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 10),
  state TEXT COLLATE "C" NOT NULL CHECK (state IN ('pending', 'consumed', 'invalidated', 'exhausted')),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  expires_at BIGINT NOT NULL CHECK (expires_at > created_at),
  resolved_at BIGINT CHECK (resolved_at IS NULL OR resolved_at >= created_at),
  CONSTRAINT yata_email_conf_purpose_chk CHECK (
    (purpose = 'register' AND subject IS NULL AND expected_security_version IS NULL AND flow_id IS NOT NULL AND reg_grant_token IS NOT NULL AND pending_password_hash IS NOT NULL AND cookie_hash IS NOT NULL)
    OR (purpose = 'email_change' AND subject IS NOT NULL AND expected_security_version IS NOT NULL AND flow_id IS NULL AND reg_grant_token IS NULL AND pending_password_hash IS NULL AND cookie_hash IS NULL)
    OR (purpose = 'password_reset' AND reg_grant_token IS NULL AND pending_password_hash IS NULL AND cookie_hash IS NOT NULL)
  )
);
CREATE INDEX yata_email_conf_rate_idx ON yata_email_confirmations (realm_id, purpose, target_normalized_email, created_at DESC);
CREATE INDEX yata_email_conf_subject_rate_idx ON yata_email_confirmations (purpose, subject, created_at DESC) WHERE subject IS NOT NULL;
CREATE INDEX yata_email_conf_expires_idx ON yata_email_confirmations (expires_at);

-- 監査ログ（追記のみ）
CREATE TABLE yata_audit_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at BIGINT NOT NULL CHECK (occurred_at >= 0),
  realm_id TEXT COLLATE "C" NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('subject', 'operator', 'system')),
  actor_id TEXT COLLATE "C",
  action TEXT COLLATE "C" NOT NULL,
  target_subject TEXT COLLATE "C",
  detail_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail_json) = 'object')
);

-- PR 3 (v3): パスワード認証手段
CREATE TABLE yata_password_credentials (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  realm_id TEXT COLLATE "C" NOT NULL REFERENCES yata_realms(id) ON DELETE RESTRICT,
  subject TEXT COLLATE "C" NOT NULL REFERENCES yata_accounts(subject) ON DELETE RESTRICT,
  password_hash TEXT NOT NULL CHECK (octet_length(password_hash) BETWEEN 32 AND 512),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  updated_at BIGINT NOT NULL CHECK (updated_at >= created_at),
  last_login_at BIGINT,
  revoked_at BIGINT CHECK (revoked_at IS NULL OR revoked_at >= created_at),
  revoke_reason TEXT
);
CREATE UNIQUE INDEX yata_password_active_subject_uniq
  ON yata_password_credentials (subject)
  WHERE revoked_at IS NULL;
```

- **Note**: `yata_email_confirmations` の `password_reset` で未登録・停止・隔離アカウントに対するダミー行を作る際は `subject = NULL` かつ `expected_security_version = NULL` で挿入し、メール送信は行わない。`reg_grant_token` の署名は `MIKOSHI_REGISTRATION_GRANT_SECRET` で保護されるが DB ダンプ時に不要な情報が長く残らないよう、`purge_expired` で期限切れ・解決済み行を定期的に削除する。

### 5.3 `mitama` Migration v6（破壊的置換・純粋認可スキーマ）
```sql
DROP TABLE IF EXISTS mitama_operator_identity_blocks;
DROP TABLE IF EXISTS mitama_external_identities;
DROP TABLE IF EXISTS mitama_invitations;
DROP TABLE IF EXISTS mitama_memberships;
DROP TABLE IF EXISTS mitama_accounts;

-- M0: yata アカウントの軽量ローカル投影（check_access / LastOwner を mitama DB 単体で完結させる）
CREATE TABLE mitama_subject_projections (
  subject TEXT COLLATE "C" PRIMARY KEY CHECK (octet_length(subject) BETWEEN 1 AND 128),
  is_usable BOOLEAN NOT NULL,
  display_email TEXT,
  withdrawn_at BIGINT CHECK (withdrawn_at IS NULL OR withdrawn_at >= 0),
  yata_projection_seq BIGINT NOT NULL DEFAULT 0 CHECK (yata_projection_seq >= 0),
  updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

-- M5: 組織所属（Direct または UnderEngagement、所有権区分は撤廃）
CREATE TABLE mitama_memberships (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id TEXT COLLATE "C" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  subject TEXT COLLATE "C" NOT NULL REFERENCES mitama_subject_projections(subject) ON DELETE RESTRICT,
  basis TEXT COLLATE "C" NOT NULL CHECK (basis IN ('direct', 'under_engagement')),
  engagement_id TEXT COLLATE "C",
  role TEXT COLLATE "C" NOT NULL CHECK (role IN ('owner', 'member')),
  status TEXT COLLATE "C" NOT NULL CHECK (status IN ('active', 'suspended', 'ended')),
  suspended_at BIGINT,
  suspension_reason TEXT,
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  ended_at BIGINT,
  FOREIGN KEY (engagement_id, org_id)
    REFERENCES mitama_engagements (id, host_org_id) ON DELETE RESTRICT,
  CONSTRAINT mitama_memberships_basis_chk CHECK (
    (basis = 'direct' AND engagement_id IS NULL)
    OR (basis = 'under_engagement' AND engagement_id IS NOT NULL AND role = 'member')
  ),
  CONSTRAINT mitama_memberships_status_chk CHECK (
    (status = 'active' AND suspended_at IS NULL AND suspension_reason IS NULL AND ended_at IS NULL)
    OR (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND ended_at IS NULL)
    OR (status = 'ended' AND suspended_at IS NULL AND suspension_reason IS NULL AND ended_at IS NOT NULL AND ended_at >= created_at)
  )
);
CREATE UNIQUE INDEX mitama_memberships_active_uniq
  ON mitama_memberships (org_id, subject)
  WHERE status <> 'ended';
CREATE INDEX mitama_memberships_subject_active_idx
  ON mitama_memberships (subject, org_id)
  WHERE status <> 'ended';

-- M6: 組織参加招待（bind_managed は撤廃）
CREATE TABLE mitama_invitations (
  id TEXT COLLATE "C" PRIMARY KEY,
  org_id TEXT COLLATE "C" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
  target_kind TEXT COLLATE "C" NOT NULL CHECK (target_kind IN ('join_direct', 'join_under_engagement')),
  engagement_id TEXT COLLATE "C",
  normalized_email TEXT COLLATE "C" NOT NULL CHECK (octet_length(normalized_email) BETWEEN 3 AND 254),
  role TEXT COLLATE "C" NOT NULL CHECK (role IN ('owner', 'member')),
  token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
  expires_at BIGINT NOT NULL CHECK (expires_at >= 0),
  state TEXT COLLATE "C" NOT NULL CHECK (state IN ('pending', 'accepted', 'revoked', 'expired')),
  invited_by TEXT COLLATE "C",
  accepted_by TEXT COLLATE "C" REFERENCES mitama_subject_projections(subject) ON DELETE RESTRICT,
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  resolved_at BIGINT,
  FOREIGN KEY (engagement_id, org_id)
    REFERENCES mitama_engagements (id, host_org_id) ON DELETE RESTRICT,
  CONSTRAINT mitama_invitations_kind_chk CHECK (
    (target_kind = 'join_direct' AND engagement_id IS NULL)
    OR (target_kind = 'join_under_engagement' AND engagement_id IS NOT NULL AND role = 'member')
  )
);
CREATE UNIQUE INDEX mitama_invitations_pending_email_uniq
  ON mitama_invitations (org_id, normalized_email)
  WHERE state = 'pending';
```

- `mitama_organizations`・`mitama_engagements`・`mitama_access_check_clients`・`mitama_audit_events` は既存テーブルをそのまま維持する。

---

## 6. 主要フロー・Outbox 整合・レース対策

### 6.1 招待の準備 → 登録／ログイン → 承諾（`mitama` DB 非依存ログイン）
1. **招待 URL（`/invite#<ticket>`）→ `POST /mitama/invitations/prepare`**:
   - `mitama_pool` で招待が `pending`・期限内・組織（および契約／相手組織）が有効であることを検証。
   - `__Host-mikoshi_invite`（生の招待チケット）と `__Host-yata_reg_grant`（HMAC-SHA256 署名済み `RegistrationGrantClaims`、TTL = `min(600, expires_at - now)`）の 2 つの Cookie をセットする。
2. **既にログイン済みのユーザー**: `/portal` へ進み、そのまま明示ボタンで `POST /mitama/invitations/accept` を呼ぶ。
3. **未ログインのユーザー**: `/login?flow_id=...` へ進む。
   - **既存ユーザー**: Google またはパスワードで `yata_pool` 単体でログイン完了。
   - **新規ユーザー**: `__Host-yata_reg_grant` が有効であれば（`mitama_pool` は一切叩かず CPU で署名検証）、Google OIDC（`VerifiedEmail == expected_normalized_email`）またはパスワード＋6 桁 OTP（PR 3）で `yata_accounts` を `'default'` レルムに新規作成してログイン完了する。
   - **暗黙マージ防止**: 新規 OIDC 登録時、`(realm_id, confirmed_normalized_email)` が既に別のアクティブな `yata_accounts`（例: パスワード専用ユーザー）に所有されていれば、絶対に自動統合せず汎用拒否＋監査記録（`"email_already_registered_use_existing_login"`）とする。
4. **`POST /mitama/invitations/accept`（`/portal` 上の明示操作）**:
   - Bearer トークンの `Subject` で `yata_pool` から最新の `VerifiedSubjectSnapshot` を 1 回読み取る。
   - `mitama_pool` トランザクション内で招待ロック・組織（＋契約）ロック・`snapshot.confirmed_normalized_email == inv.normalized_email` 検証・`mitama_subject_projections` の `withdrawn_at IS NULL` 確認（および単調 upsert）・`PartnerOrg` 契約時は本人の相手組織での `Direct` `active` 所属確認を行い、`mitama_memberships` を作成・招待を `accepted` にする。
   - もし招待が直前に取り消されていても「所属ゼロの通常アカウント」が残るだけで権限漏れは起きない。

### 6.2 派遣元組織による所属停止・解除（`mitama` 0ms 遮断）
- 派遣元組織 `X` のオーナーがメンバー `u` を `POST /mitama/organizations/X/members/:u/suspend`（または `revoke`）すると、`mitama_pool` だけで即座にコミットされ、次の API 呼び出しから `X` だけでなく **`PartnerOrg(X)` 契約経由の受入組織 `A` / `B` の `check_access` も即座に `AccessDenied(PartnerMembershipInactiveOrMissing)`** になる。
- `u` の `yata` アカウントや、無関係な組織 `Z` の `Direct` 所属・`kukuri` セッションには一切影響しない。

### 6.3 セルフサービス変更（メール変更・手段追加／解除・パスワード変更／リセット）
- すべて **`yata_pool` 単体の 1 トランザクション** で `yata_accounts` 行を `FOR NO KEY UPDATE` ロックし、`security_version` と `projection_seq` を `+1` し、以下の Outbox ジョブを同 TX で積む（コミット直後に各ディスパッチャへ非ブロッキング通知を送る）。
  - `"yata.to_kukuri"`: `revoke_sessions_and_grants`（`subject`, `cutoff_at = now`, `reason`）および（メール／プロフィール変更時は）最新スナップショットの `upsert_claim_snapshot`（**ビルダー判断**: `revoke_sessions_and_grants` 実行後に `claims_json` も更新することで、直前に始まった別フローや SSO が新メールを拾える。ただし `subject_withdrawals` により `created_at <= now` のログインは拒否される）。
  - `"yata.to_mitama"`: `subject_projection_updated`（`VerifiedSubjectSnapshot`）。
- **レース防止（`expected_security_version`）**: OTP 開始時および Google 追加連携開始時に `security_version` をチャレンジ／試行レコードに保存し、確定時に現在値とズレていれば拒否する。これにより「メール変更直後に、変更前メール宛の古いパスワードリセット OTP が通る」「停止直後に、停止前の連携フローが通る」レースを `yata` 単体で完全に塞ぐ。
- **PR #36 cutoff との整合**: パスワードリセット（`reset/confirm`）は `revoke_subject_sessions_and_grants_at` を Outbox へ積むため、リセット前に開始していた `flow_id` に対して `complete_external_login` を呼ばず、`200 { status: "password_reset_complete" }` を返して新規ログインを案内する。
- **同一トランザクション内での `LastOwner` 保護不要の範囲**: メール変更・手段追加／解除・パスワード変更／リセットはアカウント自体を止めないため `mitama` を一切参照しない。

### 6.4 自己退会サガ（`POST /mitama/me/withdraw`）
1. `mitama_pool` TX: `mitama_subject_projections` 行ロック → 全所属組織の `LastOwner` チェック（1 つでも最後の有効オーナーなら `409 last_owner_protected`）→ 全所属を `ended` → `withdrawn_at = now`, `is_usable = FALSE` → Outbox トピック `"mitama.account_withdrawal"` に `(subject, occurred_at = now)` を積んでコミット。
2. ワーカー（冪等リトライ）:
   - `yata.retire_account(subject, occurred_at)`（`status = 'retired'`、全 OIDC unlink、全パスワード revoke、`security_version + 1`、`projection_seq + 1`）を実行。
   - `kukuri.withdraw_subject_at(subject, occurred_at)` を実行。
   - **両方が `Ok` を返したときだけ** ジョブを `complete` する（片方が障害中ならバックオフリトライし、`mitama` では既に `check_access` が `0ms` 遮断済み、かつ `withdrawn_at IS NOT NULL` のため再承諾も拒否される）。

### 6.5 運営緊急停止・再開（`POST /internal/yata/accounts/:subject/suspend` / `/resume`）
- `yata_pool` 単体 TX で実行（**ビルダー判断 — PR #41 互換の厳格隔離**）:
  - 対象アカウント `A` が `active` / `suspended` なら `status = 'suspended'`（`operator_hold_at = now`、`operator_hold_reason = reason`）、**既に `retired`（自己退会済み）なら `status = 'retired'` のまま `operator_hold_at` / `operator_hold_reason` を記録** し、`security_version` / `projection_seq` を `+1` する（過去のメール再利用可能性を壊さず、外部 IdP だけグローバルに隔離）。
  - 履歴含む全 `(realm_id, provider, provider_sub)` を `yata_operator_identity_blocks`（`source_subject = A`）に登録。
  - 同じ外部 IdP を有効保持している他アカウント `B` があれば、`B` は **全認証手段（パスワード含む）でログイン・リセット・手段変更を拒否する隔離状態** とし、`B` にも `security_version + 1` / `projection_seq + 1` と `yata.to_kukuri`（`withdraw_subject_at`）および `yata.to_mitama`（`is_usable = FALSE`）を積む。
  - 対象アカウント `A` にも `yata.to_kukuri`（`withdraw_subject_at`＋`status = 'suspended'`）と `yata.to_mitama`（`is_usable = FALSE`）を積む。
- 運営再開（`/resume`）:
  - `source_subject = A` のブロックを `yata_operator_identity_blocks` から削除し、解放された `(realm_id, provider, provider_sub)` を保持する **影響を受けた他アカウント `B` も含めて**、`is_usable`（`status = 'active'` かつ有効手段 `>= 1` かつ残余ブロックなし）を再計算する。
  - `A` が `suspended` だった場合は `status = 'active'`・`operator_hold_* = NULL` へ戻し（`retired` だった場合は `status = 'retired'` のまま `operator_hold_* = NULL` のみ解除）、`A` および状態が戻った `B` それぞれに `projection_seq + 1` と `yata.to_mitama`（`is_usable = TRUE`）＋ `yata.to_kukuri`（`status = 'active'`）を積む（これで `B` が `mitama` 側で永久に取り残されるのを防ぐ）。
- もし運営停止されたユーザーが組織の唯一のオーナーだった場合、`mitama_subject_projections.is_usable` が `FALSE` になるため、既存の運営オーナー復旧招待 API（`POST /internal/mitama/organizations/:org_id/owner-recovery-invitations`）がそのまま使える。

---

## 7. `MailSenderPort`・OTP セキュリティ・ログ伏せ字

### 7.1 `MailSenderPort`（`apps/yata/src/yata/mail.gleam`）
```gleam
pub type OutboundEmail {
  OutboundEmail(
    to: String,
    subject: String,
    text_body: String,
    template: String, // "otp_register" | "otp_password_reset" | "otp_email_change"
  )
}

pub type MailSendError {
  MailTemporarilyUnavailable(String)
  MailRejected(String)
}

pub type MailSenderPort {
  MailSenderPort(send: fn(OutboundEmail) -> Result(Nil, MailSendError))
}
```
- `dev_log_mail_sender()`: `MIKOSHI_MAIL_ADAPTER=dev_log` の明示指定時のみ有効化。`[DEV-MAIL] template=... to=... subject=... code=...` を 1 行ログ出力。
- `memory_capture_mail_sender()`: OTP アクターに送信履歴を保持（自動テスト／E2E ハーネスからの明示注入のみ、環境変数では有効化不可）。
- **起動時検証**: `MIKOSHI_MAIL_ADAPTER` 未設定・未知値の場合は起動エラー（フェイルクローズ）。

### 7.2 OTP 生成・永続化セキュリティ
- **偏りなし 6 桁乱数**: `crypto.strong_random_bytes(3)` を 24-bit 符号なし整数 `n` として読み、`n < 16_000_000` まで再試行、`n % 1_000_000` を 6 桁ゼロ埋め。
- **誤入力回数の永続化**: `attempt_count + 1`（上限 `5` で `exhausted`）は **独立した短いトランザクションでコミットしてから** エラーレスポンスを返す。
- **定数時間比較**: `code_hash` 比較は `crypto.secure_compare`。
- **レート制限**: 同一 `(realm_id, purpose, target_normalized_email)` または `(purpose, subject)` で直近 `600` 秒間 `5` 回まで。再発行時は直前の `pending` 行を `invalidated` に更新。

### 7.3 ログ伏せ字（[`log_redaction_ffi.erl`](../../../apps/kukuri/src/kukuri/internal/log_redaction_ffi.erl#L63-L132)）
- 新規 `.erl` は追加せず、既存 `log_redaction_ffi.erl` のみ更新:
  - `{mikoshi_config, ...}` のタプルマッチをフィールド追加後のアリティへ更新。
  - `is_secret_key/1` に `confirmation_code`・`otp_code`・`current_password`・`new_password`・`password_hash`・`pending_password_hash`・`reg_grant_token`・`registration_grant_secret`・`code` を追加（`password` は既に登録済み）。

---

## 8. HTTP API 構成と UI

### 8.1 ルーティングのプール対応（すべて Strict CSP・同一オリジン CSRF 保護を維持）
- **`yata_pool` のみで応答するルート（`mitama` 停止時も稼働）**:
  - `GET /login/context?flow_id=...`（有効な認証手段一覧と、`__Host-yata_reg_grant` 検証結果の `org_name` / `expected_email` を返す）
  - `POST /login/google/start` / `GET /login/google/callback`（`intent = 'login' | 'link'`）
  - `POST /login/password/register/start` / `confirm`（PR 3、**ビルダー判断**: `register/start` で `expected_normalized_email` が既にアクティブな `yata_accounts` に保有されていれば列挙防止のためダミー challenge を保存してメール送信なしで `200` を返し、`confirm` で汎用エラーとする。`register/confirm` 成功時は `complete_external_login_with_cookie` で自動ログインし、`__Host-yata_otp_<cid>` / `__Host-yata_reg_grant` をクリアして `__Host-mikoshi_invite` のみ残したまま `/portal` へ戻す。UI には「既にアカウントをお持ちの方はログインフォームをご利用ください」と常時案内する）
  - `POST /login/password/authenticate`（PR 3、列挙防止のダミー PBKDF2）
  - `POST /login/password/reset/start` / `confirm`（PR 3、**ビルダー判断**: `yata` アカウントの `status = 'active'`・非ブロック・**かつ有効な `yata_password_credentials` 行を保持していること** を検査し、Google 専用アカウントや未登録／停止／隔離アカウントにはダミー応答を返してメールを送らない。Google 専用ユーザーがパスワードを追加したい場合は Google ログイン後に `/yata/me/factors/password/set` を使う）
  - `GET /yata/me`: 確認済みメール、プロフィール、連携済み `factors`（`oidc` / `password`、`can_unlink`）
  - `POST /yata/me/factors/oidc/google/link/start` / `POST /yata/me/factors/oidc/:id/unlink`
  - `POST /yata/me/email/change/start` / `confirm`（PR 2、他ユーザー保有済みでもダミー challenge 保存で列挙防止）
  - `POST /yata/me/factors/password/set` / `change` / `unlink`（PR 3）
  - `POST /internal/yata/accounts/:subject/suspend` / `resume` および `GET /internal/yata/accounts/:subject`（運営 API）
- **`mitama_pool` を主として応答するルート（`yata` 停止時も `check_access`・組織操作が稼働）**:
  - `POST /mitama/access/check`（`mitama_pool` 単体、`0ms` 遮断）
  - `GET /mitama/me`（本人の所属組織・ロール一覧）
  - `POST /mitama/invitations/prepare` / `GET /mitama/invitations/current` / `POST /mitama/invitations/clear`
  - `POST /mitama/invitations/accept`（`yata_pool` から `VerifiedSubjectSnapshot` を 1 回読み、`mitama_pool` で原子的に所属追加）
  - `GET /mitama/organizations/:org_id` / `POST /mitama/organizations/:org_id/engagements` / `POST /mitama/organizations/:org_id/invitations`
  - `POST /mitama/organizations/:org_id/members/:subject/suspend` / `resume` / `revoke` / `role`
  - `POST /mitama/organizations/:org_id/leave` / `dissolve`
  - `POST /mitama/me/withdraw`（`LastOwner` チェック → 所属終了 → `"mitama.account_withdrawal"` Outbox 投入）
  - `/internal/mitama/organizations/*`（作成・停止・再開・解散・オーナー復旧招待・監査ログ）
- **ヘルスチェック・プローブ（バルクヘッド維持 — ビルダー判断）**:
  - `GET /readyz`: 既存どおり **`kukuri_pool` の疎通のみ** を確認する（`yata_pool` や `mitama_pool` の障害でロードバランサから切り離されて `/oauth/token` や `/oauth/userinfo` まで止まる事態を防ぐ）。
  - `GET /health/yata` / `GET /health/mitama`: 各プールの独立疎通チェック（`200` / `503`）を提供し、`/metrics` に `mikoshi_pool_ready{pool="kukuri|yata|mitama"}` ゲージを追加して監視・アラートで即検知できるようにする。
- **既存 API の互換メモ**: `/portal` は `GET /yata/me` と `GET /mitama/me` を並列取得して表示する（`mitama` が落ちていても `/portal` のメール変更・認証手段管理は使える）。運営のアカウント調査時は `GET /internal/yata/accounts/:subject`（認証手段・ブロック状態・確認済みメール）と `GET /internal/mitama/accounts/:subject`（所属組織・`withdrawn_at`・`is_usable` 投影）を独立に参照する。

---

## 9. 段階実装計画（3 PR）と検証戦略

### PR 1: 3 独立 DB プール・Outbox・単一アカウント `yata`（薄レルム）・純粋認可 `mitama`
- 対象: `kernel`, `contracts`, `domains/authn`, `domains/account`, `apps/kukuri`（v3 `subject_claim_snapshots` トゥームストーン + `*_at` カットオフ失効）, `apps/yata`（v2、`kagura` Outbox）, `apps/mitama`（v6、`kagura` Outbox）, `apps/mikoshi`（3 プール配線・`RegistrationGrant`・`/yata/*` & `/mitama/*` 分離・`/health/*`・`/portal`）, `e2e/`。
- **検証マトリクス**:
  - ドメイン単体テスト: `mitama_account/access`（`PartnerOrg` 派遣元の所属停止で受入先も即時拒否）、`mitama_account/subject_projection`（`seq` 逆転・退会後ゾンビ復活拒否）、`mitama_account/membership`（`LastOwner`）、`yata_authn/account`・`registration_grant`・`attempt`。
  - PostgreSQL / 統合テスト:
    - 障害隔離テスト: `mitama_pool` 接続不可／モック障害中でも Google ログイン・`/oauth/token` リフレッシュ・`/oauth/userinfo`・`/readyz` が通ること。`yata_pool` 接続不可中でも `POST /mitama/access/check` と `/readyz` が通ること（`/health/yata` のみ `503`）。
    - Outbox カットオフ・非復活テスト: 停止／解除の遅延リトライが再ログイン後の新セッション・新 Grant・新 Consent を切らないこと。退会後の遅延 `upsert_claim_snapshot` が `subject_claim_snapshots` のトゥームストーン（`claims_json = NULL`）を上書き復活させないこと。
    - 自己退会サガ: `LastOwner` 拒否、成功時の `mitama` 即遮断 → `yata` retired（同メール再登録可）→ `kukuri` 失効＋スナップショット PII 消去（トゥームストーン化）。
    - 運営緊急停止／再開: 外部 IdP ブロック＋他 `Subject` `B` 巻き込み隔離／失効＋`A` 再開時の `B` 再計算通知＋`retired` アカウントへの hold 付与。
  - Playwright E2E: 組織作成 → 招待（`RegistrationGrant`）→ Google 登録 → 招待承諾 → 派遣契約 → 派遣元での所属停止で派遣先 `check_access` 即拒否。
  - 不変条件: 本番 `.erl` 数 **`9`**、`mise run fmt && mise run check && mise run test:browser` 全パス。

### PR 2: `MailSenderPort`・6 桁 OTP 基盤・確認済みメール変更
- 対象: `domains/authn`（`otp.gleam`）, `apps/yata`（`mail.gleam`、OTP ストア、メール変更ユースケース）, `apps/kukuri`（`log_redaction_ffi.erl` のみ）, `apps/mikoshi`（`/yata/me/email/change/*`・`/portal` UI・`MIKOSHI_MAIL_ADAPTER`）, `e2e/`。
- **検証**: 偏りなし 6 桁生成、誤入力 5 回永続化、`expected_security_version` ズレ拒否、列挙防止ダミー保存、メール変更後の Outbox 収束（`kukuri` UserInfo 新メール反映＋旧セッション失効＋`mitama` `display_email` 更新＋既存 Google `provider_sub` 維持）、`dev_log_mail_sender` 起動検証。

### PR 3: メールアドレス＋パスワード認証一式
- 対象: `domains/authn`（`password.gleam`）, `apps/yata`（v3 `yata_password_credentials`）, `apps/mikoshi`（`/login/password/*`・`/yata/me/factors/password/*`・`/login` / `/portal` UI）, `e2e/`（**`domains/account`・`apps/mitama`・`apps/kukuri` は変更 0 行**）。
- **検証**: `12..128` バイト境界・NUL 拒否・PHC・ダミー検証、招待→パスワード＋OTP 登録（自動ログイン）→Google 追加連携→パスワード解除→再ログイン→パスワード変更→OTP リセット（リセット前 `flow_id` 拒否＋Outbox 失効）、既存メール保有時の招待登録ダミー応答（暗黙マージ防止）、Google 専用・停止中・隔離中ユーザーのリセット抑止。

---

## 10. 実装者（ビルダー）に委ねる事項
- `apps/yata/src/yata/`・`apps/mitama/src/mitama/` 配下の内部モジュール分割ファイル名。
- `kagura` Outbox ペイロード JSON の細かなフィールド名・リトライバックオフ定数（最大リトライ・DLQ 監視メトリクスは既存 `kagura` 規約に従う）。
- `apps/mikoshi/src/mikoshi/http/ui.gleam` の CSS クラス名・画面文言の微調整。
- 追加メトリクスカウンタ名（Subject / Email / Org をラベルに入れない低カーディナリティ原則を維持）。
- `e2e/` における `memory_capture_mail_sender` 読み出し用テスト専用ハーネス口（本番エントリポイントには公開しない）。
