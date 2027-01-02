# `YataSubject` 境界刷新・メール確認（OTP）・パスワード認証 設計仕様書

- **作成日**: 2027-01-02
- **対象リポジトリ**: `/home/antigravity/yknno/mikoshi`（ベースコミット: `8502db5` / PR #43 マージ済み）
- **ステータス**: 設計承認待ち（実装前レビュー対象）
- **前提**: 本番運用開始前のため、ユーザー合意のもと PostgreSQL スキーマの破壊的更新を許容する

---

## 1. 背景と目的（Intent & Why）

Phase 2（PR #37〜#41）および PR #43 では、最初の認証手段が Google OIDC のみであったため、`yata` を「`Subject` を持たず外部 IdP から得た `(provider, provider_sub)`（[`VerifiedExternalIdentity`](../../../contracts/src/mikoshi_contracts.gleam#L232-L246)）を `mitama` へ渡すだけの層」として実装した。その結果、次の構造的なねじれが生じた。

1. 認証手段の永続状態（`mitama_external_identities`、`1:N` のリンク／解除、運営ブロック `mitama_operator_identity_blocks`）が組織・契約・ライフサイクル層である `mitama` に入り込んでいる。
2. [`Account`](../../../domains/account/src/mitama_account/account.gleam#L75-L83) 自身は確認済みメールアドレスを持たず、[`claims_projection.gleam`](../../../domains/account/src/mitama_account/claims_projection.gleam#L18-L41) が外部 IdP の `email` クレームから投影しているため、「Google は `provider_sub` で紐づけたまま、アカウントの確認済みメールアドレスを別アドレスへ変更・確認する」ことができない。
3. この境界のまま「メールアドレス＋パスワード」「メール確認（OTP）」「将来の 2FA パスキー／パスワードレスパスキー」を追加すると、1 つの認証資格情報が `mitama`（メール）と `yata`（パスワードハッシュ／OTP）に引き裂かれ、双方向の呼び合いと同期ズレを招く。

本設計では **モデル 1** を採用し、`yata` が自身の認証主体 ID（**`YataSubject` / `yid_...`**）を発行・所有し、その内側に「確認済みメール（＋OTP 検証・`MailSenderPort`）」「Google 等の外部 IdP 紐づけ」「パスワード」「将来のパスキー」を閉じ込める。`mitama` はプロバイダ詳細とメール保持を手放し、[`Account`](../../../domains/account/src/mitama_account/account.gleam#L75-L83)（RP へ発行する OIDC `sub` = `usr_...`）と `YataSubject` を **`0..1 : 1`** で結ぶ組織・所有権・ライフサイクル管理層へ純化する。

なお、前回検討していた「組織／契約単位のメールドメイン制限」は、招待チケット必須・`PartnerOrg` 所有権判定という現行構造のもとでは不要かつ Google 前提に寄りすぎるため本設計から除外した。

---

## 2. ゴール・非ゴール・アンチゴール

### ゴール
1. **`YataSubject` 境界への刷新（PR 1）**
   - `yata` が `YataSubject`（`yid_<32hex>`）を発行し、確認済みメールアドレス（アクティブな `YataSubject` 間で一意）、`EmailManagementPolicy`（`SelfManagedEmail` / `AuthorityManagedEmail`）、`1:N` 認証手段（Google OIDC、PR 2 でパスワード）、外部 IdP 運営ブロック、OTP メール確認チャレンジをすべて所有する。
   - `mitama` から `mitama_external_identities` / `mitama_operator_identity_blocks` およびプロバイダ知識を撤去し、`mitama_principal_bindings`（`0..1 YataSubject <-> 1 Account`）へ置き換える。
   - OIDC `ClaimMaterial`（`IdTokenClaimsPort` / `UserInfoClaimsPort`）は `apps/mikoshi` で合成する（`mitama` が `Account`・所有組織の有効性と `AccountProfile` を検証・供給し、`yata` が `YataSubject` の有効性と `confirmed_email` を検証・供給する）。
2. **`MailSenderPort` と確認コード（OTP）基盤（PR 1）**
   - `yata` 内に `MailSenderPort` を定義し、開発用ログ出力アダプタ（`dev_log_mail_sender`）と自動テスト／E2E 用メモリ捕捉アダプタ（`memory_capture_mail_sender`）を実装する。
   - 確認方式は **画面に 6 桁ワンタイム確認コードを入力する方式** とする（別端末やメールアプリで開かれても元のブラウザタブの `__Host-` Cookie 付き OAuth フローを完了できる）。
3. **ポータルでの確認済みメール変更・Google 追加連携・解除（PR 1）**
   - `SelfManagedEmail`（個人所有アカウント）のみ、`/portal` から 6 桁 OTP 検証を経て確認済みメールアドレスを変更できる（Google の `provider_sub` 紐づけは維持し、保護のため同一トランザクションで `kukuri.revoke_subject_sessions_and_grants_with_repos` を呼ぶ）。
   - `AuthorityManagedEmail`（組織貸与アカウント）は本人によるメール変更を禁止し、追加連携する外部 IdP も `confirmed_normalized_email` と一致する `VerifiedEmail` を返すものだけに限定する。
   - Google 追加連携は既存の `/login/google/callback` を `yata_login_attempts.intent = 'login' | 'link'` で再利用する（追加の Google リダイレクト URI 登録は不要）。
4. **メールアドレス＋パスワード認証一式（PR 2、原則 `mitama` 無変更）**
   - 招待 URL（`/invite#<ticket>`）→ パスワード設定＋招待先メール宛 6 桁 OTP 送信 → コード検証で `YataSubject` 作成・`mitama` 紐づけ／参加・`kukuri` ログイン完了。
   - 通常の `email + password` ログイン（列挙防止のダミー PBKDF2 検証付き）。
   - ログイン画面からの OTP パスワードリセット（同一トランザクションで `revoke_subject_sessions_and_grants_with_repos`）。
   - `/portal` でのパスワード追加・変更・解除（常に有効な非ブロック認証手段が 1 つ以上残ることを強制し、変更・解除時に `revoke_subject_sessions_and_grants_with_repos`）。

### 非ゴール
- WebAuthn / Passkey（2FA パスキー・パスワードレスパスキーともに後続フェーズへ保留）。
- 本番向け SMTP / SES / SendGrid 送信アダプタの実装（`MailSenderPort` の差し替え口だけ整える）。
- 組織オーナーが招待を作成した際の招待メール自動送信（オーナーが `/invite#<ticket>` をコピーして渡す現行運用を維持）。
- 別プロセス／S2S 構成（`SignedLoginAssertion`・Outbox）。当面は同一 BEAM・同一 PG での合成トランザクションを維持する。
- マジックリンクによるパスワードレスログイン。
- 組織／契約単位のメールドメイン許可・拒否ポリシー。
- セッション単位の認証強度（`acr`）必須ポリシーおよび Step-up 再認証（2FA／パスキー導入時に改めて設計する）。

### アンチゴール（満たせない場合は設計違反）
- **新規 `.erl` FFI ファイルの追加禁止**: 本番 `.erl` ファイル数は **`9`** を維持する。`domains/*` および `apps/{yata,mitama,mikoshi}` への `@external` 追加を禁止する（パスワードハッシュは既存依存 `kryptos/crypto.pbkdf2` を使用）。
- **水平依存の禁止**: `apps/kukuri`・`apps/yata`・`apps/mitama` は互いに import しない。合成ルートは `apps/mikoshi` のみ。
- **`kukuri` のテナント・認証方式非依存維持**: `kukuri` は組織も `YataSubject` も知らないまま維持する。
- **`AuthorityManagedEmail` の裏口禁止**: 社員アカウントが私用アドレスへメール変更したり、異なるメールの外部 IdP を裏口として追加連携できたりしてはならない。
- **OTP 試行回数のロールバック禁止**: 不正な確認コード入力時の `attempt_count + 1` は、エラー返却前に確実にコミットする。
- **アカウント列挙の禁止**: パスワードログイン、パスワードリセット開始、メール変更開始のレスポンス（HTTP ステータス・エラーコード・応答時間）から登録済み／未登録を判別できてはならない。

---

## 3. 採用したアプローチと比較

### `yata` と `mitama` の責務境界
| モデル | 内容 | 判断 |
|---|---|---|
| 初期案（不採用） | `mitama` がメール、`yata` がパスワードハッシュを持ち双方向参照、または両方に OTP／メール表を持つ | 1 つの資格情報が 2 パッケージに分裂し、境界が危うく同期ズレの温床になるため不採用 |
| モデル 2（不採用） | `yata` を一時セレモニー層に縮小し、メール・パスワード・外部 IdP をすべて `mitama` に集約 | 単一トランザクションは単純だが `mitama` が認証クレデンシャルまで抱えて肥大化するため不採用 |
| **モデル 1（採用）** | **`yata` が `YataSubject` を発行し、確認済みメール・認証手段・OTP をすべて所有。`mitama` は `0..1 : 1` の紐づけと組織・ライフサイクルのみ所有** | **将来の 2FA／パスワードレスパスキーや認証層の分離に最も素直に伸びるため採用** |

### モデル 1 内部の実装方式
| 方式 | 内容 | 判断 |
|---|---|---|
| **方式 A（採用）** | `mitama_external_identities` と `mitama_operator_identity_blocks` を撤去し `mitama_principal_bindings` へ置換。OIDC クレームは `apps/mikoshi` で合成。破壊的マイグレーションを実施 | 二重管理・不要コードが残らず境界が完全に澄むため採用 |
| 方式 B（不採用） | `mitama_external_identities` を `provider = "yata"` で流用し、メール変更のたびに `mitama` へコピー同期 | 残骸と同期ズレリスクが残るため不採用 |

### メール確認の UX
- **画面での 6 桁ワンタイム確認コード入力（採用）**: 元のブラウザタブに保持された `__Host-` Cookie 付き OAuth フローを、別端末でメールを見てもそのまま完了でき、`dev_log_mail_sender` のログからのコピペも容易。
- 確認 URL リンククリック（不採用）: 別端末・メールアプリ内ブラウザで開くと OAuth フロー Cookie が無く途中離脱する。

---

## 4. アーキテクチャ・パッケージ別責務・型契約

### 4.1 依存 DAG（既存 14 パッケージのまま変更なし）
- `kernel` ← `contracts` ← `domains/authn` ← `apps/yata`
- `kernel` ← `contracts` ← `domains/account` ← `apps/mitama`
- `apps/mikoshi` が `apps/kukuri`・`apps/yata`・`apps/mitama` を配線し、クレーム合成・同一トランザクション実行・HTTP ルーティング・メトリクス統合を行う。

### 4.2 `kernel`（`mikoshi_kernel`）
[`mikoshi_kernel.gleam`](../../../kernel/src/mikoshi_kernel.gleam#L27-L110) に `YataSubject` を追加する。

```gleam
pub opaque type YataSubject {
  YataSubject(String)
}

pub fn new_yata_subject(value: String) -> Result(YataSubject, KernelError)
pub fn yata_subject_to_string(subject: YataSubject) -> String
```

- 検証規則は既存の `validate_identifier("yata_subject", value)` と同じ。
- 生成形式は `apps/yata` にて `"yid_" <> 32 lowercase hex`（128 bit CSPRNG）。

### 4.3 `contracts`（`mikoshi_contracts`）
[`mikoshi_contracts.gleam`](../../../contracts/src/mikoshi_contracts.gleam#L230-L272) を次のとおり更新する。

```gleam
pub type EmailManagementPolicy {
  SelfManagedEmail
  AuthorityManagedEmail
}

pub type AuthCeremonySpec {
  AuthCeremonySpec(
    ticket: OnboardingTicket,
    expected_email: String, // normalize_email 済み
    email_policy: EmailManagementPolicy,
    notice: CeremonyNotice,
    expires_at: Timestamp,
  )
}

/// `yata` が認証を完了した主体を `mitama` へ渡す不透明契約。
/// 生の Google provider_sub・パスワードの詳細・認証強度（amr/acr/authenticated_at）は含まない。
pub opaque type AuthenticatedPrincipal {
  AuthenticatedPrincipal(
    yata_subject: YataSubject,
    confirmed_email: String,
    confirmed_normalized_email: String,
    email_policy: EmailManagementPolicy,
    display_name: Option(String),
    given_name: Option(String),
    family_name: Option(String),
    picture_url: Option(String),
    locale: Option(String),
  )
}
```

- `new_authenticated_principal(...)` は `confirmed_email` に `normalize_email` を通し、profile 文字列・`picture_url`（`https://` 限定）を既存サニタイザで検証する。
- **認証方式の公開と `amr` / `acr` の責務**:
  - `AllowedAuthMethod` および `AuthCeremonySpec.allowed_methods` は撤去する。ログイン／登録画面で利用可能な認証手段の一覧は 100% `yata` 自身が `/login/context` 等で返す（`mitama` は具象方式を一切知らない）。
  - `authenticated_at` / `amr`（OIDC なら `["fed"]`、パスワードなら `["pwd"]`）/ `acr`（当面 `None`）は `mitama` を経由せず、`yata` から `kukuri` の `CompletedExternalAuth` へ直接渡す。
- `AssertedEmail` / `VerifiedExternalIdentity` は `domains/authn`（`google_id_token`）内部の外部 IdP 検証出力として残す（`mitama` へは渡さない）。
- `LoginResolution` は維持する。
  - `LoginAllowed(subject: Subject, claim_material: ClaimMaterial)`
  - `LoginRejected(audit_reason: String)`
- **ビルダー判断**: `AuthCeremonySpec.expected_email_hint: Option(String)` は `expected_email: String`（必須・正規化済み）へ置き換える。理由は招待には必ず正規化済み宛先メールがあり、OTP 送信先もこの値を使うため `Option` にする理由がなくなるからである。

### 4.4 `domains/authn`（`yata_authn`）— 純粋 Gleam（0 FFI）
以下のモジュールを追加する。

1. **`yata_authn/principal.gleam`**
   - `PrincipalStatus`: `PrincipalActive` | `PrincipalRetired(retired_at: Timestamp, reason: String)`
   - `OidcFactor`: `provider`, `provider_sub`, `provider_email: AssertedEmail`, `linked_at`, `last_login_at`, `unlinked_at`, `unlink_reason`
   - `PasswordFactor`: `credential_id`, `password_hash`（不透明文字列／PHC 形式）, `created_at`, `updated_at`, `revoked_at`
   - `YataPrincipal`: `yata_subject`, `confirmed_email`, `confirmed_normalized_email`, `email_policy`, `status`, `created_at`
   - 主な不変条件と純粋検証関数:
     - `validate_create_principal_from_oidc(identity, expected_email, policy, now)`: `identity.email` は **`VerifiedEmail`** かつ `normalized == expected_email` 必須。
     - `validate_link_oidc_factor(principal, active_factors, identity)`:
       - `principal` が `PrincipalActive` であること。
       - 既に同じ `(provider, provider_sub)` が有効に紐づいていれば `FactorAlreadyLinked`。
       - `principal.email_policy == AuthorityManagedEmail` の場合は、`identity.email` が **`VerifiedEmail`** かつ `normalized == principal.confirmed_normalized_email` であることを必須とし、不一致なら `AuthorityManagedEmailMismatch`。
       - `SelfManagedEmail` の場合は、追加 OIDC のメールが異なっていても（`UnverifiedEmail` / `NoEmail` でも）ログイン手段として紐づけ可能だが、**`principal.confirmed_email` は絶対に上書きしない**。
     - `validate_unlink_factor(principal, active_unblocked_count, target_kind, now)`:
       - `principal` が `PrincipalActive` であること。
       - 解除後に残る **有効かつ運営ブロックされていない** 認証手段が `0` になる場合は `CannotUnlinkLastFactor`。
       - **ビルダー判断**: `AuthorityManagedEmail` の社員が最後の OIDC 手段を外せないのは上のルールで担保される。さらに PR 2 でパスワードと併用している場合でも、「`confirmed_normalized_email` と一致する `VerifiedEmail` を持つ OIDC を外してよいのは、他の有効かつ非ブロックな認証手段（パスワード等）が 1 つ以上残る場合のみ」とする（これで `email_policy` に関わらずロックアウトしない）。
     - `validate_email_change(principal, new_email)`:
       - `principal` が `PrincipalActive` であること。
       - `principal.email_policy == SelfManagedEmail` であること（`AuthorityManagedEmail` は `AuthorityManagedEmailCannotChange`）。
       - `normalize_email(new_email)` が通り、現在の `confirmed_normalized_email` と異なること。
2. **`yata_authn/otp.gleam`**
   - `OtpPurpose`: `PasswordRegister` | `PasswordReset` | `EmailChange`
   - 6 桁 ASCII 数字検証（`000000`〜`999999` のみ）。
   - ドメイン分離 SHA-256 ハッシュ: `<<"yata:email-otp:v1:", challenge_id:utf8, ":", purpose:utf8, ":", code:utf8>>`。
   - 状態機械: `OtpPending` → `OtpConsumed(consumed_at)` | `OtpInvalidated(resolved_at)` | `OtpExhausted(resolved_at)`。
   - 既定パラメータ: TTL **`600` 秒**、最大検証失敗回数 **`5` 回**、再送クールダウン **`30` 秒**、同一キー（対象メールまたは `YataSubject`）あたりの発行上限 **`5` 回 / `600` 秒**。
   - `OtpVerifyOutcome`: `OtpMatched(consumed)` | `OtpWrongCode(updated, attempts_remaining)` | `OtpRejectedExhausted(updated)` | `OtpRejectedExpired` | `OtpRejectedNotPending`。
   - `OtpWrongCode` / `OtpRejectedExhausted` の場合、呼び出し元は必ず `updated` を **コミットしてから** エラーレスポンスを返す。
3. **`yata_authn/password.gleam`（PR 2）**
   - `PasswordCrypto` コールバック（`pbkdf2_sha256`, `random_bytes`, `constant_time_equal`）を注入し、`domains/authn` を 0 FFI に保つ。
   - 検証ルール: UTF-8 バイト長 **`12..128` バイト**、NUL バイト（`0x00`）禁止（空白や Unicode・パスフレーズは許容、trim は行わず入力をそのまま扱う）。
   - 保存形式（PHC 風テキスト）: `"$pbkdf2-sha256$i=210000$<salt_b64url>$<dk_b64url>"`（salt 16 bytes、derived key 32 bytes、iterations `210_000` — OWASP PBKDF2-SHA256 推奨値の下限帯ではなく `600_000` だと BEAM/単一コアの負荷が過大になり得るため **ビルダー判断で `210_000` を既定にし、フォーマットに `i=<N>` を埋め込んで将来無停止で引き上げ可能** にする。ただしテスト時のみ高速化できるよう `PasswordParams` で注入可）。
   - 未知アカウント時も固定ダミーハッシュ（起動時にランダム生成した同 iterations のハッシュ）で PBKDF2 を回す `verify_or_dummy` を提供し、タイミング差を消す。
4. **`yata_authn/attempt.gleam`（既存拡張）**
   - `AttemptIntent`: `LoginIntent(auth_flow_id: AuthFlowId, bound_ticket: Option(MaskedOnboardingTicket))` | `LinkOidcIntent(yata_subject: YataSubject, owner_subject: Subject)`。
   - **ビルダー判断**: `LinkOidcIntent` は `/portal` から開始され `kukuri` の `auth_flow_id` を持たないため、`auth_flow_id` を `LoginIntent` の中へ移動する。また `owner_subject` を試行レコードへ結びつけ、コールバック時の `M -> Y -> K` ロック順で `mitama` 側の `Account` 有効性を再検証できるようにする。

### 4.5 `domains/account`（`mitama_account`）
- **撤去するもの**:
  - `ExternalIdentity` 型および `link_external_identity` / `refresh_identity_on_login` / `validate_link_additional_identity` / `can_unlink_self_identity` / `unlink_self_identity`。
  - `AccountError` の `IdentityAlreadyLinked` / `CannotUnlinkLastIdentity` / `CannotUnlinkLastVerifiedEmailIdentity` / `ManagedAccountCannotUnlinkEmailIdentity` / `AccountHasNoUsableIdentity`（代わりに `AccountHasNoActiveBinding`）。
  - `DeactivationAction` の `UnlinkSelfIdentity`（代わりに認証基盤側の資格情報変更・解除・メール変更で `kukuri.revoke_subject_sessions_and_grants` を呼ぶ用途として `RevokeCredentialsSessions` または `apps/mikoshi` から直接 `revoke_subject_sessions_and_grants_with_repos` を呼ぶ — **ビルダー判断**: `mitama` 自身の状態を変更しない自己サービス操作（メール変更・認証手段解除・パスワード変更／リセット）に `PendingAccountDeactivation` を無理に使わず、`apps/mikoshi` のオーケストレーション層で `kukuri.revoke_subject_sessions_and_grants_with_repos` を同一トランザクション内で呼び出す。これにより `mitama` が `yata` の操作種別を知らなくてよくなる）。
- **追加・変更するもの**:
  - `PrincipalBinding`: `subject: Subject`, `yata_subject: YataSubject`, `bound_normalized_email: String`（初回紐づけ／招待時のスナップショット。運営の同一組織メール保持チェック `has_operator_held_email_for_org` にのみ使用し、クレーム投影やログイン解決には使わない）, `linked_at: Timestamp`, `unlinked_at: Option(Timestamp)`, `unlink_reason: Option(String)`。
  - `is_usable_account(account: Account, active_binding: Option(PrincipalBinding), principal_usable: Bool) -> Bool`: `AccountActive` かつ `Some(b)`（`b.subject == account.subject && b.unlinked_at == None`）かつ `principal_usable == True`。
  - `login_resolution.gleam`: `VerifiedExternalIdentity` を `AuthenticatedPrincipal` に置き換える。
    - `UninvitedLogin(bound: Option(#(Account, PrincipalBinding)))`
    - `BindManagedLogin(invitation, org, target_account, bound: Option(#(Account, PrincipalBinding)))`
    - `JoinOrgLogin(invitation, org, engagement_opt, bound: Option(#(Account, PrincipalBinding)), existing_membership_opt, current_owners, new_subject)`
    - 招待一致判定は `mikoshi_contracts.authenticated_principal_confirmed_normalized_email(principal) == inv.normalized_email`。
  - `claims_projection.gleam`:
    ```gleam
    pub fn project_oidc_claims(
      account account: Account,
      confirmed_email confirmed_email: String,
    ) -> Result(ClaimMaterial, mikoshi_contracts.ContractError)
    ```
    - `account.profile` から `name` / `given_name` / `family_name` / `picture` / `locale` / `updated_at` を出し、`confirmed_email` から `email` + `email_verified: BoolClaim(True)` を出す（`NullClaim` や `hd` は絶対に出さない）。
  - `invitation.gleam`:
    - `to_auth_ceremony_spec` は `BindManagedAccount` → `AuthorityManagedEmail`、`JoinOrganization` → `SelfManagedEmail` を設定する。
    - `expected_email: inv.normalized_email` をそのまま渡す。
  - `access.gleam`: `identities: List(ExternalIdentity)` 引数を `active_binding_opt: Option(PrincipalBinding), principal_usable: Bool` に置き換える。

---

## 5. PostgreSQL 18 スキーマ・制約・トランザクション・ロック順

### 5.1 破壊的マイグレーション方針
- `apps/mitama`: Migration **v6**（`yata_subject_principal_bindings_cutover`）
  - `DROP TABLE IF EXISTS mitama_operator_identity_blocks`
  - `DROP TABLE IF EXISTS mitama_external_identities`
  - `mitama_principal_bindings` を新規作成
- `apps/yata`: Migration **v2**（`yata_subjects_oidc_and_email_otp`、PR 1）
  - `yata_login_attempts` を `intent`・`link_yata_subject`・`link_owner_subject` 対応で再作成（既存の一時行は破棄して問題ない）
  - `yata_subjects`・`yata_oidc_identities`・`yata_operator_identity_blocks`・`yata_email_confirmations` を新規作成
- `apps/yata`: Migration **v3**（`yata_password_credentials`、PR 2）
  - `yata_password_credentials` を新規作成
- **マイグレーション実行順**: 既存どおり `kukuri`（内部で `kagura`）→ `mitama` → `yata`。アドバイザリロック分離（`kukuri: 1_801_545_586`, `mitama: 1_835_627_617`, `yata: 2_036_429_921`）を維持。パッケージ間の外部キー制約は張らない。

### 5.2 `mitama` v6 テーブル DDL
```sql
DROP TABLE IF EXISTS mitama_operator_identity_blocks;
DROP TABLE IF EXISTS mitama_external_identities;

CREATE TABLE mitama_principal_bindings (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject TEXT COLLATE "C" NOT NULL REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
  yata_subject TEXT COLLATE "C" NOT NULL CHECK (octet_length(yata_subject) BETWEEN 1 AND 128),
  bound_normalized_email TEXT COLLATE "C" NOT NULL CHECK (octet_length(bound_normalized_email) BETWEEN 3 AND 254),
  linked_at BIGINT NOT NULL CHECK (linked_at >= 0),
  unlinked_at BIGINT CHECK (unlinked_at IS NULL OR unlinked_at >= linked_at),
  unlink_reason TEXT
);

-- 1 Account につき有効な YataSubject は最大 1 つ
CREATE UNIQUE INDEX mitama_principal_bindings_subject_active_uniq
  ON mitama_principal_bindings (subject)
  WHERE unlinked_at IS NULL;

-- 1 YataSubject につき有効な Account は最大 1 つ
CREATE UNIQUE INDEX mitama_principal_bindings_yata_active_uniq
  ON mitama_principal_bindings (yata_subject)
  WHERE unlinked_at IS NULL;

-- 運営停止時の同一組織メール保持チェック高速化
CREATE INDEX mitama_principal_bindings_subject_email_idx
  ON mitama_principal_bindings (subject, bound_normalized_email);
```

- `has_operator_held_email_for_org` は `mitama_principal_bindings.bound_normalized_email` と最新の `bind_managed` 招待メールを参照する（既存と同じく組織単位スコープ）。
- `mitama_principal_bindings.bound_normalized_email` の**更新ルール**: 紐づけ作成時に `principal.confirmed_normalized_email` を保存する。**メール変更時は同期更新しない**（`SelfManagedEmail` のメール変更は `yata` で完結し、クレーム投影・パスワードログインとも `yata` の最新値を読むため）。ただし **ビルダー判断** として、`OwnedByOrg` の社員はメール変更不可なので `bound_normalized_email` と `yata_subjects.confirmed_normalized_email` は常に一致する。

### 5.3 `yata` v2 テーブル DDL（PR 1）
```sql
-- 既存の一時ログイン試行テーブルを再作成（intent = 'login' | 'link' 対応）
DROP TABLE IF EXISTS yata_login_attempts;

CREATE TABLE yata_login_attempts (
  id TEXT COLLATE "C" PRIMARY KEY,
  intent TEXT COLLATE "C" NOT NULL CHECK (intent IN ('login', 'link')),
  flow_id TEXT COLLATE "C",
  link_yata_subject TEXT COLLATE "C",
  link_owner_subject TEXT COLLATE "C",
  state_hash BYTEA NOT NULL CHECK (octet_length(state_hash) = 32),
  cookie_hash BYTEA NOT NULL CHECK (octet_length(cookie_hash) = 32),
  onboarding_ticket_id TEXT COLLATE "C",
  onboarding_ticket_ciphertext BYTEA,
  onboarding_ticket_hash BYTEA CHECK (onboarding_ticket_hash IS NULL OR octet_length(onboarding_ticket_hash) = 32),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  expires_at BIGINT NOT NULL CHECK (expires_at >= created_at),
  consumed_at BIGINT CHECK (consumed_at IS NULL OR consumed_at >= created_at),
  CONSTRAINT yata_attempts_intent_chk CHECK (
    (intent = 'login' AND flow_id IS NOT NULL AND link_yata_subject IS NULL AND link_owner_subject IS NULL)
    OR (intent = 'link' AND flow_id IS NULL AND link_yata_subject IS NOT NULL AND link_owner_subject IS NOT NULL
        AND onboarding_ticket_id IS NULL AND onboarding_ticket_ciphertext IS NULL AND onboarding_ticket_hash IS NULL)
  ),
  CONSTRAINT yata_attempts_ticket_chk CHECK (
    (onboarding_ticket_id IS NULL AND onboarding_ticket_ciphertext IS NULL AND onboarding_ticket_hash IS NULL)
    OR (onboarding_ticket_id IS NOT NULL AND onboarding_ticket_ciphertext IS NOT NULL AND onboarding_ticket_hash IS NOT NULL)
  )
);
CREATE INDEX yata_login_attempts_expires_idx ON yata_login_attempts (expires_at);

-- Y1: 認証主体 (YataSubject)
CREATE TABLE yata_subjects (
  id TEXT COLLATE "C" PRIMARY KEY CHECK (octet_length(id) BETWEEN 1 AND 128),
  confirmed_email TEXT NOT NULL CHECK (octet_length(confirmed_email) BETWEEN 3 AND 254),
  confirmed_normalized_email TEXT COLLATE "C" NOT NULL CHECK (octet_length(confirmed_normalized_email) BETWEEN 3 AND 254),
  email_policy TEXT COLLATE "C" NOT NULL CHECK (email_policy IN ('self_managed', 'authority_managed')),
  status TEXT COLLATE "C" NOT NULL CHECK (status IN ('active', 'retired')),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  email_confirmed_at BIGINT NOT NULL CHECK (email_confirmed_at >= created_at),
  retired_at BIGINT,
  retire_reason TEXT,
  CONSTRAINT yata_subjects_status_chk CHECK (
    (status = 'active' AND retired_at IS NULL AND retire_reason IS NULL)
    OR (status = 'retired' AND retired_at IS NOT NULL AND retire_reason IS NOT NULL)
  )
);

-- アクティブな YataSubject 間で確認済みメールを一意保証（退会・回収後は解放される）
CREATE UNIQUE INDEX yata_subjects_active_email_uniq
  ON yata_subjects (confirmed_normalized_email)
  WHERE status = 'active';

-- Y2a: 外部 OIDC 認証手段
CREATE TABLE yata_oidc_identities (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  yata_subject TEXT COLLATE "C" NOT NULL REFERENCES yata_subjects(id) ON DELETE RESTRICT,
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

CREATE UNIQUE INDEX yata_oidc_active_provider_sub_uniq
  ON yata_oidc_identities (provider, provider_sub)
  WHERE unlinked_at IS NULL;

CREATE INDEX yata_oidc_subject_active_idx
  ON yata_oidc_identities (yata_subject, id)
  WHERE unlinked_at IS NULL;

-- Y3: 運営による外部 IdP 隔離ブロック（source_subject は mitama の Subject 文字列、FK なし）
CREATE TABLE yata_operator_identity_blocks (
  provider TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider) BETWEEN 1 AND 64),
  provider_sub TEXT COLLATE "C" NOT NULL CHECK (octet_length(provider_sub) BETWEEN 1 AND 255),
  source_subject TEXT COLLATE "C" NOT NULL,
  blocked_at BIGINT NOT NULL CHECK (blocked_at >= 0),
  reason TEXT NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 512),
  PRIMARY KEY (provider, provider_sub, source_subject)
);
CREATE INDEX yata_op_id_blocks_source_idx ON yata_operator_identity_blocks (source_subject);

-- Y4: メール確認 OTP チャレンジ
CREATE TABLE yata_email_confirmations (
  id TEXT COLLATE "C" PRIMARY KEY,
  purpose TEXT COLLATE "C" NOT NULL CHECK (purpose IN ('password_register', 'password_reset', 'email_change')),
  target_normalized_email TEXT COLLATE "C" NOT NULL CHECK (octet_length(target_normalized_email) BETWEEN 3 AND 254),
  target_raw_email TEXT NOT NULL CHECK (octet_length(target_raw_email) BETWEEN 3 AND 254),
  yata_subject TEXT COLLATE "C" REFERENCES yata_subjects(id) ON DELETE RESTRICT,
  flow_id TEXT COLLATE "C",
  pending_password_hash TEXT,
  cookie_hash BYTEA CHECK (cookie_hash IS NULL OR octet_length(cookie_hash) = 32),
  onboarding_ticket_id TEXT COLLATE "C",
  onboarding_ticket_ciphertext BYTEA,
  onboarding_ticket_hash BYTEA CHECK (onboarding_ticket_hash IS NULL OR octet_length(onboarding_ticket_hash) = 32),
  code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0 AND attempt_count <= max_attempts),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 10),
  state TEXT COLLATE "C" NOT NULL CHECK (state IN ('pending', 'consumed', 'invalidated', 'exhausted')),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  expires_at BIGINT NOT NULL CHECK (expires_at > created_at),
  resolved_at BIGINT CHECK (resolved_at IS NULL OR resolved_at >= created_at),
  CONSTRAINT yata_email_conf_purpose_chk CHECK (
    (purpose = 'password_register' AND yata_subject IS NULL AND flow_id IS NOT NULL AND pending_password_hash IS NOT NULL AND cookie_hash IS NOT NULL AND onboarding_ticket_id IS NOT NULL AND onboarding_ticket_ciphertext IS NOT NULL AND onboarding_ticket_hash IS NOT NULL)
    OR (purpose = 'password_reset' AND pending_password_hash IS NULL AND cookie_hash IS NOT NULL AND onboarding_ticket_id IS NULL AND onboarding_ticket_ciphertext IS NULL AND onboarding_ticket_hash IS NULL)
    OR (purpose = 'email_change' AND yata_subject IS NOT NULL AND flow_id IS NULL AND pending_password_hash IS NULL AND cookie_hash IS NULL AND onboarding_ticket_id IS NULL AND onboarding_ticket_ciphertext IS NULL AND onboarding_ticket_hash IS NULL)
  )
);

-- 発行レート制限・再送無効化検索用
CREATE INDEX yata_email_conf_rate_idx
  ON yata_email_confirmations (purpose, target_normalized_email, created_at DESC);
CREATE INDEX yata_email_conf_subject_rate_idx
  ON yata_email_confirmations (purpose, yata_subject, created_at DESC)
  WHERE yata_subject IS NOT NULL;
CREATE INDEX yata_email_conf_expires_idx
  ON yata_email_confirmations (expires_at);
```

- **補足（列挙防止ダミー `password_reset`）**: `password_reset` 開始時に対象メールのアクティブな `YataSubject` が存在しない場合でも、**`yata_subject = NULL` のダミーチャレンジ行** を挿入して同じ `challenge_id` 形式で `200 OK` を返す（メール送信は行わない）。確認コード入力時は常に失敗（`invalid_or_expired_code`）となり、レスポンスの見た目・ステータスからアカウント有無を判別させない。

### 5.4 `yata` v3 テーブル DDL（PR 2）
```sql
-- Y2b: パスワード認証手段（1 YataSubject につき有効なパスワードは最大 1 つ）
CREATE TABLE yata_password_credentials (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  yata_subject TEXT COLLATE "C" NOT NULL REFERENCES yata_subjects(id) ON DELETE RESTRICT,
  password_hash TEXT NOT NULL CHECK (octet_length(password_hash) BETWEEN 32 AND 512),
  created_at BIGINT NOT NULL CHECK (created_at >= 0),
  updated_at BIGINT NOT NULL CHECK (updated_at >= created_at),
  last_login_at BIGINT,
  revoked_at BIGINT CHECK (revoked_at IS NULL OR revoked_at >= created_at),
  revoke_reason TEXT
);

CREATE UNIQUE INDEX yata_password_active_subject_uniq
  ON yata_password_credentials (yata_subject)
  WHERE revoked_at IS NULL;
```

### 5.5 統一ロック順序 DAG（`M → Y → K`、循環ゼロ）
単一 PostgreSQL トランザクション内で複数層の行をロックする場合、必ず次の厳密な順序に従う。

1. `M1` `mitama_organizations`（`id COLLATE "C"` 昇順）
2. `M2` `mitama_engagements`（`id COLLATE "C"` 昇順）
3. `M3` `mitama_accounts`（`subject COLLATE "C"` 昇順）
4. `M4a` `mitama_principal_bindings` / `M4b` email advisory locks（昇順）
5. `M5` `mitama_memberships`
6. `M6` `mitama_invitations`
7. `Y1` `yata_subjects`（`id COLLATE "C"` 昇順）
8. `Y2a` `yata_oidc_identities` / `Y2b` `yata_password_credentials`
9. `Y3` `yata_operator_identity_blocks`（+ `(provider, provider_sub)` advisory lock 昇順）
10. `Y4` `yata_email_confirmations`
11. `K1` `subject_withdrawals` → `K2` `sessions` → `K3` `consents` → `K4` `grants` → `K5` `refresh_tokens` → `K6` `bcl_outbox`

- `yata_login_attempts` の消費（`UPDATE ... RETURNING`）は独立した短い事前トランザクションで完了させ、`M → Y → K` と混在させない。
- `yata_email_confirmations` の検証は、**コード不一致時に `attempt_count + 1` をコミットするため独立した短いトランザクションで先に実行し**、一致して `consumed` できたときだけ（または `password_register` なら同一 `M → Y` トランザクションの **外側失敗を許さない構造** にして）本体処理へ進む。
  - **重要（`password_register` における OTP 消費と失敗時の扱い）**: `password_register` の `confirm` では、OTP 検証（誤入力なら `attempt_count + 1` をコミット）を先に確定させ、成功時のみ `consumed` にしたうえで同一の `M → Y` トランザクションを実行する。もし `M → Y` 側が招待期限切れ・競合で失敗した場合は、`consumed` のまま再登録を要求する（1 回限りの消費性を優先）。`email_change` の場合は、OTP の `confirm` が `attempt_count + 1` を独立コミットし、一致時のみ `M → Y → K` トランザクション内で `Y4` を `consumed` へ遷移させて `yata_subjects` 更新＋`revoke_subject_sessions_and_grants` を原子的にコミットする（したがって DB の一時エラーでメール変更がロールバックされた場合も OTP は消費されない）。

### 5.6 主要フローのトランザクション境界

#### A. 未招待ログイン（Google OIDC / Password）
1. **TX 外**: Google トークン交換＋ID Token 検証（または `confirmed_normalized_email` でアクティブな `YataSubject` とパスワードハッシュを引き、PBKDF2 またはダミー PBKDF2 を実行）。
2. 未登録（またはパスワード不一致）なら `YataSubject` を一切作らず、`mitama` 監査イベント（`login.rejected`、`unregistered_identity` / `invalid_credentials`）を記録して汎用拒否を返す。
3. **合成 TX（`M → Y`）**:
   - `yata_subject` で `mitama_principal_bindings` の紐づけ先 `Subject` を事前参照（ロックなし）→ `M1`（`OwnedByOrg` のみ）→ `M3`（`FOR NO KEY UPDATE`）→ `M4a` をロック。
   - もし `M3` ロック後にバインディングが消えていれば拒否。`Account` と所有組織が有効であることを確認。
   - `Y1`（`FOR NO KEY UPDATE`）→ `Y2a` / `Y2b` → `Y3` をロックし、`YataSubject` が `active`・使用した認証手段が有効・**アクティブな全外部 IdP 手段のいずれも `yata_operator_identity_blocks` に載っていない**（既存 PR #41 の quarantine 仕様を厳格維持）ことを確認。
   - `last_login_at` を更新し、`AccountProfile` に欠損フィールドがあれば補完。
   - `mitama_account/claims_projection.project_oidc_claims(acc, yata_principal.confirmed_email)` でクレームを生成して `LoginAllowed` を返す。

#### B. 招待付きログイン（`OnboardingTicket` + Google OIDC / Password OTP）
1. **TX 外**: Google ID Token 検証（`VerifiedEmail` 必須、かつ `normalized == spec.expected_email`）または `password_register` OTP 消費（検証済みメール＋事前計算済み PBKDF2 ハッシュを保持）。
2. **合成 TX（`M → Y`）**:
   - `M1 → M2 → M3 → M4a → M4b → M5 → M6` をロックし、招待・組織・契約・所有権・`has_operator_held_email_for_org` を検証。
   - **ロールバック保護**: `SAVEPOINT mitama_yata_invite_sp` を作成し、`Y1 → Y2 → Y3` で以下を実行:
     - 外部 OIDC の場合は `(provider, provider_sub)` が `yata_operator_identity_blocks` に無いことを検証。
     - 資格情報が既にアクティブな `YataSubject` に属している場合: その `Y1` をロックし、`confirmed_normalized_email == inv.normalized_email` を確認。別の `Account` に紐づいていて `BindManagedAccount` 対象と一致しない場合などは `mitama` が `LoginRejected` を返し、**`ROLLBACK TO SAVEPOINT` してから** `mitama_audit_events` に `login.rejected` を書く。
     - 資格情報が新規の場合: **`confirmed_normalized_email` が既に別のアクティブな `YataSubject` に所有されていないか確認**。もし所有されていたら **暗黙マージは絶対にせず**（事前乗っ取り・口座乗っ取り防止）、`ROLLBACK TO SAVEPOINT` して監査理由 `"email_already_registered_use_existing_login"` で汎用拒否を返す。
     - 新規 `yid` を発行し、`yata_subjects`（`email_policy` は招待種別から `authority_managed` / `self_managed`）・`yata_oidc_identities`（または `yata_password_credentials`）を作成。
   - `mitama_principal_bindings` 作成（既存 `yid` 再利用時は重複なし確認）・招待の `accepted` 更新・`Account`/`Membership` 更新・監査イベント記録を同一 TX でコミットする。
   - Google の `intent = 'login'` で `LoginAllowed` が返った場合のみ、`kukuri` の `complete_external_login_with_cookie` を呼び、`__Host-yata_invite` Cookie をクリアする。

#### C. 停止・回収・再紐づけ・退会・運営緊急停止・組織解散（`M → Y → K`）
| 操作 | `mitama` | `yata` | `kukuri` |
|---|---|---|---|
| 組織による一時停止 (`SuspendAccount`) | `AccountSuspended(OrgSuspended)` | **`YataSubject` は `active` のまま維持**（復帰時に再紐づけ不要） | `withdraw_subject` |
| 社員回収 (`ReclaimAccount`) / 自己退会 (`WithdrawSelf`) | `AccountTerminated` + `mitama_principal_bindings.unlinked_at = now` + 全所属終了 | **`YataSubject` を `retired` 化 + 全 OIDC unlink + パスワード revoke**（部分ユニーク索引を解放） | `withdraw_subject` |
| 社員の紐づけ解除＆再招待 (`UnlinkIdentities`) | `mitama_principal_bindings.unlinked_at = now` + 新 `bind_managed` 招待発行 | **`YataSubject` を `retired` 化 + 全 OIDC unlink + パスワード revoke** | `withdraw_subject` |
| 運営緊急停止 (`OperatorEmergencySuspend`) | `AccountSuspended(OperatorSuspended)` または `operator_hold` | `target_subject` に紐づいた全履歴 `YataSubject` の全 `(provider, provider_sub)` を `yata_operator_identity_blocks` へ登録（他 `Subject` が同じ外部 IdP を有効保持していればそれも失効対象に含める） | `target_subject`（＋影響を受けた他 `Subject`）に `withdraw_subject` |
| 運営解除 (`OperatorResume`) | `operator_hold` / `OperatorSuspended` のみ解除 | `DELETE FROM yata_operator_identity_blocks WHERE source_subject = target_subject` | なし |
| 組織解散（オーナー / 運営） | 既存どおり | 回収対象社員の `YataSubject` をすべて `retired` 化 + 全資格情報解放 | `withdraw_subject` |

#### D. セルフサービス変更（メール変更 / 認証手段追加・解除 / パスワード設定・変更・リセット）
- **`link_oidc_google`（`/login/google/callback` `intent = 'link'`）**: 既存 `M1 → M3 → M4a → Y1 → Y2a → Y3`。追加のみのためセッション失効は行わない。`AuthorityManagedEmail` の場合は `VerifiedEmail` かつ `confirmed_normalized_email` 完全一致必須。
- **`unlink_factor`（OIDC / Password 解除）**: `M1 → M3 → M4a → Y1 → Y2 → Y3 → K`。解除後に有効かつ非ブロックな認証手段が `>= 1` 残ることを検証し、**同一 TX で `kukuri.revoke_subject_sessions_and_grants_with_repos`**（Consent 保持、PR #36 cutoff 記録、Session/BCL/Grant/RT 失効）。
- **`change_email_confirm`**: `M1 → M3 → M4a → Y1 → Y2 → Y4 → K`。`SelfManagedEmail` のみ。`yata_subjects.confirmed_email` / `confirmed_normalized_email` / `email_confirmed_at` を更新し、**同一 TX で `kukuri.revoke_subject_sessions_and_grants_with_repos`**。
- **`set_password` / `change_password` / `reset_password_confirm`**: `change` と `reset` は同一 TX（`M → Y → K`）で `kukuri.revoke_subject_sessions_and_grants_with_repos` を呼ぶ。`change` は `current_password` の検証（TX 外 PBKDF2）必須。`set`（パスワード未設定状態からの初回追加）は既存セッションを維持してよい。
- **停止・隔離アカウントのパスワードリセット拒否（ビルダー判断）**: `SuspendAccount`（組織／運営）中および他 `Subject` のブロック済み外部 IdP 共有による隔離中は `yata_subjects.status` が `'active'` のまま維持される。そのため `password/reset/start` では `mitama` の `AccountActive`・所有組織有効性および `yata` の「アクティブな外部 IdP が `yata_operator_identity_blocks` に無いこと」を事前確認し、利用不可なら未登録メールと同一扱い（`yata_subject = NULL` のダミー challenge を作って送信せず `200 OK`）とする。`password/reset/confirm` でも OTP 検証後の `M → Y → K` TX 内で同じ有効条件を再検証し、利用不可なら汎用エラーを返してパスワードの作成・置換を拒否する。
- **PR #36 cutoff との相互作用**: `reset_password_confirm` は `revoke_subject_sessions_and_grants_with_repos` で `withdrawn_at = now` を記録するため、リセット前に開始していた `flow_id` に対して `complete_external_login` を呼んではならない（`flow.created_at <= withdrawn_at` で `kukuri` に拒否される）。代わりに `200 OK` `{ "status": "password_reset_complete" }` を返し、画面からアプリ／ポータルへ戻って新規ログインを開始するよう案内する。

---

## 6. `MailSenderPort`・OTP セキュリティ・ログ伏せ字

### 6.1 `MailSenderPort`（`apps/yata/src/yata/mail.gleam`）
```gleam
pub type OutboundEmail {
  OutboundEmail(
    to: String,
    subject: String,
    text_body: String,
    template: String, // "otp_password_register" | "otp_password_reset" | "otp_email_change"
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

- **`dev_log_mail_sender()`**: `MIKOSHI_MAIL_ADAPTER=dev_log` が明示指定された場合のみ有効化。構造化テキスト 1 行で `[DEV-MAIL] template=... to=... subject=... code=...` を出力する（開発・ローカル確認用）。
- **`memory_capture_mail_sender()`**: OTP アクターに送信済み `OutboundEmail` を蓄積し、自動テストおよび E2E テスト用サーバー（**テストビルド／明示プログラマティック注入のみ、環境変数では有効化不可**）から最新の確認コードを取得できるようにする。
- **起動時検証（フェイルクローズ）**: [`apps/mikoshi/src/mikoshi/config.gleam`](../../../apps/mikoshi/src/mikoshi/config.gleam#L89-L129) の `from_env()` では `MIKOSHI_MAIL_ADAPTER` 未設定または未知値の場合に起動エラーとする（本番でうっかりログ出力へ落ちるのを防止）。

### 6.2 OTP 生成とセキュリティ要件
- **偏りなし 6 桁乱数**: `crypto.strong_random_bytes(3)` を 24-bit 符号なし整数 `n` として読み、`n < 16_000_000` になるまで再試行（`16_000_000 = 16 × 1_000_000` なので剰余バイアスは完全に `0`）。`n % 1_000_000` を 6 桁ゼロ埋め文字列にする。
- **定数時間比較**: `code_hash` 比較は `crypto.secure_compare` を使用。
- **発行レート制限**: 同一 `(purpose, target_normalized_email)` または `(purpose, yata_subject)` で直近 `600` 秒間の発行数が `5` 件以上なら送信をスキップ／`429`（列挙対象エンドポイントである `password_reset/start` では `429` も含め同一応答方針とし、メール送信だけ抑止する）。再発行時は直前の `pending` 行を `invalidated` に更新する。
- **期限切れ掃除**: 既存の `extra_maintenance_hook`（[app.gleam](../../../apps/mikoshi/src/mikoshi/app.gleam#L371-L387)）の `yata_store.purge_expired` で期限切れ／解決済みの `yata_email_confirmations` 行も削除する。

### 6.3 ログ伏せ字（[`log_redaction_ffi.erl`](../../../apps/kukuri/src/kukuri/internal/log_redaction_ffi.erl#L63-L132)）
- 新規 `.erl` ファイルは増やさず、既存 `log_redaction_ffi.erl` のみ更新する:
  - `{mikoshi_config, ...}` のタプルマッチをフィールド追加後のアリティへ更新。
  - `is_secret_key/1` に `confirmation_code`・`otp_code`・`current_password`・`new_password`・`password_hash`・`pending_password_hash`・`code` を追加（`password` は既に登録済み）。
  - `yata_email_confirmations` や `OtpChallenge` を含むクラッシュログでも平文コードが出ないよう注意する（平文コードは `OutboundEmail` 生成関数内の一時変数にのみ存在させる）。

---

## 7. HTTP API と Strict CSP UI

すべての POST エンドポイントは既存どおり CSRF 保護（`/login/*` は `Origin` + `Sec-Fetch-Site: same-origin` + `Content-Type: application/json` + `__Host-` Cookie、`/mitama/*` は `Authorization: Bearer <access_token>` かつ `aud == mitama_resource_uri`）、UI は既存 Strict CSP（`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`、インライン script/style 禁止、`textContent` のみ）を維持する。

### 7.1 PR 1 の変更・追加ルート
| メソッド / パス | 認証 | 内容 |
|---|---|---|
| `GET /mitama/me` | Bearer | レスポンスの `identities` を `confirmed_email`, `email_policy` (`"self_managed"` \| `"authority_managed"`), `factors` (`[{ id, kind: "oidc", provider, provider_email, provider_email_verified, linked_at, last_login_at, can_unlink }]`) へ変更 |
| `POST /mitama/me/factors/oidc/google/link/start` | Bearer | `intent = 'link'` の `yata_login_attempts` を作り、`__Host-yata_login_<id>` Cookie をセットし `{ redirect_to }` を返す |
| `GET /login/google/callback` | `__Host-yata_login_<id>` Cookie | `intent = 'login'` は既存ログイン／招待フロー、`intent = 'link'` は `link_oidc_factor` を実行して `/portal?linked=google` または `/portal?link_error=generic` へリダイレクト |
| `POST /mitama/me/factors/oidc/:id/unlink` | Bearer | `yata` の OIDC 手段を解除し、同一 TX で `revoke_subject_sessions_and_grants` |
| `POST /mitama/me/email/change/start` | Bearer | `{ new_email }`。`SelfManagedEmail` のみ。他ユーザー使用中・同一メールの場合でも列挙防止のため `{ status: "ok", challenge_id }` を返す（別ユーザーが保有済みの場合は送信せず `yata_subject` 付きのダミー challenge または監査のみ記録し、`confirm` で汎用エラーを返す — **ビルダー判断**: `yata_email_confirmations` に `target_normalized_email` のユニーク制約は張らないため、重複メールでも安全にダミー保存でき、コード不一致で汎用拒否となる） |
| `POST /mitama/me/email/change/confirm` | Bearer | `{ challenge_id, code }`。OTP 検証後、同一 TX（`M → Y → K`）で `confirmed_email` を更新し `revoke_subject_sessions_and_grants` |
| `POST /mitama/invitations/accept`（Path B） | Bearer + `__Host-yata_invite` Cookie | **ビルダー判断（モデル 1 準拠）**: 従来の「任意の連携済み Google メールと一致」から変更し、**`yata_subjects.confirmed_normalized_email == inv.normalized_email`** の完全一致のみで判定する。`apps/mikoshi` が現在の `YataSubject` の確認済みメール（＋有効性）を取得して `mitama` へ渡す |
| `GET /internal/mitama/accounts/:subject` | Operator Bearer | **ビルダー判断（既存運用可視性の維持）**: `apps/mikoshi` が `mitama` の `Account`・`mitama_principal_bindings` 履歴と `yata` のライブ状態（`yata_subject`、`confirmed_email`、`email_policy`、全 `factors` 履歴・`is_operator_blocked`）を合成して返す。`effective_status`（`suspended_operator` / `suspended_both`）と `has_operator_suspension` は引き続きアクティブかつブロック済み外部 IdP の有無から算出する |
| `GET /mitama/organizations/:org_id` | Bearer（オーナー） | **ビルダー判断**: `ManagedEmployeeSummary.active_email` / `OrgMemberSummary.active_email` は `apps/mikoshi` で `mitama_principal_bindings` のアクティブな `yata_subject` から `yata_subjects.confirmed_email` を引いて埋める（未紐づけ／退役済みなら `None`）。これにより `SelfOwned` 協力者がメール変更した後も管理画面に最新メールが表示される |

- **ポータル UI（`/portal`）**:
  - 「メールアドレス」セクション: 現在の確認済みメールアドレスとポリシーバッジ（「本人変更可」／「組織管理のため変更不可」）。`self_managed` のときのみ「新しいメールアドレス」入力 → 「確認コードを送信」→ 6 桁コード入力 → 「変更を確定」フォームを表示（成功時は全セッション失効を通知し再ログイン導線を表示）。
  - 「ログイン手段」セクション: 連携済み認証手段一覧（各行に「解除」ボタン、`can_unlink == false` 時は無効化）＋「Google アカウントを追加連携」ボタン。

### 7.2 PR 2 の追加ルート
| メソッド / パス | 認証 | 内容 |
|---|---|---|
| `POST /login/password/register/start` | `__Host-` flow Cookie + `__Host-yata_invite` Cookie | `{ password }`。`yata` 自身でパスワード登録が有効であることを確認し（`mitama` は関与しない）、招待チケットから `expected_email` を取得。PBKDF2 計算後に `password_register` OTP チャレンジを作成し、`__Host-yata_otp_<cid>` Cookie（`cookie_hash` 紐づけ）をセットして招待先メールへ 6 桁コード送信。レスポンス `{ challenge_id, expires_in }` |
| `POST /login/password/register/confirm` | `__Host-` flow Cookie + `__Host-yata_otp_<cid>` Cookie | `{ challenge_id, code }`。OTP 消費後、`M → Y` TX で `YataSubject` + パスワード作成＋`mitama` 紐づけ／参加 → `complete_external_login_with_cookie`（`amr: ["pwd"]`, `acr: None`）→ `{ redirect_to }` 返却（`__Host-yata_invite` と OTP Cookie をクリア） |
| `POST /login/password/authenticate` | `__Host-` flow Cookie（＋`use_invitation: true` 時は `__Host-yata_invite` Cookie） | `{ email, password, use_invitation?: Bool }`（`POST /login/google/start` と同じ規約 — **ビルダー判断**）。未登録／パスワード不一致／停止中すべて同一 `401 invalid_credentials`（ダミー PBKDF2 実行）。`use_invitation: true` 時は §5.6 B の招待解決を行い、`LoginAllowed` なら `__Host-yata_invite` をクリアして `complete_external_login_with_cookie`（`amr: ["pwd"]`, `acr: None`）→ `{ redirect_to }`、`LoginRejected` なら招待 Cookie を残して汎用エラーを返す |
| `POST /login/password/reset/start` | 同一オリジン POST | `{ email }`。アクティブかつ停止・隔離されていない `YataSubject` が存在すれば `password_reset` OTP 送信、存在しない・停止中・隔離中でもダミー challenge 作成＋`__Host-yata_otp_<cid>` Cookie 設定して同じ `200 { challenge_id, expires_in }` を返す |
| `POST /login/password/reset/confirm` | `__Host-yata_otp_<cid>` Cookie | `{ challenge_id, code, new_password }`。検証後、`M → Y → K` TX で有効性再確認→既存パスワード置換（未設定なら新規作成）＋ `revoke_subject_sessions_and_grants` → `200 { status: "password_reset_complete" }` |
| `POST /mitama/me/factors/password/set` | Bearer | `{ new_password }`（パスワード未設定時のみ）。既存セッション維持 |
| `POST /mitama/me/factors/password/change` | Bearer | `{ current_password, new_password }`。同一 TX で `revoke_subject_sessions_and_grants` |
| `POST /mitama/me/factors/password/unlink` | Bearer | `{}`（他に有効かつ非ブロックな手段が 1 つ以上残る場合のみ）。同一 TX で `revoke_subject_sessions_and_grants` |

- **ログイン UI（`/login`）**:
  - 通常時: `yata` が `/login/context` 等で返す有効な認証手段に応じて Google ログインボタンに加え、「メールアドレス＋パスワード」ログインフォームと「パスワードを忘れた場合」OTP リセット導線を表示。
  - 招待付き時: Google での登録／ログインボタンに加え、「招待を使って新規パスワード登録（招待先メールは表示のみ＋パスワード入力→6 桁 OTP）」と「既存のメールアドレス＋パスワードで招待を承諾してログイン（`use_invitation: true`）」の両方を表示する。
- **ポータル UI（`/portal`）**:
  - パスワード未設定時: 「パスワードを設定」フォーム。
  - パスワード設定済み時: 「パスワードを変更」フォーム（現在＋新パスワード）＋「パスワードを解除」ボタン（`can_unlink` 準拠）。

---

## 8. 段階実装計画（2 PR）と検証戦略

### PR 1: `YataSubject` 境界刷新・`MailSenderPort`・OTP メール変更・Google `1:N` 移管
- 対象パッケージ: `kernel`, `contracts`, `domains/authn`, `domains/account`, `apps/yata`（v2）, `apps/mitama`（v6）, `apps/kukuri`（`log_redaction_ffi.erl` のみ）, `apps/mikoshi`, `e2e/`。
- **検証マトリクス**:
  - ドメイン単体テスト: `yata_authn/principal`（`AuthorityManagedEmail` 異ドメイン OIDC 拒否、最終手段解除拒否、メール変更拒否）、`yata_authn/otp`（6 桁検証、上限 5 回、期限切れ、再発行無効化、偏りなし生成）、`mitama_account`（`PrincipalBinding`、`login_resolution`、`claims_projection`）。
  - PostgreSQL 統合テスト（PR #41 互換維持＋新規）: 停止／回収／再紐づけ／退会／運営緊急停止（他 `Subject` 巻き込み失効含む）／組織解散、Google 追加連携・解除時の同一 TX 失効、OTP 誤入力時の `attempt_count` コミット永続化、メール変更時の既存 Google `provider_sub` 維持と新メールでの UserInfo / ID Token 反映＋同一 TX 失効、同時初回ログイン競合、ロック順デッドロックなし。
  - HTTP / Playwright E2E: `dev_log_mail_sender` 起動検証、`memory_capture_mail_sender` 経由での `/portal` メール変更・Google 追加連携・解除・失効確認。
  - 不変条件: 本番 `.erl` 数 **`9`**、`mise run fmt && mise run check && mise run test:browser` 全パス。

### PR 2: メールアドレス＋パスワード認証一式
- 対象パッケージ: `domains/authn`（`password.gleam`）、`apps/yata`（v3）、`apps/mikoshi`（HTTP / UI）、`e2e/`（**`contracts`・`domains/account`・`apps/mitama` は変更 0 行**）。
- **検証マトリクス**:
  - ドメイン単体テスト: `password.gleam`（12..128 バイト境界、NUL 拒否、PHC エンコード／検証、ダミー検証）。
  - PostgreSQL / HTTP 統合テスト: 招待→パスワード＋OTP 登録→ログイン→Google 追加連携→パスワード解除→再ログイン→パスワード変更→パスワードリセット（リセット前 `flow_id` の拒否＋セッション失効）、既存メール保有時の招待拒否（暗黙マージ防止）、列挙防止（未登録メールでも同一ステータス）。
  - Playwright E2E: 招待 URL からパスワード＋OTP 登録 → ポータルでメール変更＋Google 連携＋解除 → 新メール＋パスワードで再ログイン。

---

## 9. 実装者（ビルダー）に委ねる事項
- `apps/yata/src/yata/` 配下の内部モジュール分割ファイル名（例: `principal_store.gleam`, `otp_store.gleam`, `mail.gleam` 等）。
- `apps/mikoshi/src/mikoshi/http/ui.gleam` の既存スタイルに合わせた CSS クラス名・画面文言の微調整。
- `yata_metrics` / `mitama_metrics` の追加カウンタ名（既存命名規則・低カーディナリティ原則 — Subject/Email/Org をラベルに入れない — に従うこと）。
- `e2e/` で `memory_capture_mail_sender` の最新 OTP コードを読み出すテスト専用ハーネス口（本番エントリポイント `mikoshi/main` には一切公開しないこと）。
