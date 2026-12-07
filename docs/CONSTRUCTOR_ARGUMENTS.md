# 引数の多いコンストラクタを残している理由

clippy の「引数が多すぎる」（しきい値 5。6 個から）に当たるコンストラクタのうち、印（`#[expect(..., reason = "legacy")]`）を
残しているものと、その理由。task #1194 で 1 個ずつ読み、写しや分けられる責務があるものは直し、残りをここに書いた。
core で印の残るコンストラクタは 2026-12-06 時点で 43 個で、下の 2 つの表の行と同じ数。新しく印を足す前に、ここの理由に当てはまるかを見る。直したもの・そのときの引数の数は `docs/CHANGELOG.md`（2026-12-06）。

言葉: **写し**＝同じ判定・手順が 2 か所以上に書かれていること。**分ける**＝公開メソッドが、使う依存の重ならない組に分かれること。

| サービス | 引数 | 残す理由 |
|---|---|---|
| `LoginService` | 9 | 9 個とも使う（認可セッション・TOTP の有無・方針・後半・前半・監査・時計・パスワードの方針・CSRF の秘密）。パスワードが通ったあとの「次にどこへ進むか」は入口ごとに順番がわざと違い、1 つの部品にすると入口の数だけ選択肢が要る |
| `StepUpService` | 12 | TOTP の照合が `SecondFactorCheck` に似るが、回復コード・使い捨て番号を受けない、と違う。寄せると動きが変わる。登録簿で止めた TOTP を断る・間違いを数えるのはサインインと同じ（task #1207 の 6。数えるのは `CredentialCheck`） |
| `ExternalLoginService` | 13 | OIDC と SAML の戻りに同じ「申し込みを引いて消費・期限・同じブラウザか」があるが、同じサービスの中なので引数は減らない。外部 IdP のサインインという 1 つの流れ |
| `AuthorizeService` | 9 | SSO から戻ったときの「同意 → 記録 → code 発行」は後半に似るが、`prompt=consent`・`prompt=none` と記録する認証時刻がわざと違う |
| `SamlSsoService` | 11 | 署名鍵・発行者 URL・利用者は応答の組み立てだけで使うが、1 つの流れ。認証の方針（task #1207 の 1）も応答を作る前の 1 段 |
| `SessionKeyBindingService` | 10 | 寿命の決め方（設定＋登録端末）と盗まれたときの対応（終わらせる＋知らせる）は ADR-0074 の 1 つの規則 |
| `DeviceGate` | 8 | 「要求の端末」と「要求の国」はいつも一緒だが、画面側の別々の口で、まとめても 1 減るだけ |
| `DeviceEnrollmentService` | 8 | 登録の後半が `device_registry` に似るが、衝突を無視・知らせを必ず送る・監査の組織が違う、とわざと違う |
| `DeviceRegistryService` | 8 | 「今のセッションと本人」は `SignedInSessions` に寄せたが、セッションと利用者はほかのメソッドでも直接使う |
| `IntrospectionService` | 7 | クライアントの確かめは `TokenClientVerifier` に寄せた（task #1207 の 8）。残りの 6 個（クライアント・リフレッシュトークン・アクセストークン・利用者・時計・発行者）は、どれもトークンが今使えるかの判定に要る |
| `RevocationService` | 6 | クライアントの確かめは `TokenClientVerifier` に寄せた（task #1207 の 8）。2 種類のトークンを消す先・確かめ・監査・時計で、どれも 1 つの流れ |
| `LogoutService` | 9 | `id_token_hint` の検証はアクセストークンの検証に似るが、`typ` が任意・期限を見ない・失効を見ない、とわざと違う |
| `BackchannelLogoutDeliveryService` | 8 | 積む側と配る側に分けられるが、配る側は 7 のまま。並べ替えにしかならない |
| `PasskeyAssertionService` | 8 | 「有効な所属か」が `sso_restore` に似るが、ロックを見ない点が違う |
| `PasskeyRegistrationService` | 8 | セッションから本人を引くのは `session_user::active_session_user`（「有効な利用者か」まで見る。task #1207 の 9）に寄せた。そのために利用者が 1 つ増えた。残りは登録の流れに要る |
| `TotpRegistrationService` | 7 | 本人を引くのは同じく `active_session_user`。どの依存にも使う理由がある |
| `SsoRestorer` | 6 | 1 つの口が 6 個とも使う |
| `ConsentService` | 6 | 同意の画面・承認・拒否。どれも認可セッションと時計を使う |
| `SignInCompletion` | 6 | SSO の確立と認可の続きは型で順番を守る対（`EstablishedSso`）。分けても写しは減らない |
| `CredentialCheck` | 6 | サインインの前半の部品。6 個とも前半の判定に使う |
| `TokenService` | 14 | グラントごとに分けると印が増える（#1190） |
| `AccountSecurityService` | 7 | 一覧がセッションとアプリの両方にまたがるので、分けても 5＋7 |
| `ApplicationManagementService` | 8 | 1 つの集約（アプリ）と、その結び付け・割り当て。分けても 6＋5 で、写しは減らない |
| `ClientManagementService` | 7 | 登録が 7 個とも使う |
| `RegisterService` | 8 | 自分で登録する入口。管理画面の作成と似るが、メール確認済みか・設定待ちか・パスワードの出どころがわざと違う |
| `UserManagementService` | 8 | アカウントを作る 1 つの責務 |
| `LoginIdentifierManagementService` | 6 | 1 つの集約（ログイン識別子） |
| `PermissionManagementService` | 6 | ルート組織かの判定が domain の `is_grantable_in_tenant` と重なるが、寄せるには画面側の引数を変える要があり、判定の材料も違う |
| `TenantManagementService` | 6 | ドメインの 3 メソッドは別の組だが、分けても 5＋5 で写しは無い |
| `AdminAccountGuard` | 6 | 「この管理者がこれを扱ってよいか」の 1 つの責務 |

印の無いもの: `AppApprovalService` は 16 個の依存を 1 つの struct で受けていて印が付かない。鍵の登録とサインインの承認の 2 組に
分かれるが、core の単体テストが無いので分けていない。

## 写しを寄せたあとも印が残るもの

| サービス | 引数 | 残す理由 |
|---|---|---|
| `PortalLoginService` | 9 | SSO の作成・パスワードの置き換えは部品に寄せた。残りはポータルのサインインの前半・後半・強制変更・方針に使う |
| `AdminLoginService` | 11 | 同上。パスワードとパスキーの両方の入口と、管理画面の方針（MFA 必須・方式の指定）に使う |
| `MfaLoginService` | 9 | 回数制限・2 段目の照合は部品に寄せた。残りは認可セッション・方針・後半に使う |
| `PasskeyAuthenticationService` | 7 | 回数制限は `CredentialCheck` に寄せた。どの依存にも使う理由がある |
| `AccountPasswordService` | 6 | パスワードの置き換えは部品に寄せた。セッション・利用者・サインアウト・監査・時計はどれも要る |
| `ChangePasswordService` | 10 | 同上。認可セッションの読み込みと CSRF の確かめは入口ごとに監査の残し方が違うので寄せていない |
| `PasswordResetService` | 10 | パスワードの置き換え・メールの送信は部品に寄せた。「申し込み」と「リンクで変更」は 1 つの流れの 2 段 |
| `UserLifecycleService` | 8 | MFA の削除・パスワードの再発行は部品に寄せた。3 つに分けても再発行の側が 6 個残り、印の数は同じ |
| `ManagementTokenService` | 8 | 確かめを `AccessTokenVerifier` に寄せると、既存のテスト 3 本（寄せると無くなる関数を直接呼ぶ）を書き換えることになるので寄せていない |
| `EmailVerificationService` | 7 | メールの送信は `TenantMailer` に寄せた。確認のリンクの保管庫・利用者・設定・監査・時計・画面の URL はどれも要る |
| `InvitationService` | 9 | メールの送信は寄せた。「招待する・受ける」と「参加を止める・戻す・外す」に分けても招待の側が 7 個残る |
| `AuthenticatorManagementService` | 8 | 登録簿の操作と使い捨て番号の送信に分けても、送信の側が 8 個残る |
| `SshKeyRegistryService` | 6 | 「今のセッションと本人」は `SignedInSessions` に寄せた。残りはどれも要る |
