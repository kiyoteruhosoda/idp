# ADR-0083: アプリ単位で「登録した端末からだけ」

- Status: Accepted
- Date: 2026-12-08
- 関連: task #1247（#1173 Lockbox サーバーの受け入れ条件 3）、ADR-0079（組織の設定 `REGISTERED_DEVICE_REQUIRED`）、
  ADR-0071（自分の端末）、ADR-0077（アプリで続ける）、ADR-0054（アプリと割り当て）

## 背景

Lockbox（パスワードの保管）は「登録した端末からだけ」開けるようにしたい。ADR-0079 の組織の設定は**利用者の所属元の組織**で
決まるため、root に居る持ち主には効かない。root は break-glass の口座が居るのでオンにしない（ADR-0079 の決定 6）。
持ち主が 12/08 に「アプリ単位で作る」案を選んだ。

## 決定

1. **アプリ（`applications`）に `registered_device_required`（既定 false）を足す。** オンのアプリへは、今のブラウザの端末の印が
   その人の登録済みの端末であるか、認証が認証アプリの承認（`AuthenticationMethod::AppApproval`）のときだけ、コード（SAML は応答）を出す。
   **利用者の所属元の組織に関わらず効く**（root の利用者にも効く）。組織の設定とは独立で、どちらかが断れば入れない。
2. **判定は割り当ての判定（ADR-0054）と同じ所に置く。** OIDC はコードを出す 7 経路が全部通る `CodeIssuanceService::issue`、
   SAML は応答を作る `SamlSsoService::issue_response`。どちらも `ApplicationAccessService` の `check_sign_in` / `check_saml` が、
   割り当ての後にこのアプリの規則を見る。ここは web → api の `/internal/*` の中なので、端末の印（`x-assay-client-device`）が読める。
   - ⚠ **リフレッシュトークンの更新（`check`）では見ない。** ブラウザが居ないので端末の印が無い。端末の規則は「ブラウザで
     サインインしてコードを受け取る時点」の約束であり、その後のトークンの寿命は RP の設定（ADR-0049）に任せる。
   - SAML もそろえた。同じアプリに OIDC と SAML の両方で繋がれるので（ADR-0054）、片方だけ見ると規則を回り道できる。
3. **段階導入（記録だけ）を持たず、閉じる側に倒す。** 割り当てと違い、管理者が 1 つのアプリに意図してオンにするもので、
   移行の取りこぼしを数える期間が要らない。端末を引けない（DB の失敗）ときは「登録していない端末」と同じに扱う。
   ただしアプリそのものを引けないときは、割り当ての判定と同じく通す（コードを書く所も DB が要るので、実際にはコードは出ない）。
4. **断ったときは RP へ戻さず、assay の画面で案内する**（ADR-0054 の決定 2 と同じ道）。理由を型
   （`ApplicationAccess::UnregisteredDevice` → `assay_contracts::auth::ApplicationRefusalReason::RegisteredDeviceRequired`）で運び、
   画面は「このアプリは登録した端末からだけ使えます」と「アカウント設定 → 端末とアプリ → 自分の端末」へのリンクを出す。
   そこでパスキーで確かめればこのブラウザを登録できる（ADR-0071）。`prompt=none` は今までどおり RP へ `access_denied`。
   - api と web は別々に入れ替わるので、契約の `reason` は `#[serde(default)]`（既定は今までの「許可されていない」）。
     古い api に新しい web が当たっても、古い web に新しい api が当たっても、断ることは変わらず文言だけが一般のものになる。
   - パスキーでのサインイン（JSON で返す 1 経路）は、エラーの符号 `registered_device_required` で同じ案内を出す。
5. **監査**: 断ったら `application.access_denied`（`result=failure`、`reason=… reason=unregistered_device device_cookie=…`）。
   組織の設定（ADR-0079）と違い、知らせ（notice）は鳴らさない（パスワードの漏れではなく「端末を登録し忘れた本人」が大半のため。
   漏れの合図は組織の設定と ADR-0071 の知らせが受け持つ）。
6. **管理**: 管理 API は専用の口 `PUT /{t}/admin/applications/{id}/registered-device-required`（`idp.applications:write`）。
   全体の更新（`PUT …/{id}`）に混ぜないのは、古い画面からの更新が項目を知らずにオフへ戻すのを防ぐため。
   管理コンソールはアプリの詳細に「登録した端末からだけ」の欄を置き、オンにするときだけ確認を挟む。

## 結果

- root に居る持ち主でも、Lockbox を登録した端末（か認証アプリの承認）からしか開けなくなる。break-glass の口座は
  管理コンソールに入れるので、締め出されてもアプリの設定をオフに戻せる。
- オンにしたアプリへ、登録していない端末から開いた人は、assay にはサインインできた状態で案内を見る（端末の登録に要るため）。
- ⚠ 既に RP が持っているトークンとリフレッシュトークンは切らない。オンにした直後から効くのは新しいサインインだけ。
- 不採用: ROOT の組織で `REGISTERED_DEVICE_REQUIRED` をオンにする（break-glass の口が塞がる）。認証の方針に
  「登録した端末」の条件を足す（方針の評価は SSO セッションを作る前後に散っていて、7 経路すべてに端末の印を届け直す必要がある。
  アプリに 1 列で足りる）。
