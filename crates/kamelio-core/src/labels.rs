//! 署名対象の種類ラベル(概要書 §12.6)と HKDF ドメインラベル(§12.3)。
//!
//! 型の異なる署名オブジェクト間で署名が流用されないようにする。
//! ラベルは署名入力の先頭にも、ML-DSA のコンテキスト文字列にも使う。

/// 公開プロフィール(§13.2: ルート鍵で署名)。
pub const LABEL_PROFILE: &str = "kamelio-profile-v1";
/// プロフィールの拡張(ヘッダー画像・固定投稿。ルート鍵で署名)。
pub const LABEL_PROFILE_EXT: &str = "kamelio-profile-ext-v1";
/// 端末リスト(ルート鍵で署名)。
pub const LABEL_DEVICE_LIST: &str = "kamelio-device-list-v1";
/// 預け先リスト(ルート鍵で署名)。
pub const LABEL_MAILBOX_LIST: &str = "kamelio-mailbox-list-v1";
/// 公開投稿(端末鍵で署名、§19.2)。
pub const LABEL_PUBLIC_POST: &str = "kamelio-public-post-v1";
/// 共有モデレーションリスト(ルート鍵で署名、docs/spec/moderation.md)。
pub const LABEL_MOD_LIST: &str = "kamelio-mod-list-v1";
/// モデレーションフラグ(公開の発言、docs/spec/moderation.md)。
pub const LABEL_MOD_FLAG: &str = "kamelio-mod-flag-v1";
/// 端末リンク(§18.2)。
pub const LABEL_DEVICE_LINK: &str = "kamelio-device-link-v1";
/// ルート鍵ローテーション(§13.3)。
pub const LABEL_KEY_ROTATION: &str = "kamelio-key-rotation-v1";
/// 署名付きプレキー束(§16.1、端末鍵で署名)。
pub const LABEL_PREKEY_BUNDLE: &str = "kamelio-prekey-bundle-v1";
/// 署名付きプレキー(SPK)個別署名。
pub const LABEL_SPK: &str = "kamelio-spk-v1";
/// 署名付き耐量子プレキー(PQSPK)個別署名。
pub const LABEL_PQSPK: &str = "kamelio-pqspk-v1";
/// メッセージ撤回要求(§22.1)。
pub const LABEL_MESSAGE_REVOKE: &str = "kamelio-message-revoke-v1";

// --- HKDF ドメインラベル(§12.3)---

/// メッセージ暗号鍵。
pub const KDF_MESSAGE_KEY: &str = "kamelio-msg-key-v1";
/// ヘッダー暗号鍵。
pub const KDF_HEADER_KEY: &str = "kamelio-header-key-v1";
/// 次ヘッダー暗号鍵。
pub const KDF_NEXT_HEADER_KEY: &str = "kamelio-next-header-key-v1";
/// 添付ファイル暗号鍵。
pub const KDF_ATTACHMENT_KEY: &str = "kamelio-attachment-key-v1";
/// データベース暗号鍵。
pub const KDF_DATABASE_KEY: &str = "kamelio-database-key-v1";
/// バックアップ暗号鍵。
pub const KDF_BACKUP_KEY: &str = "kamelio-backup-key-v1";
/// メールボックス認証鍵。
pub const KDF_MAILBOX_AUTH_KEY: &str = "kamelio-mailbox-auth-key-v1";
/// ラチェットのルート鍵更新。
pub const KDF_RATCHET_ROOT: &str = "kamelio-ratchet-root-v1";
/// ラチェットのチェーン鍵。
pub const KDF_RATCHET_CHAIN: &str = "kamelio-ratchet-chain-v1";
/// 初回鍵合意の鍵統合。
pub const KDF_KIKA_INIT: &str = "kamelio-kika-init-v1";
/// Vault の書き込みごとの鍵導出。
pub const KDF_VAULT_WRITE_KEY: &str = "kamelio-vault-write-key-v1";
/// リカバリーフレーズからのルート鍵導出。
pub const KDF_RECOVERY_ROOT: &str = "kamelio-recovery-root-v1";
/// メールボックス操作の権限分離。
pub const KDF_MAILBOX_CAP_READ: &str = "kamelio-mailbox-cap-read-v1";
pub const KDF_MAILBOX_CAP_ACK: &str = "kamelio-mailbox-cap-ack-v1";
pub const KDF_MAILBOX_CAP_DELETE: &str = "kamelio-mailbox-cap-delete-v1";

/// 端末リンクチャネル鍵(§18.2)。
pub const KDF_LINK_CHANNEL: &str = "kamelio-link-channel-v1";

/// 端末リンクトランスクリプトのドメインラベル。
pub const LINK_TRANSCRIPT: &str = "kamelio-link-transcript-v1";

/// 端末リンクチャネルの AAD。
pub const LINK_CHANNEL_AAD: &str = "kamelio-link-channel-aad-v1";
