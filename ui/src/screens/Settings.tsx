import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon, type IconName } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import { lockApp } from "../backend";

// kamelio 固有の設定: 通信モード(§5)・相互検証(§14)・端末リンク(§18)
type TorMode = "standard" | "relay" | "onion" | "strict";

const TOR_MODES: { id: TorMode; label: string; desc: string }[] = [
  {
    id: "standard",
    label: "スタンダード",
    desc: "ノードに直接接続します。内容は暗号化されますが、IP アドレスなどの通信相手の情報はネットワークから見えます。",
  },
  {
    id: "relay",
    label: "リレー(推奨)",
    desc: "Tor を経由してノードに接続し、IP アドレスなどをネットワークから隠します。",
  },
  {
    id: "onion",
    label: "オニオン",
    desc: ".onion のノードにだけ接続します。ノードの所在地も隠されます。",
  },
  {
    id: "strict",
    label: "ストリクト",
    desc: "許可した .onion のノードにだけ接続します。Tor が使えないときは通信を止め、直接接続には切り替えません。",
  },
];

// 検証コードは 12 組 × 5 桁(kamelio-core verify.rs と同じ形式)。
// 実際のコードは相手との鍵から導出する。未配線の間は数字を一切表示しない
// (固定の数字を見せると、照合が一致したと誤認させ、中間者を見逃させる)。
const CODE_GROUPS = 12;

function Section({
  icon,
  title,
  children,
}: {
  icon: IconName;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section style={{ borderBottom: "1px solid var(--border)", padding: 16 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
        <span style={{ color: "var(--blue)", display: "inline-flex" }}>
          <Icon name={icon} size={20} />
        </span>
        <h2 style={{ fontSize: 17, fontWeight: 700, margin: 0 }}>{title}</h2>
      </div>
      {children}
    </section>
  );
}

const muted: React.CSSProperties = {
  color: "var(--text-secondary)",
  fontSize: 13,
  lineHeight: "18px",
  margin: "0 0 12px",
};

export function SettingsScreen() {
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const resetSession = useUiStore((s) => s.resetSession);
  const showToast = useUiStore((s) => s.showToast);

  const lockNow = async () => {
    try {
      await lockApp();
      // 復号済みのメッセージ・下書きなどの画面状態もロック時に破棄する。
      resetSession();
      setUnlocked(false);
    } catch {
      showToast("ロックできませんでした");
    }
  };

  return (
    <div>
      <ScreenHeader title="設定" />

      <Section icon="shield" title="通信モード">
        <p style={{ ...muted, color: "var(--text-primary)" }}>
          この版ではまだ通信機能が接続されていないため、モードを選ぶことはできません(準備中)。
        </p>
        <div role="radiogroup" aria-label="通信モード" aria-disabled="true" style={{ opacity: 0.5 }}>
          {TOR_MODES.map((m) => (
            <label
              key={m.id}
              style={{ display: "flex", gap: 12, padding: "10px 0", cursor: "not-allowed", alignItems: "flex-start" }}
            >
              <input
                type="radio"
                name="tormode"
                checked={false}
                disabled
                readOnly
                style={{ marginTop: 3, accentColor: "var(--blue)", flexShrink: 0 }}
              />
              <div>
                <div style={{ fontWeight: 700, fontSize: 15 }}>{m.label}</div>
                <div style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: "18px" }}>{m.desc}</div>
              </div>
            </label>
          ))}
        </div>
      </Section>

      <Section icon="key" title="相互検証">
        <p style={muted}>
          {"相手と会うか通話しながら、下の検証コードを読み上げて照合します。" +
            "すべて一致すれば、間に第三者が入っていない(なりすましや中間者攻撃がない)ことを確認できます。"}
        </p>
        <div
          style={{
            backgroundColor: "var(--surface)",
            borderRadius: "var(--radius-card)",
            padding: 16,
          }}
        >
          <div
            aria-label="検証コード"
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
              gap: "8px 12px",
              fontFamily: "ui-monospace, Consolas, monospace",
              fontSize: 19,
              fontWeight: 700,
              letterSpacing: 1,
              textAlign: "center",
            }}
          >
            {Array.from({ length: CODE_GROUPS }, (_, i) => (
              <span key={i} aria-hidden="true" style={{ color: "var(--text-secondary)" }}>
                -----
              </span>
            ))}
          </div>
          <p style={{ ...muted, fontSize: 12, margin: "12px 0 0", textAlign: "center" }}>
            検証コードは、相手との会話画面から表示できるようになる予定です(準備中)。
            照合するときは 12 組すべてが相手の画面と一致することを確認してください。
          </p>
        </div>
      </Section>

      <Section icon="devices" title="リンク済みの端末">
        <p style={muted}>
          新しい端末は QR コードでリンクします。リンクした端末は、あなたのルート鍵で署名された端末リストに追加されます。
        </p>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            backgroundColor: "var(--surface)",
            borderRadius: "var(--radius-card)",
            padding: 12,
          }}
        >
          <div>
            <div style={{ fontWeight: 700, fontSize: 15 }}>この端末</div>
            <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>
              端末のリンク・解除は準備中です
            </div>
          </div>
          <span style={{ color: "var(--green)", fontSize: 13, fontWeight: 700 }}>使用中</span>
        </div>
      </Section>

      <Section icon="lock" title="ロック">
        <p style={muted}>
          アプリをロックすると、鍵はメモリから消去されます。再開するにはパスワードが必要です。
        </p>
        <Button variant="secondary" onClick={lockNow}>
          今すぐロック
        </Button>
      </Section>

      <Section icon="shield" title="使用している暗号方式">
        <dl style={{ margin: 0 }}>
          {[
            ["暗号化", "Camellia-256/GCM、X25519 と ML-KEM-1024 のハイブリッド鍵共有"],
            ["署名", "Ed25519 と ML-DSA-65 のハイブリッド署名(両方の検証が必須)"],
            ["鍵の保管", "Argon2id でパスワードから鍵を導出し、端末内で暗号化"],
            ["メッセージ", "KIKA v2 + Double Ratchet(前方秘匿性)"],
          ].map(([k, v]) => (
            <div key={k} style={{ display: "flex", gap: 12, padding: "6px 0", fontSize: 14, lineHeight: "20px" }}>
              <dt style={{ color: "var(--text-secondary)", width: 88, flexShrink: 0 }}>{k}</dt>
              <dd style={{ margin: 0, minWidth: 0 }}>{v}</dd>
            </div>
          ))}
        </dl>
      </Section>
    </div>
  );
}
