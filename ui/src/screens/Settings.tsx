import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon, type IconName } from "../components/Icon";

// kamelio 固有の設定: Tor 通信モード(§5)・相互検証(§14)・端末リンク(§18)
type TorMode = "standard" | "relay" | "onion" | "strict";

const TOR_MODES: { id: TorMode; label: string; desc: string }[] = [
  {
    id: "standard",
    label: "スタンダード",
    desc: "平文 TCP で直接接続。内容は E2EE で守られますが、IP アドレス等のメタデータは保護されません(検証用)",
  },
  {
    id: "relay",
    label: "リレー",
    desc: "Tor 経由でノードに接続。メタデータをネットワークから保護します",
  },
  {
    id: "onion",
    label: "オニオン",
    desc: ".onion サービス経由のみ。ノードの位置も隠蔽されます",
  },
  {
    id: "strict",
    label: "ストリクト",
    desc: "許可リストの .onion のみに接続。それ以外へのフォールバックは一切行いません",
  },
];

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
    <div style={{ borderBottom: "1px solid var(--border)", padding: "16px" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
        <span style={{ color: "var(--blue)", display: "inline-flex" }}>
          <Icon name={icon} size={20} />
        </span>
        <h2 style={{ fontSize: 17, fontWeight: 700, margin: 0 }}>{title}</h2>
      </div>
      {children}
    </div>
  );
}

export function SettingsScreen() {
  const [mode, setMode] = React.useState<TorMode>("relay");

  return (
    <div>
      <ScreenHeader title="設定" />

      <Section icon="shield" title="通信モード(§5)">
        {TOR_MODES.map((m) => (
          <label
            key={m.id}
            style={{
              display: "flex",
              gap: 12,
              padding: "10px 0",
              cursor: "pointer",
              alignItems: "flex-start",
            }}
          >
            <input
              type="radio"
              name="tormode"
              checked={mode === m.id}
              onChange={() => setMode(m.id)}
              style={{ marginTop: 4, accentColor: "var(--blue)" }}
            />
            <div>
              <div style={{ fontWeight: 700, fontSize: 15 }}>{m.label}</div>
              <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>{m.desc}</div>
            </div>
          </label>
        ))}
        <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 8 }}>
          モードを弱める変更は再起動後にのみ有効です(fail-closed 設計)
        </div>
      </Section>

      <Section icon="key" title="相互検証(§14)">
        <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 12 }}>
          相手と対面で 6 桁の検証コードを読み合わせ、中間者でないことを確認します。
        </div>
        <div
          style={{
            backgroundColor: "var(--surface)",
            borderRadius: "var(--radius-card)",
            padding: 16,
            textAlign: "center",
          }}
        >
          <div
            style={{
              fontSize: 31,
              fontWeight: 800,
              letterSpacing: 6,
              fontFamily: "monospace",
            }}
          >
            482 916
          </div>
          <div style={{ color: "var(--text-secondary)", fontSize: 12, marginTop: 4 }}>
            相手と同じコードが表示されていることを確認してください
          </div>
        </div>
      </Section>

      <Section icon="devices" title="端末リンク(§18)">
        <div style={{ color: "var(--text-secondary)", fontSize: 13, marginBottom: 12 }}>
          新しい端末を QR コードでリンクします。リンクされた端末は端末リストに署名されて追加されます。
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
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
              <div style={{ fontWeight: 700, fontSize: 15 }}>この端末(Windows)</div>
              <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>リンク日: 2026-11-01</div>
            </div>
            <span style={{ color: "var(--green)", fontSize: 13, fontWeight: 700 }}>現行</span>
          </div>
        </div>
      </Section>

      <Section icon="lock" title="セキュリティ">
        {[
          ["暗号", "Camellia-256/GCM + X25519/ML-KEM-1024 ハイブリッド"],
          ["署名", "Ed25519 + ML-DSA-65 ハイブリッド(AND モード)"],
          ["Vault", "Argon2id + 書き込みごとの独立鍵"],
          ["メッセージ", "KIKA v2 + Double Ratchet(前進 secrecy)"],
        ].map(([k, v]) => (
          <div key={k} style={{ display: "flex", gap: 12, padding: "6px 0", fontSize: 15 }}>
            <span style={{ color: "var(--text-secondary)", width: 100 }}>{k}</span>
            <span>{v}</span>
          </div>
        ))}
      </Section>
    </div>
  );
}
