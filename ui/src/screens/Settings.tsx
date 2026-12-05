import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon, type IconName } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import { getAccountId, getPublishStatus, getCommMode, getDiscoveredNodes, getNodeHosting, getNodes, listAccounts, lockApp, publishIdentity, setCommMode, setNodeHosting, setNodes, switchAccount, type AccountInfo, type NodeHostingInfo, IDLE_HOSTING, listBlocked, unblockAccount } from "../backend";
import { friendlyError } from "../format";

// kamelio 固有の設定: 通信モード(§5)・相互検証(§14)・端末リンク(§18)
type TorMode = "standard" | "relay" | "onion" | "strict";

const TOR_MODES: { id: TorMode; label: string; desc: string }[] = [
  {
    id: "standard",
    label: "スタンダード",
    desc: "ノードに直接接続します。.onion のノードには Tor で接続します。内容は常にエンドツーエンドで暗号化されます。",
  },
  {
    id: "relay",
    label: "リレー(推奨)",
    desc: "端末同士の直接通信を無効化し、すべてノード経由にします。.onion のノードには Tor で接続します。",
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

// ノード(オニオンサービス)の起動状況の表示文。
function hostingStatusText(h: NodeHostingInfo): string {
  if (h.onion_addr) {
    return h.status.persistent
      ? `公開中: ${h.onion_addr}`
      : `公開中: ${h.onion_addr}(保存先を使えないため、預かった暗号文はアプリを閉じると消えます)`;
  }
  switch (h.status.phase) {
    case "bootstrapping":
      return h.status.progress > 0
        ? `Tor に接続しています… ${h.status.progress}%`
        : "Tor に接続しています…";
    case "launching":
      return "オニオンサービスを公開しています…(Tor 網に行き渡るまで数分かかることがあります)";
    case "failed":
      return h.status.error === "launch"
        ? "ノードを公開できませんでした。10 分ごとに自動で再試行します"
        : "Tor に接続できませんでした。ネットワークを確認してください。10 分ごとに自動で再試行します";
    default:
      return "まもなく起動します…";
  }
}

export function SettingsScreen() {
  const setUnlocked = useUiStore((s) => s.setUnlocked);
  const resetSession = useUiStore((s) => s.resetSession);
  const showToast = useUiStore((s) => s.showToast);

  // ノード設定(実配線)。host:port または .onion アドレス。
  const [nodes, setNodesState] = React.useState<string[]>([]);
  // ピア交換で自動発見されたノード(読み取り専用)。
  const [discovered, setDiscovered] = React.useState<string[]>([]);
  // アカウント切り替え。
  const [accounts, setAccounts] = React.useState<AccountInfo[]>([]);
  const [switchTarget, setSwitchTarget] = React.useState<string | null>(null);
  const [switchPassword, setSwitchPassword] = React.useState("");
  const [switchBusy, setSwitchBusy] = React.useState(false);
  const [nodeInput, setNodeInput] = React.useState("");
  const [nodeBusy, setNodeBusy] = React.useState(false);
  const [displayName, setDisplayName] = React.useState("");
  const [publishBusy, setPublishBusy] = React.useState(false);

  const [commMode, setCommModeState] = React.useState<TorMode>("standard");

  // ノードホスティング(オニオンサービスとしての公開)。
  const [hosting, setHostingInfo] = React.useState<NodeHostingInfo>(IDLE_HOSTING);
  // 公開情報が期限切れで、自動では出し直せない(手動の再公開が必要)。
  const [needsRepublish, setNeedsRepublish] = React.useState(false);
  React.useEffect(() => {
    getPublishStatus()
      .then((s) => setNeedsRepublish(s.needs_manual_publish))
      .catch(() => {});
  }, []);
  const [hostingBusy, setHostingBusy] = React.useState(false);

  React.useEffect(() => {
    getNodes().then(setNodesState).catch(() => {});
    getDiscoveredNodes().then(setDiscovered).catch(() => {});
    getNodeHosting().then(setHostingInfo).catch(() => {});
    listAccounts().then(setAccounts).catch(() => {});
    getCommMode().then((m) => {
      if (m === "standard" || m === "relay" || m === "onion" || m === "strict") {
        setCommModeState(m);
      }
    }).catch(() => {});
    // 発見はバックグラウンドで進むため、定期的に再取得する。
    const t = setInterval(() => {
      getDiscoveredNodes().then(setDiscovered).catch(() => {});
      getNodeHosting().then(setHostingInfo).catch(() => {});
    }, 15000);
    return () => clearInterval(t);
  }, []);

  // ノードの起動中は進捗を見せるため、短い間隔で状態を取り直す。
  // オンにした直後は起動スレッドがまだ状態を更新していない(idle のまま)ことがあるので、
  // アドレスが出るまでは起動中として扱う。
  const hostingStarting =
    hosting.enabled &&
    !hosting.onion_addr &&
    (hosting.status.phase === "idle" ||
      hosting.status.phase === "bootstrapping" ||
      hosting.status.phase === "launching");
  React.useEffect(() => {
    if (!hostingStarting) return;
    const t = setInterval(() => {
      getNodeHosting().then(setHostingInfo).catch(() => {});
    }, 1500);
    return () => clearInterval(t);
  }, [hostingStarting]);

  const changeMode = async (m: TorMode) => {
    const prev = commMode;
    setCommModeState(m);
    try {
      await setCommMode(m);
      if (m === "onion" || m === "strict") {
        showToast("Tor への切り替え後は、初回接続に数十秒かかることがあります");
      }
    } catch (e) {
      setCommModeState(prev);
      showToast(friendlyError(e));
    }
  };

  const toggleHosting = async (next: boolean) => {
    setHostingBusy(true);
    try {
      await setNodeHosting(next);
      const info = await getNodeHosting();
      setHostingInfo(info);
      if (next) {
        showToast("ノードを起動しています。Tor の準備に数十秒かかることがあります");
      } else {
        showToast("ノードを停止しました");
      }
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setHostingBusy(false);
    }
  };

  const saveNodes = async (next: string[]) => {
    setNodeBusy(true);
    try {
      await setNodes(next);
      setNodesState(next);
      showToast("ノードを保存しました");
    } catch (e) {
      // 一部失敗でも保存はされている。内容を表示する。
      showToast(friendlyError(e));
      setNodesState(next);
    } finally {
      setNodeBusy(false);
    }
  };

  const addNode = () => {
    const v = nodeInput.trim();
    if (!v || nodes.includes(v) || nodes.length >= 8) return;
    setNodeInput("");
    void saveNodes([...nodes, v]);
  };

  const publish = async () => {
    if (!displayName.trim() || publishBusy) return;
    setPublishBusy(true);
    try {
      await publishIdentity(displayName.trim(), "");
      setNeedsRepublish(false);
      showToast("ノードに公開しました。アカウント ID を相手に伝えられます");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setPublishBusy(false);
    }
  };

  // アカウントの切り替え。成功するとアクティブな Vault が入れ替わるので、
  // すべての画面状態を正しく読み直すため再読み込みする。
  const doSwitch = async () => {
    if (!switchTarget || !switchPassword || switchBusy) return;
    setSwitchBusy(true);
    try {
      await switchAccount(switchTarget, switchPassword);
      window.location.reload();
    } catch {
      showToast("切り替えられませんでした。パスワードを確認してください");
      setSwitchBusy(false);
      setSwitchPassword("");
    }
  };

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

      <Section icon="profile" title="アカウント">
        <p style={muted}>
          この端末に追加されているアカウントです。切り替えにはパスワードが必要です。
        </p>
        {accounts.map((a) => (
          <div
            key={a.file}
            style={{
              backgroundColor: "var(--surface)",
              borderRadius: 12,
              padding: "8px 12px",
              marginBottom: 8,
              fontSize: 14,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <span style={{ fontFamily: "ui-monospace, Consolas, monospace", overflowWrap: "anywhere" }}>
                {a.active ? "● " : ""}
                {a.account ? `${a.account.slice(0, 12)}…` : "(パスワード確認前)"}
              </span>
              {!a.active && (
                <button
                  type="button"
                  aria-label="このアカウントに切り替え"
                  onClick={() => {
                    setSwitchTarget(switchTarget === a.file ? null : a.file);
                    setSwitchPassword("");
                  }}
                  style={{ background: "none", border: "none", color: "var(--blue)", cursor: "pointer", fontSize: 13, flexShrink: 0 }}
                >
                  切り替え
                </button>
              )}
            </div>
            {switchTarget === a.file && (
              <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                <input
                  className="text-input"
                  type="password"
                  aria-label="アカウントのパスワード"
                  placeholder="パスワード"
                  value={switchPassword}
                  onChange={(e) => setSwitchPassword(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void doSwitch()}
                  style={{ flex: 1, minWidth: 0 }}
                />
                <Button variant="secondary" disabled={switchBusy || !switchPassword} onClick={() => void doSwitch()}>
                  {switchBusy ? "確認中…" : "開く"}
                </Button>
              </div>
            )}
          </div>
        ))}
        <Button
          variant="secondary"
          onClick={() => useUiStore.getState().setAddingAccount(true)}
        >
          サブアカウントを追加
        </Button>
      </Section>

      <Section icon="devices" title="ノード">
        <p style={muted}>
          メッセージの預け入れ・受け取りに使うノードです(host:port または .onion)。
          接続できるノードが 1 つでもあれば、そこからピア交換で他のノードが自動的に見つかります。
        </p>
        {nodes.map((n) => (
          <div
            key={n}
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              backgroundColor: "var(--surface)",
              borderRadius: 12,
              padding: "8px 12px",
              marginBottom: 8,
              fontSize: 14,
              fontFamily: "ui-monospace, Consolas, monospace",
            }}
          >
            <span style={{ overflowWrap: "anywhere" }}>{n}</span>
            <button
              type="button"
              aria-label={`${n} を削除`}
              onClick={() => void saveNodes(nodes.filter((x) => x !== n))}
              style={{ background: "none", border: "none", color: "var(--red)", cursor: "pointer", fontSize: 13, flexShrink: 0 }}
            >
              削除
            </button>
          </div>
        ))}
        <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
          <input
            className="text-input"
            aria-label="ノードのアドレス"
            placeholder="例: node1.example.com:9000"
            value={nodeInput}
            onChange={(e) => setNodeInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && addNode()}
            style={{ flex: 1, minWidth: 0 }}
          />
          <Button variant="secondary" disabled={nodeBusy || !nodeInput.trim()} onClick={addNode}>
            追加
          </Button>
        </div>
        {discovered.length > 0 && (
          <div style={{ marginTop: 16 }}>
            <p style={{ ...muted, marginBottom: 8 }}>
              自動発見されたノード({discovered.length} 件)— 到達を確認済みで、配布と受け取りに自動で使われます
            </p>
            {discovered.map((n) => (
              <div
                key={n}
                style={{
                  backgroundColor: "var(--surface)",
                  borderRadius: 12,
                  padding: "6px 12px",
                  marginBottom: 6,
                  fontSize: 13,
                  fontFamily: "ui-monospace, Consolas, monospace",
                  color: "var(--text-secondary)",
                  overflowWrap: "anywhere",
                }}
              >
                {n}
              </div>
            ))}
          </div>
        )}
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>このアプリをノードにする</strong>
            <button
              role="switch"
              aria-checked={hosting.enabled}
              aria-label="ノードホスティングの切り替え"
              disabled={hostingBusy}
              onClick={() => toggleHosting(!hosting.enabled)}
              style={{
                width: 40,
                height: 22,
                borderRadius: 11,
                border: "none",
                cursor: hostingBusy ? "wait" : "pointer",
                backgroundColor: hosting.enabled ? "var(--accent)" : "var(--surface)",
                position: "relative",
                transition: "background-color 0.15s",
              }}
            >
              <span
                style={{
                  position: "absolute",
                  top: 3,
                  left: hosting.enabled ? 21 : 3,
                  width: 16,
                  height: 16,
                  borderRadius: 8,
                  backgroundColor: "#fff",
                  transition: "left 0.15s",
                }}
              />
            </button>
          </div>
          <p style={muted}>
            Tor オニオンサービスとして公開されるため、ポート開放は不要で、あなたの IP アドレスは
            公開されません。メッセージの保管と受け渡しを仲介するだけで、内容を読むことは
            できません(すべてエンドツーエンドで暗号化されています)。
            オフにするとすぐに停止します。預かっている暗号文はこの端末に保存され、期限(最長 30 日)が来るまでは、再びオンにしたときに受け渡しを再開します。
          </p>
          {hosting.enabled && (
            <div
              style={{
                backgroundColor: "var(--surface)",
                borderRadius: 12,
                padding: "8px 12px",
                fontSize: 13,
                fontFamily: "ui-monospace, Consolas, monospace",
                color: "var(--text-secondary)",
                overflowWrap: "anywhere",
              }}
            >
              {hostingStatusText(hosting)}
            </div>
          )}
        </div>
      </Section>

      <Section icon="profile" title="公開プロフィール">
        <p style={muted}>
          表示名を公開すると、あなたのアカウント ID を知る相手が、ノード経由であなたを
          見つけてメッセージを送れるようになります。配送先(メールボックス)も公開されます。
          公開した情報は、アプリを開いている間に自動で更新されます。
        </p>
        {needsRepublish && (
          <p role="alert" style={{ ...muted, color: "var(--red)" }}>
            以前に公開した情報の有効期限が切れています。このままでは相手から見つけてもらえず、
            メッセージも届きません。表示名を入力して、もう一度公開してください。
          </p>
        )}
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="text-input"
            aria-label="表示名"
            placeholder="表示名"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            style={{ flex: 1, minWidth: 0 }}
          />
          <Button
            variant="secondary"
            disabled={publishBusy || !displayName.trim() || nodes.length === 0}
            onClick={publish}
          >
            {publishBusy ? "公開中…" : "公開する"}
          </Button>
        </div>
        {nodes.length === 0 && (
          <p style={{ ...muted, marginTop: 8 }}>先にノードを追加してください</p>
        )}
      </Section>

      <Section icon="shield" title="通信モード">
        <div role="radiogroup" aria-label="通信モード">
          {TOR_MODES.map((m) => (
            <label
              key={m.id}
              style={{ display: "flex", gap: 12, padding: "10px 0", cursor: "pointer", alignItems: "flex-start" }}
            >
              <input
                type="radio"
                name="tormode"
                checked={commMode === m.id}
                onChange={() => void changeMode(m.id)}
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

      <BlockedSection />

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

/** ブロック中のアカウントの一覧と解除。 */
function BlockedSection() {
  const [blocked, setBlocked] = React.useState<string[]>([]);
  const showToast = useUiStore((s) => s.showToast);
  const reload = React.useCallback(() => {
    listBlocked().then(setBlocked).catch(() => {});
  }, []);
  React.useEffect(reload, [reload]);
  const unblock = async (hex: string) => {
    try {
      await unblockAccount(hex);
      showToast("ブロックを解除しました");
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <Section icon="shield" title="ブロック中のアカウント">
      {blocked.length === 0 ? (
        <p style={muted}>ブロックしているアカウントはありません。会話画面の「ブロック」から追加できます。</p>
      ) : (
        blocked.map((hex) => (
          <div key={hex} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "6px 0" }}>
            <code style={{ fontSize: 12, overflowWrap: "anywhere" }}>{`${hex.slice(0, 8)}…${hex.slice(-8)}`}</code>
            <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => void unblock(hex)}>
              解除
            </Button>
          </div>
        ))
      )}
    </Section>
  );
}
