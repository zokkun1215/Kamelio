import React from "react";
import { ScreenHeader } from "../components/ScreenHeader";
import { Icon, type IconName } from "../components/Icon";
import { Button } from "../components/Button";
import { useUiStore } from "../store";
import { useNavigate } from "react-router-dom";
import { getMutes, muteAccount, setMutedWords,
  exportRecoveryPhrase,
  getCommMode,
  getListPublicly,
  setListPublicly,
  getDiscoveredNodes,
  getNodeHosting,
  getNodes,
  getPublishStatus,
  IDLE_HOSTING,
  canSavePhraseFile,
  downloadText,
  recoveryPhraseFileBody,
  runtime,
  linkAcceptCancel,
  linkAcceptConfirm,
  linkAcceptPoll,
  linkAcceptStart,
  listAccounts,
  listBlocked,
  listContacts,
  listDevices,
  lockApp,
  publishIdentity,
  revealRecoveryPhrase,
  revokeDevice,
  setCommMode,
  setContactVerified,
  setNodeHosting,
  setNodes,
  switchAccount,
  unblockAccount,
  verificationCode,
  type AccountInfo,
  type ContactInfo,
  type DevicesView,
  type LinkStatus,
  type NodeHostingInfo,
} from "../backend";
import { friendlyError, logFailure, shortDate } from "../format";
import { Avatar } from "../components/Avatar";
import { VerifyDialog } from "./Conversation";
import { clearMediaCache } from "../components/Media";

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
  const [publishBusy, setPublishBusy] = React.useState(false);
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const navigate = useNavigate();

  const [commMode, setCommModeState] = React.useState<TorMode>("standard");

  // ノードホスティング(オニオンサービスとしての公開)。
  const [hosting, setHostingInfo] = React.useState<NodeHostingInfo>(IDLE_HOSTING);
  // 公開情報が期限切れで、自動では出し直せない(手動の再公開が必要)。
  const [needsRepublish, setNeedsRepublish] = React.useState(false);
  React.useEffect(() => {
    getPublishStatus()
      .then((s) => setNeedsRepublish(s.needs_manual_publish))
      .catch(logFailure("getPublishStatus"));
  }, []);
  const [hostingBusy, setHostingBusy] = React.useState(false);
  // 自分の投稿を「みんなの投稿」に載せるか(既定でオン)。
  const [listPublicly, setListPubliclyState] = React.useState(true);
  React.useEffect(() => {
    getListPublicly().then(setListPubliclyState).catch(logFailure("getListPublicly"));
  }, []);
  const toggleListPublicly = async (next: boolean) => {
    setListPubliclyState(next);
    try {
      await setListPublicly(next);
      showToast(next ? "これからの投稿を「みんな」に載せます" : "これからの投稿は「みんな」に載せません");
    } catch (e) {
      setListPubliclyState(!next);
      showToast(friendlyError(e));
    }
  };

  React.useEffect(() => {
    getNodes().then(setNodesState).catch(logFailure("getNodes"));
    getDiscoveredNodes().then(setDiscovered).catch(logFailure("getDiscoveredNodes"));
    getNodeHosting().then(setHostingInfo).catch(logFailure("getNodeHosting"));
    listAccounts().then(setAccounts).catch(logFailure("listAccounts"));
    getCommMode().then((m) => {
      if (m === "standard" || m === "relay" || m === "onion" || m === "strict") {
        setCommModeState(m);
      }
    }).catch(logFailure("getCommMode"));
    // 発見はバックグラウンドで進むため、定期的に再取得する。
    const t = setInterval(() => {
      getDiscoveredNodes().then(setDiscovered).catch(logFailure("getDiscoveredNodes"));
      getNodeHosting().then(setHostingInfo).catch(logFailure("getNodeHosting"));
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
      getNodeHosting().then(setHostingInfo).catch(logFailure("getNodeHosting"));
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

  // 期限切れなどで公開し直すとき(保存済みの表示名・自己紹介・アイコンで出し直す)。
  const publish = async () => {
    if (!me?.name || publishBusy) return;
    setPublishBusy(true);
    try {
      await publishIdentity(me.name, me.bio);
      setNeedsRepublish(false);
      void refreshMe();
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
    } catch (e) {
      showToast(friendlyError(e, "切り替えられませんでした。パスワードを確認してください"));
      setSwitchBusy(false);
      setSwitchPassword("");
    }
  };

  const lockNow = async () => {
    try {
      await lockApp();
      // 復号済みのメッセージ・画像・下書きなどの画面状態もロック時に破棄する。
      clearMediaCache();
      resetSession();
      setUnlocked(false);
    } catch (e) {
      showToast(friendlyError(e, "ロックできませんでした"));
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
        {hosting.supported === false ? (
          <p style={{ ...muted, marginTop: 20 }}>
            ブラウザ版はノードになれません(Tor のオニオンサービスを動かせないため)。ノードを提供するには
            デスクトップ版か Android 版を使ってください。
          </p>
        ) : (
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
        )}
      </Section>

      <Section icon="profile" title="公開プロフィール">
        <p style={muted}>
          表示名・自己紹介・アイコンを公開すると、あなたのアカウント ID を知る相手が、ノード経由であなたを
          見つけてメッセージを送れるようになります。配送先(メールボックス)も公開されます。
          公開した情報は、アプリを開いている間に自動で更新されます。
        </p>
        {needsRepublish && (
          <p role="alert" style={{ ...muted, color: "var(--red)" }}>
            以前に公開した情報の有効期限が切れています。このままでは相手から見つけてもらえず、
            メッセージも届きません。もう一度公開してください。
          </p>
        )}
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 12 }}>
          <Avatar name={me?.name || "?"} seed={me?.account} avatarRef={me?.avatar} size={48} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="truncate" style={{ fontWeight: 700 }}>{me?.name || "(まだ公開していません)"}</div>
            {me?.bio && <div className="truncate" style={{ color: "var(--text-secondary)", fontSize: 13 }}>{me.bio}</div>}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Button variant="secondary" onClick={() => navigate("/profile?edit=1")}>
            プロフィールを編集
          </Button>
          {needsRepublish && me?.name && (
            <Button variant="secondary" disabled={publishBusy} onClick={() => void publish()}>
              {publishBusy ? "公開中…" : "もう一度公開する"}
            </Button>
          )}
        </div>
        {nodes.length === 0 && (
          <p style={{ ...muted, marginTop: 8 }}>公式ノードに公開されます。自分のノードを使う場合は上で追加してください。</p>
        )}
        <div style={{ marginTop: 20, borderTop: "1px solid var(--border)", paddingTop: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
            <strong style={{ fontSize: 14 }}>投稿を「みんな」に載せる</strong>
            <button
              role="switch"
              aria-checked={listPublicly}
              aria-label="投稿を「みんな」に載せるかの切り替え"
              onClick={() => void toggleListPublicly(!listPublicly)}
              style={{
                width: 40,
                height: 22,
                borderRadius: 11,
                border: "none",
                cursor: "pointer",
                backgroundColor: listPublicly ? "var(--accent)" : "var(--surface)",
                position: "relative",
                flexShrink: 0,
                transition: "background-color 0.15s",
              }}
            >
              <span
                style={{
                  position: "absolute",
                  top: 3,
                  left: listPublicly ? 21 : 3,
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
            オンにすると、これからの投稿と返信が、ホームの「みんな」のタブで、あなたをフォローしていない人にも
            表示されます(いいね・リポストは載りません)。切り替えはこれからの投稿にだけ効き、すでに載った
            投稿は期限(30 日)まで残ります。オフにしても、アカウント ID を知っている人は投稿を読めます。
          </p>
        </div>
      </Section>

      <Section icon="shield" title="通信モード">
        <div role="radiogroup" aria-label="通信モード">
          {runtime() === "web" && (
            <p style={muted}>
              ブラウザ版は Tor に接続できないため、.onion のノードは使えず、オニオン・ストリクトは選べません。
              IP アドレスを隠したいときはデスクトップ版か Android 版を使ってください。
            </p>
          )}
          {TOR_MODES.map((m) => {
            const unavailable = runtime() === "web" && (m.id === "onion" || m.id === "strict");
            return (
              <label
                key={m.id}
                style={{
                  display: "flex",
                  gap: 12,
                  padding: "10px 0",
                  cursor: unavailable ? "not-allowed" : "pointer",
                  alignItems: "flex-start",
                  opacity: unavailable ? 0.5 : 1,
                }}
              >
                <input
                  type="radio"
                  name="tormode"
                  checked={commMode === m.id}
                  disabled={unavailable}
                  onChange={() => void changeMode(m.id)}
                  style={{ marginTop: 3, accentColor: "var(--blue)", flexShrink: 0 }}
                />
                <div>
                  <div style={{ fontWeight: 700, fontSize: 15 }}>{m.label}</div>
                  <div style={{ color: "var(--text-secondary)", fontSize: 13, lineHeight: "18px" }}>{m.desc}</div>
                </div>
              </label>
            );
          })}
        </div>
      </Section>

      <VerificationSection />

      <DevicesSection />

      <RecoverySection />

      <MuteSection />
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

/** ミュート(語句・アカウント)。手元だけの設定で、相手には知られない。 */
function MuteSection() {
  const showToast = useUiStore((s) => s.showToast);
  const bumpFeed = useUiStore((s) => s.bumpFeed);
  const [words, setWords] = React.useState<string[]>([]);
  const [accounts, setAccounts] = React.useState<{ account: string; name: string }[]>([]);
  const [draft, setDraft] = React.useState("");
  const reload = React.useCallback(() => {
    getMutes()
      .then((m) => {
        setWords(m.words);
        setAccounts(m.accounts);
      })
      .catch(logFailure("getMutes"));
  }, []);
  React.useEffect(reload, [reload]);
  const saveWords = async (next: string[]) => {
    try {
      await setMutedWords(next);
      setWords(next);
      bumpFeed();
      return true;
    } catch (e) {
      showToast(friendlyError(e));
      return false;
    }
  };
  const add = async () => {
    const w = draft.trim();
    if (!w) return;
    if (words.some((x) => x.toLowerCase() === w.toLowerCase())) {
      setDraft("");
      return;
    }
    // 保存できなかった(長すぎる・件数の上限)ときは、入力を残して直せるようにする。
    if (await saveWords([...words, w])) setDraft("");
  };
  const unmute = async (account: string) => {
    try {
      await muteAccount(account, false);
      showToast("ミュートを解除しました");
      bumpFeed();
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <Section icon="mute" title="ミュート">
      <p style={muted}>
        ミュートした語句を含む投稿と、ミュートしたアカウントの投稿・通知を表示しません。この端末だけの設定で、
        相手やノードには知られません。
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
        style={{ display: "flex", gap: 8, marginBottom: 8 }}
      >
        <input
          className="text-input"
          aria-label="ミュートする語句"
          placeholder="ミュートする語句(#タグも可)"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
        />
        <Button variant="secondary" type="submit" disabled={!draft.trim()} style={{ flexShrink: 0 }}>
          追加
        </Button>
      </form>
      {words.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 12 }}>
          {words.map((w) => (
            <span key={w} style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "4px 6px 4px 12px", borderRadius: 999, backgroundColor: "var(--surface)", fontSize: 14 }}>
              {w}
              <button
                type="button"
                aria-label={`「${w}」のミュートを解除`}
                onClick={() => void saveWords(words.filter((x) => x !== w))}
                style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer", display: "flex", padding: 2 }}
              >
                <Icon name="close" size={14} />
              </button>
            </span>
          ))}
        </div>
      )}
      {accounts.length === 0 ? (
        <p style={{ ...muted, margin: 0 }}>ミュート中のアカウントはありません。投稿の「…」やユーザーページから追加できます。</p>
      ) : (
        accounts.map((a) => (
          <div key={a.account} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "6px 0" }}>
            <span className="truncate" style={{ fontWeight: 700 }}>{a.name}</span>
            <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => void unmute(a.account)}>
              解除
            </Button>
          </div>
        ))
      )}
    </Section>
  );
}

/** ブロック中のアカウントの一覧と解除。 */
function BlockedSection() {
  const [blocked, setBlocked] = React.useState<string[]>([]);
  const showToast = useUiStore((s) => s.showToast);
  const reload = React.useCallback(() => {
    listBlocked().then(setBlocked).catch(logFailure("listBlocked"));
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

/** 相互検証(§14): 連絡先を選んでコードを表示し、照合結果を記録する。 */
function VerificationSection() {
  const showToast = useUiStore((s) => s.showToast);
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [target, setTarget] = React.useState("");
  const [codes, setCodes] = React.useState<string[] | null>(null);
  const reload = React.useCallback(() => {
    listContacts().then(setContacts).catch(logFailure("listContacts"));
  }, []);
  React.useEffect(reload, [reload]);
  const contact = contacts.find((c) => c.account === target);
  const show = async () => {
    if (!target) return;
    try {
      setCodes(await verificationCode(target));
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  const mark = async (v: boolean) => {
    try {
      await setContactVerified(target, v);
      showToast(v ? "相互検証済みとして記録しました" : "検証済みの記録を取り消しました");
      setCodes(null);
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    }
  };
  return (
    <Section icon="key" title="相互検証">
      <p style={muted}>
        {"相手と会うか通話しながら、検証コードを読み上げて照合します。" +
          "すべて一致すれば、間に第三者が入っていない(なりすましや中間者攻撃がない)ことを確認できます。" +
          "検証済みの相手には青いチェックが付き、相手の鍵が変わると自動で外れます。"}
      </p>
      {contacts.length === 0 ? (
        <p style={muted}>連絡先がまだありません。</p>
      ) : (
        <div style={{ display: "flex", gap: 8 }}>
          <select aria-label="検証する連絡先" className="text-input" value={target} onChange={(e) => setTarget(e.target.value)} style={{ flex: 1, minWidth: 0, fontSize: 15, padding: 8 }}>
            <option value="">連絡先を選ぶ…</option>
            {contacts.map((c) => (
              <option key={c.account} value={c.account}>
                {c.name}
                {c.verified ? "(検証済み)" : ""}
              </option>
            ))}
          </select>
          <Button variant="secondary" disabled={!target} onClick={() => void show()}>
            コードを表示
          </Button>
        </div>
      )}
      {codes && <VerifyDialog codes={codes} verified={!!contact?.verified} onClose={() => setCodes(null)} onMark={(v) => void mark(v)} />}
    </Section>
  );
}

/** 複数端末(§18): 端末の一覧・解除・新しい端末のリンク。 */
function DevicesSection() {
  const showToast = useUiStore((s) => s.showToast);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const [view, setView] = React.useState<DevicesView | null>(null);
  const [confirmRevoke, setConfirmRevoke] = React.useState<string | null>(null);
  const [linking, setLinking] = React.useState(false);
  const [code, setCode] = React.useState("");
  const [status, setStatus] = React.useState<LinkStatus | null>(null);
  const [busy, setBusy] = React.useState(false);

  const reload = React.useCallback(() => {
    listDevices().then(setView).catch(logFailure("listDevices"));
  }, []);
  React.useEffect(reload, [reload]);

  // リンクの進行を数秒ごとに確かめる(新しい端末の情報が届くとコードが出る)。
  React.useEffect(() => {
    if (!status || status.phase !== "waiting") return;
    const t = setInterval(() => {
      linkAcceptPoll()
        .then(setStatus)
        .catch((e) => showToast(friendlyError(e)));
    }, 3000);
    return () => clearInterval(t);
  }, [status, showToast]);

  const start = async () => {
    setBusy(true);
    try {
      await linkAcceptStart(code.trim());
      setStatus(await linkAcceptPoll());
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    setBusy(true);
    try {
      await linkAcceptConfirm();
      showToast("新しい端末をリンクしました。端末リストを公開し直しています");
      cancel(false);
      reload();
      void refreshMe();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const cancel = (notify = true) => {
    if (notify) void linkAcceptCancel().catch(logFailure("linkAcceptCancel"));
    setLinking(false);
    setStatus(null);
    setCode("");
  };

  const revoke = async (device: string) => {
    setBusy(true);
    try {
      await revokeDevice(device);
      showToast("端末のリンクを解除しました");
      setConfirmRevoke(null);
      reload();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section icon="devices" title="リンク済みの端末">
      <p style={muted}>
        同じアカウントを最大 5 台の端末で使えます。リンクした端末はルート鍵で署名された端末リストに載り、
        相手からのメッセージは全端末に届きます。あなたが送ったメッセージも他の端末に写しが届きます。
      </p>
      {view?.revoked && (
        <p role="alert" style={{ ...muted, color: "var(--red)" }}>
          この端末は、同じアカウントの別の端末から解除されました。投稿・送信・公開はできません。
        </p>
      )}
      {(view?.devices ?? []).map((d) => (
        <div key={d.device} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, backgroundColor: "var(--surface)", borderRadius: 12, padding: "8px 12px", marginBottom: 8 }}>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 700, fontSize: 15 }}>{d.this ? "この端末" : "リンク済みの端末"}</div>
            <div style={{ color: "var(--text-secondary)", fontSize: 12, fontFamily: "ui-monospace, Consolas, monospace" }}>
              {d.device.slice(0, 16)}
              {d.added > 0 ? ` · ${shortDate(d.added)}から` : ""}
            </div>
          </div>
          {d.this ? (
            <span style={{ color: "var(--green)", fontSize: 13, fontWeight: 700 }}>使用中</span>
          ) : confirmRevoke === d.device ? (
            <span style={{ display: "flex", gap: 8, fontSize: 13 }}>
              <button type="button" onClick={() => setConfirmRevoke(null)} style={{ background: "none", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                やめる
              </button>
              <button type="button" disabled={busy} onClick={() => void revoke(d.device)} style={{ background: "none", border: "none", color: "var(--red)", fontWeight: 700, cursor: "pointer" }}>
                解除する
              </button>
            </span>
          ) : (
            <button type="button" onClick={() => setConfirmRevoke(d.device)} style={{ background: "none", border: "none", color: "var(--red)", fontSize: 13, cursor: "pointer" }}>
              解除
            </button>
          )}
        </div>
      ))}
      {confirmRevoke && (
        <p style={{ ...muted, fontSize: 12 }}>
          解除した端末は端末リストから外れ、新しいメッセージは届かなくなります。ただし、リンクした端末はルート鍵を
          持っているため、紛失・盗難の場合はアカウントを作り直すことをおすすめします。
        </p>
      )}
      {!linking ? (
        <Button variant="secondary" disabled={!!view?.revoked} onClick={() => setLinking(true)}>
          新しい端末をリンク
        </Button>
      ) : (
        <div style={{ backgroundColor: "var(--surface)", borderRadius: 12, padding: 12 }}>
          {!status && (
            <>
              <p style={{ ...muted, marginBottom: 8 }}>
                新しい端末で kamelio を開き、「既存の端末とリンク」を選ぶとリンクコードが表示されます。そのコードをここに入力してください。
              </p>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="text-input"
                  aria-label="リンクコード"
                  placeholder="kamelio://link?n=…&k=…"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  style={{ flex: 1, minWidth: 0, fontSize: 13, fontFamily: "ui-monospace, Consolas, monospace", padding: 8 }}
                />
                <Button variant="secondary" disabled={busy || !code.trim().startsWith("kamelio://link?")} onClick={() => void start()}>
                  {busy ? "接続中…" : "次へ"}
                </Button>
              </div>
            </>
          )}
          {status?.phase === "waiting" && <p style={muted}>新しい端末からの応答を待っています…(新しい端末の画面を開いたままにしてください)</p>}
          {status?.phase === "verify" && (
            <>
              <p style={{ ...muted, marginBottom: 8 }}>
                新しい端末に表示されている検証コードと、下のコードが 12 組すべて一致することを確かめてください。
                一致しない場合は、第三者が割り込んでいます。リンクせずに中止してください。
              </p>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: "8px 12px", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 18, fontWeight: 700, textAlign: "center", margin: "8px 0 12px" }}>
                {status.code.map((g, i) => (
                  <span key={i}>{g}</span>
                ))}
              </div>
              <p style={{ ...muted, fontSize: 12 }}>
                一致を確かめてリンクすると、新しい端末にアカウントの鍵(リカバリーフレーズと同じもの)・連絡先・最近のメッセージが
                暗号化されて送られます。
              </p>
              <div style={{ display: "flex", gap: 8 }}>
                <Button disabled={busy} onClick={() => void confirm()}>
                  {busy ? "送信中…" : "すべて一致した — リンクする"}
                </Button>
              </div>
            </>
          )}
          {status?.phase === "expired" && <p style={{ ...muted, color: "var(--red)" }}>時間切れになりました。最初からやり直してください。</p>}
          <Button variant="secondary" style={{ marginTop: 8, height: 32, fontSize: 13 }} onClick={() => cancel()}>
            中止
          </Button>
        </div>
      )}
    </Section>
  );
}

/** リカバリーフレーズの再表示・保存(パスワードの再入力が必要)。 */
function RecoverySection() {
  const showToast = useUiStore((s) => s.showToast);
  const [password, setPassword] = React.useState("");
  const [phrase, setPhrase] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  const reveal = async () => {
    if (!password || busy) return;
    setBusy(true);
    try {
      setPhrase(await revealRecoveryPhrase(password));
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (!password || busy) return;
    setBusy(true);
    try {
      if (runtime() === "desktop") {
        const { save: saveDialog } = await import("@tauri-apps/plugin-dialog");
        const path = await saveDialog({
          defaultPath: "kamelio-recovery-phrase.txt",
          filters: [{ name: "テキスト", extensions: ["txt"] }],
        });
        if (!path) return;
        await exportRecoveryPhrase(path, password);
      } else if (phrase) {
        // ブラウザ版: 表示中のフレーズ(パスワード確認済み)をダウンロードする。
        downloadText("kamelio-recovery-phrase.txt", recoveryPhraseFileBody(phrase));
      }
      showToast("保存しました。安全な場所に移してください");
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const hide = () => {
    setPhrase(null);
    setPassword("");
  };

  return (
    <Section icon="key" title="リカバリーフレーズ">
      <p style={muted}>
        アカウントを復元できる 24 語です。表示・保存にはパスワードの再入力が必要です。周りに人がいないことを確かめてください。
      </p>
      {phrase ? (
        <>
          <ol style={{ backgroundColor: "var(--surface)", borderRadius: 12, padding: 12, display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: "6px 12px", fontSize: 14, fontFamily: "ui-monospace, Consolas, monospace", margin: "0 0 12px", listStyle: "none" }}>
            {phrase.split(/\s+/).map((w, i) => (
              <li key={i} style={{ whiteSpace: "nowrap" }}>
                <span style={{ color: "var(--text-secondary)", display: "inline-block", minWidth: "2.2em" }}>{i + 1}.</span>
                {w}
              </li>
            ))}
          </ol>
          <div style={{ display: "flex", gap: 8 }}>
            {canSavePhraseFile() && (
              <Button variant="secondary" disabled={busy} onClick={() => void save()}>
                テキストファイルに保存
              </Button>
            )}
            <Button variant="secondary" onClick={hide}>
              隠す
            </Button>
          </div>
        </>
      ) : (
        <div style={{ display: "flex", gap: 8 }}>
          <input
            className="text-input"
            type="password"
            aria-label="パスワード"
            placeholder="パスワード"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void reveal()}
            style={{ flex: 1, minWidth: 0, fontSize: 15, padding: 10 }}
          />
          <Button variant="secondary" disabled={busy || !password} onClick={() => void reveal()}>
            表示
          </Button>
          <Button variant="secondary" disabled={busy || !password} onClick={() => void save()}>
            保存
          </Button>
        </div>
      )}
    </Section>
  );
}
