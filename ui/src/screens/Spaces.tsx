import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { getAccountId, getMyProfile } from "../backend";
import { friendlyError, fullDateTime, reportQuiet } from "../format";
import {
  SPACE_MAX_LISTENERS,
  SPACE_MAX_SPEAKERS,
  createSpace,
  e2eeBrowserSupported,
  endSpace,
  generateRoomKeyHex,
  getSpaceConfig,
  isSpaceRuntime,
  readHostedSpaces,
  rememberHostedSpace,
  sealRoomKeyForAccount,
  type HostedSpaceRecord,
  type SpaceConfigResponse,
} from "../spaces";

export function SpacesScreen() {
  const navigate = useNavigate();
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const showToast = useUiStore((s) => s.showToast);
  const web = isSpaceRuntime();
  const supported = React.useMemo(() => e2eeBrowserSupported(), []);
  const [config, setConfig] = React.useState<SpaceConfigResponse | null>(null);
  const [configError, setConfigError] = React.useState("");
  const [hosted, setHosted] = React.useState<HostedSpaceRecord[]>(() => readHostedSpaces());
  const [title, setTitle] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  const [formError, setFormError] = React.useState("");

  React.useEffect(() => {
    if (!web) return;
    void refreshMe();
    let alive = true;
    getSpaceConfig()
      .then((c) => {
        if (alive) setConfig(c);
      })
      .catch((e) => {
        if (alive) setConfigError(friendlyError(e, "音声スペースの対応状況を確認できませんでした"));
        reportQuiet("getSpaceConfig", e, "debug");
      });
    return () => {
      alive = false;
    };
  }, [web, refreshMe]);

  // アカウント切り替え後も sessionStorage には前のアカウントの記録が残るため、
  // 現在のアカウントがホストのルームだけを表示する(他会員の hostKey は使えない)。
  const myAccount = me?.account ?? "";
  const myHosted = myAccount ? hosted.filter((r) => r.hostAccount === myAccount) : [];

  const create = async () => {
    const t = title.trim();
    if (!t) {
      setFormError("スペースのタイトルを入力してください");
      return;
    }
    setFormError("");
    setCreating(true);
    let created: Awaited<ReturnType<typeof createSpace>> | null = null;
    try {
      const account = (await getAccountId()) || me?.account || "";
      const profile = await getMyProfile().catch(() => null);
      const name = (profile?.name || me?.name || "").trim();
      if (!account || !name) {
        setFormError("先にプロフィールの表示名を設定してください");
        return;
      }
      created = await createSpace(t, account, name);
      // ルーム鍵はブラウザで生成し、自分の端末宛てにもラップして(暗号文だけ)保存する。
      // 平文の鍵は Vault にも sessionStorage にも書かない。
      const keyHex = generateRoomKeyHex();
      let selfEnvelopes;
      try {
        selfEnvelopes = await sealRoomKeyForAccount(created.roomId, created.epoch, keyHex, account);
      } catch (e) {
        await endSpace(created.roomId, created.hostKey).catch((err) => reportQuiet("endSpace cleanup", err, "debug"));
        created = null;
        throw e;
      }
      const record: HostedSpaceRecord = {
        roomId: created.roomId,
        hostKey: created.hostKey,
        title: created.room.title,
        hostAccount: account,
        hostName: name,
        epoch: created.epoch,
        createdAt: created.room.createdAt,
        wsUrl: created.wsUrl,
        selfEnvelopes,
      };
      rememberHostedSpace(record);
      created = null;
      setHosted(readHostedSpaces());
      setTitle("");
      navigate(`/spaces/${record.roomId}`);
    } catch (e) {
      if (created) {
        await endSpace(created.roomId, created.hostKey).catch(() => undefined);
      }
      const msg = friendlyError(
        e,
        "スペースを作成できませんでした。プロフィールの公開と接続状況を確認してください",
      );
      setFormError(msg);
      showToast(msg);
    } finally {
      setCreating(false);
    }
  };

  if (!web) {
    return (
      <div>
        <ScreenHeader title="音声スペース" />
        <div style={{ padding: 24, color: "var(--text-secondary)", lineHeight: 1.7 }}>
          <p style={{ marginTop: 0 }}>
            音声スペースは <strong style={{ color: "var(--text-primary)" }}>Web 版限定</strong> の機能です。
            Chrome / Edge などのデスクトップまたは Android のブラウザから kamelio.top を開いてください。
          </p>
          <p>
            話者は最大 {SPACE_MAX_SPEAKERS} 人(ホスト含む)、リスナーは最大 {SPACE_MAX_LISTENERS} 人。
            参加URLからリスナーとして参加でき、話者は招待リンクまたは挙手の承認で参加します。音声とチャットは端末間で暗号化されます。
          </p>
        </div>
      </div>
    );
  }

  const enabled = config?.enabled === true;
  const canCreate = enabled && supported && !creating && !configError;

  return (
    <div>
      <ScreenHeader title="音声スペース" subtitle="URLで参加できる E2EE の音声ルーム(Web版)" />
      <div style={{ padding: "16px 16px 48px", display: "flex", flexDirection: "column", gap: 16 }}>
        <section
          style={{
            borderRadius: "var(--radius-card)",
            border: "1px solid var(--border)",
            padding: 16,
            background: "linear-gradient(135deg, rgba(29,155,240,0.14), rgba(120,86,255,0.08))",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 800, fontSize: 16 }}>
            <Icon name="shield" size={20} />
            <span>音声は端末間で暗号化(E2EE)</span>
          </div>
          <p style={{ margin: "8px 0 0", color: "var(--text-secondary)", fontSize: 14, lineHeight: 1.7 }}>
            ルーム鍵はホストのブラウザで作り、招待された相手の端末鍵または共有 URL のリンク鍵へ包んで渡します。
            中継サーバー(SFU)は暗号化された音声・チャットを転送するだけで、復号・ミックス・録音をしません。
            挙手して話す・スペース内チャット・リアクションに対応しています。録音・文字起こし・バックグラウンド再生には未対応です。
          </p>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12, fontSize: 12 }}>
            <Pill>話者 最大 {SPACE_MAX_SPEAKERS} 人(ホスト含む)</Pill>
            <Pill>リスナー 最大 {SPACE_MAX_LISTENERS} 人</Pill>
            <Pill>共有 URL でリスナー参加</Pill>
            <Pill>招待リンクでスピーカー招待</Pill>
            <Pill>スペース内チャット・リアクション</Pill>
            <Pill>録音なし</Pill>
          </div>
        </section>

        {!supported && (
          <div style={noticeBox("var(--yellow)")}>
            このブラウザは Insertable Streams E2EE に対応していないか、必要な WebRTC / WebCrypto
            機能が使えません。Chrome または Edge の最新版でお試しください。
          </div>
        )}
        {configError && <div style={noticeBox("var(--red)")}>{configError}</div>}
        {config && !config.enabled && (
          <div style={noticeBox("var(--yellow)")}>
            接続中のノードでは音声スペースが有効になっていません(ノード設定に
            <code> --space-ws-url / --space-api-key / --space-api-secret </code>
            が必要です)。
          </div>
        )}

        <section className="card" style={{ padding: 16 }}>
          <h2 style={{ margin: "0 0 10px", fontSize: 17 }}>新規スペースを開始</h2>
          <label htmlFor="space-title" style={{ display: "block", fontSize: 13, color: "var(--text-secondary)", marginBottom: 6 }}>
            タイトル
          </label>
          <input
            id="space-title"
            value={title}
            maxLength={80}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="例: 今夜の雑談スペース"
            disabled={creating}
            style={inputStyle}
          />
          <div style={{ display: "flex", alignItems: "center", gap: 12, marginTop: 12, flexWrap: "wrap" }}>
            <Button onClick={() => void create()} disabled={!canCreate}>
              {creating ? "準備中…" : "スペースを開始"}
            </Button>
            <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              ホストとして発言でき、招待リンクの発行・退出させることができます。
            </span>
          </div>
          {formError && (
            <div role="alert" style={{ marginTop: 10, color: "var(--red)", fontSize: 13, lineHeight: 1.6 }}>
              {formError}
            </div>
          )}
        </section>

        <section>
          <h2 style={{ fontSize: 16, margin: "0 0 8px" }}>このタブでホスト中のスペース</h2>
          {myHosted.length === 0 ? (
            <p style={{ color: "var(--text-secondary)", fontSize: 14, margin: 0 }}>
              ホスト中のスペースはありません。ホスト権限はこのタブを閉じると破棄されます(同じタブ内の再読み込みでは復元できます)。
            </p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {myHosted.map((r) => (
                <div
                  key={r.roomId}
                  className="card"
                  style={{ padding: "12px 14px", display: "flex", alignItems: "center", gap: 12 }}
                >
                  <div
                    aria-hidden
                    style={{
                      width: 40,
                      height: 40,
                      borderRadius: "var(--radius-pill)",
                      background: "var(--blue-soft)",
                      color: "var(--blue)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      flexShrink: 0,
                    }}
                  >
                    <Icon name="space" size={22} />
                  </div>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="truncate" style={{ fontWeight: 700 }}>
                      {r.title}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      ホスト: {r.hostName} ・ {fullDateTime(r.createdAt)}
                    </div>
                  </div>
                  <Button variant="secondary" size="sm" onClick={() => navigate(`/spaces/${r.roomId}`)}>
                    管理・参加
                  </Button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section style={{ fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.8 }}>
          <h2 style={{ fontSize: 15, color: "var(--text-primary)", margin: "0 0 6px" }}>使い方</h2>
          <ol style={{ margin: 0, paddingLeft: 20 }}>
            <li>スペースを開始すると、まずホストがルームに入室し、「参加URL」が自動で発行されます。</li>
            <li>参加URLを共有すると、URLを知っている人はサインイン後にリスナーとして参加できます。</li>
            <li>話者として招きたい相手には「招待を発行」でアカウント指定の招待リンクを送れます。</li>
            <li>リスナーは「挙手して話す」→ ホストの承認でスピーカーになれます(最大 5 人・ホスト含む)。</li>
            <li>退出させるとルーム鍵を新しい世代へ更新し、そのアカウントでは以降の音声・チャットを復号できなくなります。ただし退出はアカウント単位の拒否なので、参加URLを知っている相手は別のアカウントで再び参加できます。完全に入れないようにするには、退出のあと参加URLの作り直しも行ってください。</li>
          </ol>
        </section>
      </div>
    </div>
  );
}

function Pill({ children }: { children: React.ReactNode }) {
  return (
    <span
      style={{
        padding: "3px 9px",
        borderRadius: "var(--radius-pill)",
        backgroundColor: "rgba(255,255,255,0.06)",
        border: "1px solid var(--border)",
        color: "var(--text-primary)",
      }}
    >
      {children}
    </span>
  );
}

function noticeBox(color: string): React.CSSProperties {
  return {
    border: `1px solid ${color}`,
    borderRadius: "var(--radius-card)",
    padding: "10px 12px",
    fontSize: 13,
    lineHeight: 1.7,
    color: "var(--text-primary)",
    backgroundColor: "var(--surface)",
  };
}

const inputStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "10px 12px",
  borderRadius: "var(--radius-input)",
  border: "1px solid var(--border)",
  backgroundColor: "var(--black)",
  color: "var(--text-primary)",
  fontSize: 15,
  outline: "none",
};
