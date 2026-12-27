import React from "react";
import { useNavigate } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { useUiStore } from "../store";
import { getAccountId, getMyProfile, runtime } from "../backend";
import { friendlyError, fullDateTime, reportQuiet } from "../format";
import {
  SPACE_MAX_LISTENERS,
  SPACE_MAX_SPEAKERS,
  createSpace,
  e2eeBrowserSupported,
  endSpace,
  generateRoomKeyHex,
  getSpaceConfig,
  getSpaceJoinRequestStatus,
  isSpaceRuntime,
  listPublicSpaces,
  readHostedSpaces,
  rememberHostedSpace,
  requestSpaceJoin,
  sealRoomKeyForAccount,
  shortAccount,
  type HostedSpaceRecord,
  type PublicSpaceInfo,
  type SpaceConfigResponse,
} from "../spaces";

export function SpacesScreen() {
  const navigate = useNavigate();
  const me = useUiStore((s) => s.me);
  const refreshMe = useUiStore((s) => s.refreshMe);
  const showToast = useUiStore((s) => s.showToast);
  const spaceEnabledRuntime = isSpaceRuntime();
  const isAndroidApp = runtime() === "android";
  const supported = React.useMemo(() => e2eeBrowserSupported(), []);
  const [config, setConfig] = React.useState<SpaceConfigResponse | null>(null);
  const [configError, setConfigError] = React.useState("");
  const [hosted, setHosted] = React.useState<HostedSpaceRecord[]>(() => readHostedSpaces());
  const [title, setTitle] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  const [formError, setFormError] = React.useState("");
  const [publicSpaces, setPublicSpaces] = React.useState<PublicSpaceInfo[] | null>(null);
  const [publicError, setPublicError] = React.useState("");
  const [joiningRoom, setJoiningRoom] = React.useState<string | null>(null);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  React.useEffect(() => {
    if (!spaceEnabledRuntime) return;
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
  }, [spaceEnabledRuntime, refreshMe]);

  const enabled = config?.enabled === true;

  React.useEffect(() => {
    if (!spaceEnabledRuntime || !enabled) return;
    let alive = true;
    const load = () => {
      listPublicSpaces()
        .then((r) => {
          if (!alive) return;
          setPublicSpaces(r.rooms);
          setPublicError("");
        })
        .catch((e) => {
          if (!alive) return;
          setPublicError(friendlyError(e, "公開スペース一覧を取得できませんでした"));
          reportQuiet("listPublicSpaces", e, "debug");
        });
    };
    load();
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "hidden") load();
    }, 15000);
    const onVisibility = () => {
      if (document.visibilityState !== "hidden") load();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      alive = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [spaceEnabledRuntime, enabled]);

  // アカウント切り替え後も sessionStorage には前のアカウントの記録が残るため、
  // 現在のアカウントがホストのルームだけを表示する(他会員の hostKey は使えない)。
  const myAccount = me?.account ?? "";
  const myHosted = myAccount ? hosted.filter((r) => r.hostAccount === myAccount) : [];

  const requestJoinPublic = async (space: PublicSpaceInfo) => {
    if (joiningRoom) return;
    setJoiningRoom(space.id);
    try {
      const account = (await getAccountId()) || me?.account || "";
      if (!mountedRef.current) return;
      if (!/^[0-9a-f]{64}$/.test(account)) {
        throw new Error("アカウント情報を読み込めませんでした。サインインし直してください");
      }
      const profile = await getMyProfile().catch(() => null);
      if (!mountedRef.current) return;
      const name = (profile?.name || me?.name || "").trim() || `ゲスト ${shortAccount(account)}`;
      const avatar =
        profile?.avatar && profile.avatar.length <= 400 && profile.avatar.startsWith("km1|image/")
          ? profile.avatar
          : undefined;
      const req = await requestSpaceJoin(space.id, {
        account,
        name,
        ...(avatar ? { avatar } : {}),
      });
      if (!mountedRef.current) return;
      const deadline = Math.max(Date.now() + 1500, req.expiresAt * 1000 + 3000);
      for (;;) {
        const st = await getSpaceJoinRequestStatus(space.id, req.requestId, req.token);
        if (!mountedRef.current) return;
        if (st.status === "approved") {
          if (!st.inviteToken) throw new Error("参加情報を取得できませんでした");
          navigate(`/spaces/${encodeURIComponent(space.id)}?invite=${encodeURIComponent(st.inviteToken)}`);
          return;
        }
        if (st.status === "denied") {
          throw new Error("参加できませんでした(満員、またはホストが参加を拒否しました)");
        }
        if (st.status === "expired") {
          throw new Error("参加の受付がタイムアウトしました。もう一度お試しください");
        }
        if (Date.now() > deadline) {
          throw new Error("参加の受付がタイムアウトしました。もう一度お試しください");
        }
        await new Promise((resolve) => window.setTimeout(resolve, 500));
        if (!mountedRef.current) return;
      }
    } catch (e) {
      reportQuiet("space join request", e, "debug");
      if (mountedRef.current) {
        showToast(friendlyError(e, "参加できませんでした"));
      }
    } finally {
      if (mountedRef.current) {
        setJoiningRoom((cur) => (cur === space.id ? null : cur));
      }
    }
  };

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

  if (!spaceEnabledRuntime) {
    return (
      <div>
        <ScreenHeader title="音声スペース" />
        <div style={{ padding: 24, color: "var(--text-secondary)", lineHeight: 1.7 }}>
          <p style={{ marginTop: 0 }}>
            音声スペースは <strong style={{ color: "var(--text-primary)" }}>Web 版と Android アプリ版</strong> の機能です。
            Chrome・Edge で kamelio.top を開くか、Android アプリ版をご利用ください。
          </p>
          <p>
            スピーカーはホストを含めて最大 {SPACE_MAX_SPEAKERS} 人、リスナーは最大 {SPACE_MAX_LISTENERS} 人です。
            参加 URL からリスナーとして参加でき、スピーカーは招待リンクか挙手の承認で参加します。音声とチャットは暗号化されます。
          </p>
        </div>
      </div>
    );
  }

  const canCreate = enabled && supported && !creating && !configError;

  return (
    <div>
      <ScreenHeader
        title="音声スペース"
        subtitle={
          isAndroidApp
            ? "URL で参加できる音声スペース（Android アプリ版）"
            : "URL で参加できる音声スペース（Web 版）"
        }
      />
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
            <span>音声とチャットは暗号化</span>
          </div>
          <p style={{ margin: "8px 0 0", color: "var(--text-secondary)", fontSize: 14, lineHeight: 1.7 }}>
            音声とチャットは端末間で暗号化され、サーバーでは内容を読めません。
            挙手しての発言、スペース内チャット、リアクションが使えます。
            {isAndroidApp
              ? "Android アプリ版では別アプリに切り替えている間も、音声の視聴とスピーカーのマイク発言を維持できます。"
              : ""}
            録音・文字起こしには対応していません。
          </p>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12, fontSize: 12 }}>
            <Pill>スピーカー 最大 {SPACE_MAX_SPEAKERS} 人（ホスト含む）</Pill>
            <Pill>リスナー 最大 {SPACE_MAX_LISTENERS} 人</Pill>
            <Pill>参加 URL でリスナー参加</Pill>
            <Pill>招待リンクでスピーカーを招待</Pill>
            <Pill>スペース内チャット・リアクション</Pill>
            <Pill>録音なし</Pill>
          </div>
        </section>

        {!supported && (
          <div style={noticeBox("var(--yellow)")}>
            このブラウザは音声スペースに対応していません。Chrome または Edge の最新版でお試しください。
          </div>
        )}
        {configError && <div style={noticeBox("var(--red)")}>{configError}</div>}
        {config && !config.enabled && (
          <div style={noticeBox("var(--yellow)")}>
            現在の接続先では音声スペースを利用できません。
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
              ホストとして発言でき、招待リンクの発行や参加者を退出させる操作を行えます。
            </span>
          </div>
          {formError && (
            <div role="alert" style={{ marginTop: 10, color: "var(--red)", fontSize: 13, lineHeight: 1.6 }}>
              {formError}
            </div>
          )}
        </section>

        {enabled && (
          <section>
            <h2 style={{ fontSize: 16, margin: "0 0 8px" }}>公開スペース</h2>
            {publicError && (
              <div role="alert" style={{ ...noticeBox("var(--red)"), marginBottom: 8 }}>
                {publicError}
              </div>
            )}
            {publicSpaces === null ? (
              publicError ? null : (
                <p style={{ color: "var(--text-secondary)", fontSize: 14, margin: 0 }}>
                  公開スペースを読み込んでいます…
                </p>
              )
            ) : publicSpaces.length === 0 ? (
              <p style={{ color: "var(--text-secondary)", fontSize: 14, margin: 0 }}>
                公開中のスペースはありません。ホストがスペース内で「公開スペースとして掲載」をオンにすると、ここに表示されます。
              </p>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {publicSpaces.map((space) => {
                  const mine = myHosted.some((r) => r.roomId === space.id);
                  const joining = joiningRoom === space.id;
                  return (
                    <div
                      key={space.id}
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
                          {space.title}
                        </div>
                        <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                          ホスト: {space.hostName} ・ 話者 {space.speakerSeatsUsed}/{space.maxSpeakers} ・ リスナー{" "}
                          {space.listenerSeatsUsed}/{space.maxListeners}
                        </div>
                      </div>
                      {mine ? (
                        <Button variant="secondary" size="sm" onClick={() => navigate(`/spaces/${space.id}`)}>
                          管理・参加
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          disabled={!enabled || !supported || (joiningRoom !== null && !joining)}
                          onClick={() => void requestJoinPublic(space)}
                        >
                          {joining ? "参加中…" : "参加"}
                        </Button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
            <p style={{ color: "var(--text-secondary)", fontSize: 12, lineHeight: 1.6, margin: "8px 0 0" }}>
              公開スペースには「参加」からすぐにリスナーとして入室できます。音声とチャットは引き続き暗号化されます。
            </p>
          </section>
        )}

        <section>
          <h2 style={{ fontSize: 16, margin: "0 0 8px" }}>このタブでホスト中のスペース</h2>
          {myHosted.length === 0 ? (
            <p style={{ color: "var(--text-secondary)", fontSize: 14, margin: 0 }}>
              ホスト中のスペースはありません。開始したスペースは、このタブを閉じるまで管理できます。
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
            <li>スペースを開始すると、ホストが入室して参加 URL が自動で発行されます。</li>
            <li>参加 URL を共有すると、URL を知っている人はサインイン後にリスナーとして参加できます。</li>
            <li>スピーカーとして招きたい相手には「招待を発行」から招待リンクを発行できます。</li>
            <li>リスナーは「挙手して話す」で挙手し、ホストに承認されるとスピーカーになれます（最大 5 人・ホスト含む）。</li>
            <li>退出させた相手は、そのスペースに参加できなくなります。ただし参加 URL を知っている人は別のアカウントで参加できるため、完全に締め出すには参加 URL も作り直してください。</li>
            <li>ほかの参加者が退出しても、自分が残っている間はスペースは終了しません。自分以外に人がいない状態で退出ボタンを押すと、スペースを終了します。</li>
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
