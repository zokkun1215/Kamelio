import React from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { Avatar } from "../components/Avatar";
import { useViewportWidth } from "../components/AppLayout";
import { useUiStore } from "../store";
import { getAccountId, listContacts, type ContactInfo } from "../backend";
import { friendlyError, reportQuiet } from "../format";
import {
  SpaceApiError,
  createSpaceInvite,
  e2eeBrowserSupported,
  endSpace,
  forgetHostedSpace,
  generateRoomKeyHex,
  getSpaceConfig,
  getSpaceRoom,
  getSpaceRoster,
  getSpaceState,
  isSpaceRuntime,
  joinSpaceAsHost,
  joinSpaceWithInvite,
  openRoomKey,
  readHostedSpaces,
  rotateSpaceKey,
  sealRoomKeyForAccount,
  shortAccount,
  spaceInviteLink,
  updateHostedSpaceKey,
  type HostedSpaceRecord,
  type SpaceJoinResponse,
  type SpaceKeyEnvelope,
  type SpaceRole,
  type SpaceRoomView,
  type SpaceRosterResponse,
} from "../spaces";
import {
  SpaceAudioSession,
  type SpaceAudioParticipant,
  type SpaceConnectionUiState,
} from "../spaceAudio";

type Phase = "loading" | "prejoin" | "joining" | "in-room" | "ended" | "error";

function roleLabel(role: SpaceRole): string {
  return role === "host" ? "ホスト" : role === "speaker" ? "スピーカー" : "リスナー";
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function uniqueAccounts(accounts: string[], exclude?: string): string[] {
  const out: string[] = [];
  for (const a of accounts) {
    if (a === exclude || out.includes(a)) continue;
    out.push(a);
  }
  return out;
}

async function sealForAccounts(
  roomId: string,
  epoch: number,
  keyHex: string,
  accounts: string[],
): Promise<SpaceKeyEnvelope[]> {
  const out: SpaceKeyEnvelope[] = [];
  for (const account of accounts) {
    const envs = await sealRoomKeyForAccount(roomId, epoch, keyHex, account);
    out.push(...envs);
  }
  return out;
}

/** 残る全参加者へ新しいルーム鍵を配り直す(キック・鍵の再同期の共通処理)。 */
async function rotateRoomKeyHostSide(opts: {
  roomId: string;
  hostKey: string;
  hostAccount: string;
  roster: SpaceRosterResponse;
  kickAccount?: string;
  kickMemberId?: string;
}): Promise<{ epoch: number; keyHex: string }> {
  const { roomId, hostKey, hostAccount, roster } = opts;
  const newEpoch = roster.room.epoch + 1;
  const keyHex = generateRoomKeyHex();
  const remaining = uniqueAccounts(
    [
      ...roster.invites.map((i) => i.account),
      ...roster.members.filter((m) => m.role !== "host").map((m) => m.account),
    ],
    opts.kickAccount,
  );
  const envelopes = await sealForAccounts(roomId, newEpoch, keyHex, remaining);
  const selfEnvelopes = await sealRoomKeyForAccount(roomId, newEpoch, keyHex, hostAccount);
  await rotateSpaceKey(roomId, {
    hostKey,
    epoch: newEpoch,
    kickAccount: opts.kickAccount,
    kickMemberId: opts.kickMemberId,
    envelopes,
  });
  updateHostedSpaceKey(roomId, newEpoch, selfEnvelopes);
  return { epoch: newEpoch, keyHex };
}

export function SpaceRoomScreen() {
  const params = useParams<{ id: string }>();
  const roomId = params.id ?? "";
  const [searchParams] = useSearchParams();
  const inviteToken = searchParams.get("invite") ?? "";
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const mobile = useViewportWidth() < 688;

  const [phase, setPhase] = React.useState<Phase>("loading");
  const [errorMsg, setErrorMsg] = React.useState("");
  const [endedReason, setEndedReason] = React.useState("スペースは終了しました");
  const [room, setRoom] = React.useState<SpaceRoomView | null>(null);
  const [role, setRole] = React.useState<SpaceRole>("listener");
  const [displayName, setDisplayName] = React.useState("");
  const [epoch, setEpoch] = React.useState(0);
  const [hostKey, setHostKey] = React.useState<string | null>(null);
  const [memberToken, setMemberToken] = React.useState("");
  const [participants, setParticipants] = React.useState<SpaceAudioParticipant[]>([]);
  const [connection, setConnection] = React.useState<SpaceConnectionUiState>("disconnected");
  const [audioBlocked, setAudioBlocked] = React.useState(false);
  const [e2eeEnabled, setE2eeEnabled] = React.useState(false);
  const [encryptionError, setEncryptionError] = React.useState("");
  const [keyNudge, setKeyNudge] = React.useState(0);
  const [micBusy, setMicBusy] = React.useState(false);
  const [roster, setRoster] = React.useState<SpaceRosterResponse | null>(null);
  const [contacts, setContacts] = React.useState<ContactInfo[]>([]);
  const [inviteOpen, setInviteOpen] = React.useState(false);
  const [contactPick, setContactPick] = React.useState("");
  const [inviteAccount, setInviteAccount] = React.useState("");
  const [inviteName, setInviteName] = React.useState("");
  const [inviteRole, setInviteRole] = React.useState<"speaker" | "listener">("listener");
  const [inviteBusy, setInviteBusy] = React.useState(false);
  const [inviteError, setInviteError] = React.useState("");
  const [lastInvite, setLastInvite] = React.useState<{
    link: string;
    name: string;
    account: string;
    role: string;
  } | null>(null);
  const [actionBusy, setActionBusy] = React.useState<string | null>(null);

  const sessionRef = React.useRef<SpaceAudioSession | null>(null);
  const epochRef = React.useRef(0);
  const keyRef = React.useRef("");
  const hostAccountRef = React.useRef("");
  const lastKeyNudgeRef = React.useRef(0);

  // 入室(招待リンク / ホスト再入室 / 招待なしの案内)。依存はルートと招待だけ。
  React.useEffect(() => {
    let alive = true;
    let session: SpaceAudioSession | null = null;

    setPhase("loading");
    setErrorMsg("");
    setEndedReason("スペースは終了しました");
    setEncryptionError("");
    setParticipants([]);
    setRoster(null);
    setLastInvite(null);
    setInviteError("");
    setConnection("disconnected");
    setAudioBlocked(false);
    setE2eeEnabled(false);
    setHostKey(null);
    setMemberToken("");
    setRole("listener");
    lastKeyNudgeRef.current = 0;
    sessionRef.current = null;

    if (!roomId) {
      setErrorMsg("スペース ID が不正です");
      setPhase("error");
      return;
    }
    if (!isSpaceRuntime()) {
      setErrorMsg("音声スペースは Web 版でのみ利用できます。ブラウザ版の kamelio を開いてください。");
      setPhase("error");
      return;
    }
    if (!e2eeBrowserSupported()) {
      setErrorMsg(
        "このブラウザは Insertable Streams E2EE に対応していないか、必要な WebRTC / WebCrypto 機能が使えません。Chrome または Edge の最新版でお試しください。",
      );
      setPhase("error");
      return;
    }

    (async () => {
      const config = await getSpaceConfig();
      if (!alive) return;
      if (!config.enabled) {
        throw new Error("接続中のノードでは音声スペースが有効になっていません");
      }
      const account = await getAccountId();
      if (!alive) return;
      if (!account) throw new Error("アカウントを読み込めませんでした。ログインし直してください");

      let join: SpaceJoinResponse;
      let keyHex: string;
      let joinedAsHost = false;

      if (inviteToken) {
        join = await joinSpaceWithInvite(roomId, inviteToken, account);
        if (!alive) return;
        if (!join.envelopes || join.envelopes.length === 0) {
          throw new Error("この世代のルーム鍵がまだ配布されていません。ホストに再確認してください");
        }
        keyHex = await openRoomKey(roomId, join.epoch, join.hostAccount, join.envelopes);
        if (!alive) return;
      } else {
        let hosted: HostedSpaceRecord | undefined = readHostedSpaces().find(
          (r) => r.roomId === roomId && r.hostAccount === account,
        );
        if (!hosted) {
          const pub = await getSpaceRoom(roomId);
          if (!alive) return;
          setRoom(pub.room);
          setPhase("prejoin");
          return;
        }
        join = await joinSpaceAsHost(roomId, hosted.hostKey);
        if (!alive) return;
        joinedAsHost = true;
        let opened: string | null = null;
        if (hosted.epoch === join.epoch && hosted.selfEnvelopes.length > 0) {
          try {
            opened = await openRoomKey(roomId, join.epoch, account, hosted.selfEnvelopes);
          } catch (e) {
            reportQuiet("space open own key", e, "debug");
          }
        }
        if (opened) {
          keyHex = opened;
        } else {
          // 鍵を復元できない(別タブで世代が進んだ等)ときは、残る全員へ
          // 新しい鍵を配り直して現在の世代としてやり直す。
          if (!alive) return;
          const freshRoster = await getSpaceRoster(roomId, hosted.hostKey);
          if (!alive) return;
          const rotated = await rotateRoomKeyHostSide({
            roomId,
            hostKey: hosted.hostKey,
            hostAccount: account,
            roster: freshRoster,
          });
          if (!alive) return;
          keyHex = rotated.keyHex;
          join = {
            ...join,
            epoch: rotated.epoch,
            room: { ...join.room, epoch: rotated.epoch },
          };
          hosted = { ...hosted, epoch: rotated.epoch };
        }
      }
      if (!alive) return;

      const nextHostKey = joinedAsHost && !inviteToken
        ? readHostedSpaces().find((r) => r.roomId === roomId)?.hostKey ?? null
        : null;

      setRoom(join.room);
      setRole(join.role);
      setDisplayName(join.name);
      setEpoch(join.epoch);
      epochRef.current = join.epoch;
      keyRef.current = keyHex;
      hostAccountRef.current = join.hostAccount;
      setMemberToken(join.memberToken);
      setHostKey(nextHostKey);
      setPhase("joining");

      session = new SpaceAudioSession({
        role: join.role,
        identity: join.identity,
        name: join.name,
        callbacks: {
          onParticipants: (list) => {
            if (alive) setParticipants(list);
          },
          onConnection: (state) => {
            if (alive) setConnection(state);
          },
          onAudioBlocked: (blocked) => {
            if (alive) setAudioBlocked(blocked);
          },
          onE2ee: (enabled) => {
            if (alive) setE2eeEnabled(enabled);
          },
          onEncryptionError: (message) => {
            if (alive) setEncryptionError(message);
          },
          onKeyMismatch: () => {
            if (!alive) return;
            // 鍵世代の更新中に旧鍵のフレームが届くのは正常。すぐ状態を確認しにいく。
            const t = Date.now();
            if (t - lastKeyNudgeRef.current > 800) {
              lastKeyNudgeRef.current = t;
              setKeyNudge((n) => n + 1);
            }
          },
        },
      });
      sessionRef.current = session;
      let connectTimer: number | undefined;
      try {
        await Promise.race([
          session.connect(join.wsUrl, join.livekitToken, keyHex),
          new Promise<never>((_, reject) => {
            connectTimer = window.setTimeout(
              () => reject(new Error("音声サーバーへの接続がタイムアウトしました")),
              20_000,
            );
          }),
        ]);
      } catch (e) {
        if (alive) {
          await session.disconnect().catch(() => undefined);
          sessionRef.current = null;
          throw new Error(`音声ルームに接続できませんでした: ${friendlyError(e, "接続に失敗しました")}`);
        }
        return;
      } finally {
        if (connectTimer !== undefined) window.clearTimeout(connectTimer);
      }
      if (!alive) {
        await session.disconnect().catch(() => undefined);
        return;
      }
      setPhase("in-room");
    })().catch((e) => {
      if (!alive) return;
      if (e instanceof SpaceApiError && (e.code === "room_ended" || e.code === "room_not_found")) {
        forgetHostedSpace(roomId);
      }
      setErrorMsg(friendlyError(e, "スペースに参加できませんでした"));
      setPhase("error");
    });

    return () => {
      alive = false;
      keyRef.current = "";
      epochRef.current = 0;
      const s = sessionRef.current;
      sessionRef.current = null;
      if (s) void s.disconnect();
    };
  }, [roomId, inviteToken]);

  const refreshRoster = React.useCallback(async () => {
    if (!hostKey) return;
    try {
      const r = await getSpaceRoster(roomId, hostKey);
      setRoster(r);
      setRoom(r.room);
    } catch (e) {
      reportQuiet("space roster", e, "debug");
    }
  }, [roomId, hostKey]);

  // 入室後の状態ポーリング: 終了・キック・鍵の世代更新を受け取る。
  React.useEffect(() => {
    if (phase !== "in-room" || !roomId || !memberToken) return;
    let alive = true;
    let timer: number | undefined;

    const finish = (reason: string) => {
      if (!alive) return;
      keyRef.current = "";
      epochRef.current = 0;
      const s = sessionRef.current;
      sessionRef.current = null;
      if (s) void s.disconnect();
      setEndedReason(reason);
      setPhase("ended");
    };

    const tick = async () => {
      if (!alive) return;
      try {
        if (role === "host" && hostKey) {
          const r = await getSpaceRoster(roomId, hostKey);
          if (!alive) return;
          setRoster(r);
          setRoom(r.room);
          if (!r.room.active) {
            finish("ホストがスペースを終了しました");
            return;
          }
          if (r.room.epoch !== epochRef.current) {
            setEncryptionError(
              "別のタブでルーム鍵が更新されました。この画面は最新の鍵ではないため、再入室してください。",
            );
          }
        } else {
          const st = await getSpaceState(roomId, memberToken, epochRef.current);
          if (!alive) return;
          if (!st.active || st.ended) {
            finish("スペースが終了しました");
            return;
          }
          if (st.epoch > epochRef.current) {
            const envs = st.envelopes ?? [];
            if (envs.length === 0) {
              setEncryptionError("新しいルーム鍵がまだ届いていません。ホストの操作を待っています…");
            } else {
              try {
                const nextKey = await openRoomKey(
                  roomId,
                  st.epoch,
                  hostAccountRef.current,
                  envs,
                );
                if (!alive) return;
                if (sessionRef.current) await sessionRef.current.updateKey(nextKey);
                if (!alive) return;
                keyRef.current = nextKey;
                epochRef.current = st.epoch;
                setEpoch(st.epoch);
                setEncryptionError("");
                setKeyNudge(0);
              } catch (e) {
                reportQuiet("space update key", e, "warn");
                setEncryptionError(
                  "新しいルーム鍵を確認できませんでした。ホストに再招待を依頼してください。",
                );
              }
            }
          }
        }
      } catch (e) {
        if (!alive) return;
        if (e instanceof SpaceApiError) {
          if (e.code === "member_invalid") {
            finish("ホストにより退出させられました");
            return;
          }
          if (e.code === "room_not_found") {
            finish("スペースは終了しました");
            return;
          }
          if (e.code === "host_key_invalid") {
            finish("ホスト権限を確認できませんでした");
            return;
          }
        }
        reportQuiet("space poll", e, "debug");
      }
      if (alive) {
        // keyNudge はエフェクト再始動直後の初回だけ即時確認に使う。
        // 失敗時に短い間隔で連打しないよう、ここからは通常の間隔に戻す。
        timer = window.setTimeout(() => void tick(), role === "host" ? 4000 : 1500);
      }
    };

    timer = window.setTimeout(() => void tick(), keyNudge > 0 ? 60 : role === "host" ? 800 : 2000);
    return () => {
      alive = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [phase, roomId, memberToken, role, hostKey, keyNudge]);

  // ホストの招待候補(連絡先)。
  React.useEffect(() => {
    if (phase !== "in-room" || role !== "host") return;
    let alive = true;
    listContacts()
      .then((cs) => {
        if (alive) setContacts(cs);
      })
      .catch((e) => reportQuiet("space contacts", e, "debug"));
    return () => {
      alive = false;
    };
  }, [phase, role]);

  const isHost = role === "host";
  const isSpeaker = role === "host" || role === "speaker";
  const local = participants.find((p) => p.isLocal);
  const speakers = participants.filter((p) => p.role === "host" || p.role === "speaker");
  const listeners = participants.filter((p) => p.role === "listener");

  const pickContact = (value: string) => {
    setContactPick(value);
    const c = contacts.find((x) => x.account === value);
    if (c) {
      setInviteAccount(c.account);
      setInviteName(c.name || shortAccount(c.account));
    }
  };

  const submitInvite = async () => {
    if (!hostKey || inviteBusy) return;
    setInviteError("");
    const account = inviteAccount.trim().toLowerCase();
    const name = inviteName.trim();
    if (!/^[0-9a-f]{64}$/.test(account)) {
      setInviteError("招待する相手のアカウント ID(64 桁の 16 進)を入力してください");
      return;
    }
    if (!name) {
      setInviteError("相手の表示名を入力してください");
      return;
    }
    if (roster && roster.room.epoch !== epochRef.current) {
      setInviteError("ルームの世代が変わっています。少し待ってからやり直してください");
      return;
    }
    setInviteBusy(true);
    try {
      const envelopes = await sealRoomKeyForAccount(
        roomId,
        epochRef.current,
        keyRef.current,
        account,
      );
      const inv = await createSpaceInvite(roomId, {
        hostKey,
        account,
        role: inviteRole,
        name,
        envelopes,
      });
      const link = spaceInviteLink(roomId, inv.inviteToken);
      setLastInvite({ link, name: inv.name, account: inv.account, role: inv.role });
      const copied = await copyText(link);
      showToast(copied ? "招待リンクを発行してコピーしました" : "招待リンクを発行しました");
      setInviteAccount("");
      setInviteName("");
      setContactPick("");
      await refreshRoster();
    } catch (e) {
      setInviteError(friendlyError(e, "招待を発行できませんでした"));
    } finally {
      setInviteBusy(false);
    }
  };

  const removeParticipantOrInvite = async (account: string, name: string, joined: boolean) => {
    if (!hostKey || actionBusy) return;
    const label = joined ? `${name} を退出させますか?` : `${name} への招待を取り消しますか?`;
    const ok = window.confirm(
      `${label}\nルーム鍵を新しい世代へ更新するため、残る参加者は自動で鍵を切り替えます。`,
    );
    if (!ok) return;
    setActionBusy(`remove:${account}`);
    try {
      const fresh = await getSpaceRoster(roomId, hostKey);
      if (fresh.room.epoch !== epochRef.current) {
        throw new Error("ルームの世代が変わっています。画面を読み直してからやり直してください");
      }
      const rotated = await rotateRoomKeyHostSide({
        roomId,
        hostKey,
        hostAccount: hostAccountRef.current,
        roster: fresh,
        kickAccount: account,
      });
      // ここから先はサーバー側のキック・世代更新が確定済み。
      keyRef.current = rotated.keyHex;
      epochRef.current = rotated.epoch;
      setEpoch(rotated.epoch);
      if (lastInvite?.account === account) setLastInvite(null);
      try {
        if (sessionRef.current) await sessionRef.current.updateKey(rotated.keyHex);
      } catch (e) {
        reportQuiet("space rotate update key", e, "warn");
        setEncryptionError("ルーム鍵は更新されましたが、この端末の切り替えに失敗しました。再入室してください。");
      }
      showToast(joined ? `${name} を退出させ、ルーム鍵を更新しました` : `${name} への招待を取り消し、ルーム鍵を更新しました`);
      await refreshRoster();
    } catch (e) {
      showToast(friendlyError(e, "退出させられませんでした"));
    } finally {
      setActionBusy(null);
    }
  };

  const endRoomNow = async () => {
    if (!hostKey || actionBusy) return;
    const ok = window.confirm("スペースを終了しますか?\n参加者全員の接続が切れ、このスペースには再入室できなくなります。");
    if (!ok) return;
    setActionBusy("end");
    try {
      await endSpace(roomId, hostKey);
      forgetHostedSpace(roomId);
      keyRef.current = "";
      epochRef.current = 0;
      const s = sessionRef.current;
      sessionRef.current = null;
      if (s) await s.disconnect();
      setEndedReason("スペースを終了しました");
      setPhase("ended");
      showToast("スペースを終了しました");
    } catch (e) {
      showToast(friendlyError(e, "スペースを終了できませんでした"));
    } finally {
      setActionBusy(null);
    }
  };

  const leaveRoom = () => {
    keyRef.current = "";
    epochRef.current = 0;
    const s = sessionRef.current;
    sessionRef.current = null;
    if (s) void s.disconnect();
    navigate("/spaces");
  };

  const toggleMic = async () => {
    const session = sessionRef.current;
    if (!session || micBusy) return;
    setMicBusy(true);
    try {
      await session.setMicrophoneEnabled(!(local?.micEnabled ?? false));
    } catch (e) {
      showToast(friendlyError(e, "マイクを使用できませんでした。ブラウザのマイク許可を確認してください"));
    } finally {
      setMicBusy(false);
    }
  };

  const enableAudio = async () => {
    try {
      await sessionRef.current?.startAudio();
    } catch (e) {
      showToast(friendlyError(e, "音声を再生できませんでした"));
    }
  };

  const copyInviteFromRoster = async (token: string) => {
    const copied = await copyText(spaceInviteLink(roomId, token));
    showToast(copied ? "招待リンクをコピーしました" : "コピーできませんでした。リンクを長押ししてコピーしてください");
  };

  const copyLastInvite = async () => {
    if (!lastInvite) return;
    const copied = await copyText(lastInvite.link);
    showToast(copied ? "招待リンクをコピーしました" : "コピーできませんでした。リンクを長押ししてコピーしてください");
  };

  // ---- 画面 ----
  if (phase === "loading") {
    return (
      <div>
        <ScreenHeader title="スペース" subtitle="入室の準備中" />
        <div style={{ padding: 24, color: "var(--text-secondary)" }}>ルーム鍵を確認して接続しています…</div>
      </div>
    );
  }

  if (phase === "error") {
    return (
      <div>
        <ScreenHeader title="スペース" />
        <div style={{ padding: 16 }}>
          <div role="alert" style={cardBox}>
            <div style={{ fontWeight: 700, marginBottom: 6 }}>スペースに参加できません</div>
            <div style={{ color: "var(--text-secondary)", lineHeight: 1.7 }}>{errorMsg}</div>
          </div>
          <div style={{ marginTop: 14 }}>
            <Button variant="secondary" onClick={() => navigate("/spaces")}>
              スペース一覧へ戻る
            </Button>
          </div>
        </div>
      </div>
    );
  }

  if (phase === "prejoin") {
    return (
      <div>
        <ScreenHeader title={room?.title || "スペース"} subtitle="招待制の音声スペース" />
        <div style={{ padding: 16, display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={cardBox}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 800, fontSize: 18 }}>
              <Icon name="space" size={22} />
              <span>{room?.title || "スペース"}</span>
            </div>
            <div style={{ marginTop: 6, color: "var(--text-secondary)", fontSize: 14 }}>
              ホスト: {room?.hostName || "不明"}
            </div>
            {room && !room.active ? (
              <p style={{ margin: "12px 0 0", color: "var(--text-secondary)", lineHeight: 1.7 }}>
                このスペースは終了しています。
              </p>
            ) : (
              <>
                <p style={{ margin: "12px 0 0", color: "var(--text-secondary)", lineHeight: 1.7 }}>
                  このスペースは招待制です。ホストから届いた招待リンクを、招待されたアカウントでサインインした
                  状態で開くと参加できます。リンクにはルーム鍵は含まれず、あなたの端末宛てに暗号化して配布されます。
                </p>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 12 }}>
                  <span style={pill}>E2EE 必須</span>
                  <span style={pill}>招待されたアカウントのみ</span>
                  <span style={pill}>話者 最大 5 人 / リスナー 最大 30 人</span>
                </div>
              </>
            )}
          </div>
          <div>
            <Button variant="secondary" onClick={() => navigate("/spaces")}>
              スペース一覧へ戻る
            </Button>
          </div>
        </div>
      </div>
    );
  }

  if (phase === "ended") {
    return (
      <div>
        <ScreenHeader title={room?.title || "スペース"} subtitle="終了" />
        <div style={{ padding: 16, display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={cardBox}>
            <div style={{ fontWeight: 800, fontSize: 17, marginBottom: 6 }}>{endedReason}</div>
            <p style={{ margin: 0, color: "var(--text-secondary)", lineHeight: 1.7 }}>
              音声の接続は切断され、ルーム鍵はこの画面から破棄されました。
            </p>
          </div>
          <div>
            <Button variant="secondary" onClick={() => navigate("/spaces")}>
              スペース一覧へ戻る
            </Button>
          </div>
        </div>
      </div>
    );
  }

  const connecting = phase === "joining" || connection === "connecting";
  const localMicOn = local?.micEnabled ?? false;
  const rosterMembers = roster?.members ?? [];
  const rosterInvites = roster?.invites ?? [];

  return (
    <div style={{ paddingBottom: mobile ? "calc(132px + env(safe-area-inset-bottom, 0px))" : 96 }}>
      <ScreenHeader
        title={room?.title || "スペース"}
        subtitle={`${displayName || "参加者"} ・ ${roleLabel(role)} ・ 世代 ${epoch}`}
      />
      <div style={{ padding: "14px 16px 0", display: "flex", flexDirection: "column", gap: 14 }}>
        {/* 状態バナー */}
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
          <span
            style={{
              ...pill,
              color: e2eeEnabled ? "var(--green)" : "var(--yellow)",
              borderColor: e2eeEnabled ? "var(--green)" : "var(--yellow)",
            }}
          >
            <Icon name="shield" size={14} /> {e2eeEnabled ? "E2EE 有効(音声は端末間で暗号化)" : "E2EE 準備中"}
          </span>
          <span style={pill}>{roleLabel(role)}</span>
          {connection === "reconnecting" && (
            <span style={{ ...pill, color: "var(--yellow)", borderColor: "var(--yellow)" }}>
              再接続中…
            </span>
          )}
          {connecting && (
            <span style={{ ...pill, color: "var(--yellow)", borderColor: "var(--yellow)" }}>
              接続中…
            </span>
          )}
        </div>

        {encryptionError && (
          <div role="alert" style={alertBox("var(--red)")}>
            {encryptionError}
          </div>
        )}
        {audioBlocked && (
          <div role="alert" style={{ ...alertBox("var(--yellow)"), display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span style={{ flex: 1, minWidth: 180 }}>
              ブラウザの自動再生制限により音声が止まっています。
            </span>
            <Button variant="secondary" size="sm" onClick={() => void enableAudio()}>
              音声を有効にする
            </Button>
          </div>
        )}
        {phase === "in-room" && connection === "disconnected" && (
          <div
            role="alert"
            style={{ ...alertBox("var(--yellow)"), display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}
          >
            <span style={{ flex: 1, minWidth: 180 }}>
              音声サーバーとの接続が切れました。退出して入り直してください。
            </span>
            <Button variant="secondary" size="sm" onClick={leaveRoom}>
              退出して入り直す
            </Button>
          </div>
        )}

        {/* スピーカー */}
        <section>
          <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 8 }}>
            <h2 style={{ margin: 0, fontSize: 16 }}>スピーカー</h2>
            <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              接続中 {speakers.length} 人(最大 5 人・ホスト含む)
            </span>
          </div>
          {speakers.length === 0 ? (
            <div style={{ ...cardBox, color: "var(--text-secondary)", fontSize: 14 }}>
              スピーカーが入室するとここに表示されます。
            </div>
          ) : (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(150px, 1fr))", gap: 10 }}>
              {speakers.map((p) => (
                <SpeakerCard key={p.identity} p={p} />
              ))}
            </div>
          )}
        </section>

        {/* リスナー */}
        <section>
          <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 8 }}>
            <h2 style={{ margin: 0, fontSize: 16 }}>リスナー</h2>
            <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              接続中 {listeners.length} 人(最大 30 人)
            </span>
          </div>
          {listeners.length === 0 ? (
            <div style={{ ...cardBox, color: "var(--text-secondary)", fontSize: 14 }}>
              リスナーはまだいません。
            </div>
          ) : (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {listeners.map((p) => (
                <span
                  key={p.identity}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 6,
                    padding: "4px 10px 4px 4px",
                    borderRadius: "var(--radius-pill)",
                    background: "var(--surface)",
                    border: "1px solid var(--border)",
                    fontSize: 13,
                    maxWidth: "100%",
                  }}
                >
                  <Avatar name={p.name} seed={p.identity} size={26} />
                  <span className="truncate" style={{ maxWidth: 160 }}>
                    {p.name}
                    {p.isLocal ? "(あなた)" : ""}
                  </span>
                </span>
              ))}
            </div>
          )}
        </section>

        {/* ホスト操作 */}
        {isHost && (
          <section className="card" style={{ padding: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <h2 style={{ margin: 0, fontSize: 16, flex: 1 }}>ホスト操作</h2>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setInviteOpen((v) => !v)}
              >
                {inviteOpen ? "招待フォームを閉じる" : "招待を発行"}
              </Button>
              <Button
                variant="danger"
                size="sm"
                disabled={actionBusy !== null || phase !== "in-room"}
                onClick={() => void endRoomNow()}
              >
                {actionBusy === "end" ? "終了中…" : "スペースを終了"}
              </Button>
            </div>
            <p style={{ margin: "8px 0 0", fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.7 }}>
              招待リンクは「招待するアカウント」に紐づきます。リンクにはルーム鍵を含めず、
              相手の端末公開鍵へラップした暗号文だけをサーバー経由で渡します。
            </p>

            {inviteOpen && (
              <div
                style={{
                  marginTop: 12,
                  paddingTop: 12,
                  borderTop: "1px solid var(--border)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                {contacts.length > 0 && (
                  <label style={labelCol}>
                    <span style={labelText}>連絡先から選ぶ</span>
                    <select
                      value={contactPick}
                      onChange={(e) => pickContact(e.target.value)}
                      disabled={inviteBusy}
                      style={inputStyle}
                    >
                      <option value="">手入力する</option>
                      {contacts.map((c) => (
                        <option key={c.account} value={c.account}>
                          {c.name || shortAccount(c.account)} (@{shortAccount(c.account)})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                <label style={labelCol}>
                  <span style={labelText}>招待する相手のアカウント ID(64 桁の 16 進)</span>
                  <input
                    value={inviteAccount}
                    onChange={(e) => setInviteAccount(e.target.value)}
                    placeholder="0123abcd…"
                    disabled={inviteBusy}
                    spellCheck={false}
                    autoCapitalize="none"
                    style={{ ...inputStyle, fontFamily: "monospace", fontSize: 13 }}
                  />
                </label>
                <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                  <label style={{ ...labelCol, flex: 1, minWidth: 160 }}>
                    <span style={labelText}>表示名</span>
                    <input
                      value={inviteName}
                      onChange={(e) => setInviteName(e.target.value)}
                      maxLength={40}
                      placeholder="相手の名前"
                      disabled={inviteBusy}
                      style={inputStyle}
                    />
                  </label>
                  <label style={{ ...labelCol, minWidth: 140 }}>
                    <span style={labelText}>役割</span>
                    <select
                      value={inviteRole}
                      onChange={(e) => setInviteRole(e.target.value as "speaker" | "listener")}
                      disabled={inviteBusy}
                      style={inputStyle}
                    >
                      <option value="listener">リスナー(聴くだけ)</option>
                      <option value="speaker">スピーカー(発言できる)</option>
                    </select>
                  </label>
                </div>
                {roster && (
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    席の使用状況: 話者 {roster.speakerSeatsUsed}/{roster.maxSpeakers}(ホスト含む)・リスナー{" "}
                    {roster.listenerSeatsUsed}/{roster.maxListeners}
                  </div>
                )}
                {inviteError && (
                  <div role="alert" style={{ color: "var(--red)", fontSize: 13, lineHeight: 1.6 }}>
                    {inviteError}
                  </div>
                )}
                <div>
                  <Button onClick={() => void submitInvite()} disabled={inviteBusy}>
                    {inviteBusy ? "端末鍵を確認して鍵をラップ中…" : "招待リンクを発行"}
                  </Button>
                </div>
              </div>
            )}

            {lastInvite && (
              <div
                style={{
                  marginTop: 12,
                  padding: 10,
                  borderRadius: "var(--radius-control)",
                  background: "rgba(29,155,240,0.10)",
                  border: "1px solid rgba(29,155,240,0.35)",
                }}
              >
                <div style={{ fontSize: 13, fontWeight: 700, marginBottom: 6 }}>
                  {lastInvite.name} さん({roleLabel(lastInvite.role === "speaker" ? "speaker" : "listener")})宛ての招待リンク
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    readOnly
                    value={lastInvite.link}
                    onFocus={(e) => e.currentTarget.select()}
                    style={{ ...inputStyle, fontSize: 12, flex: 1, minWidth: 0 }}
                  />
                  <Button variant="secondary" size="sm" onClick={() => void copyLastInvite()}>
                    コピー
                  </Button>
                </div>
                <div style={{ marginTop: 6, fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6 }}>
                  招待されたアカウントでサインインした状態で開いてもらってください。リンクには有効期限(ルーム終了まで)があり、
                  退出させると次の世代の鍵は配布されません。
                </div>
              </div>
            )}

            {/* 参加者・招待一覧 */}
            <div style={{ marginTop: 14 }}>
              <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6 }}>
                参加者({rosterMembers.filter((m) => m.role !== "host").length} 人)
              </div>
              {rosterMembers.filter((m) => m.role !== "host").length === 0 ? (
                <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                  まだ他の参加者はいません。
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {rosterMembers
                    .filter((m) => m.role !== "host")
                    .map((m) => {
                      const online = participants.some((p) => p.identity === m.identity);
                      const busy = actionBusy === `remove:${m.account}`;
                      return (
                        <div key={m.memberId} style={rosterRow}>
                          <Avatar name={m.name} seed={m.account} size={30} />
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div className="truncate" style={{ fontSize: 14, fontWeight: 600 }}>
                              {m.name}
                              <span style={{ marginLeft: 6, fontSize: 11, color: online ? "var(--green)" : "var(--text-secondary)" }}>
                                {online ? "接続中" : "オフライン"}
                              </span>
                            </div>
                            <div className="truncate" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                              {roleLabel(m.role)} ・ @{shortAccount(m.account)}
                            </div>
                          </div>
                          <Button
                            variant="danger"
                            size="sm"
                            disabled={actionBusy !== null}
                            onClick={() => void removeParticipantOrInvite(m.account, m.name, true)}
                          >
                            {busy ? "更新中…" : "退出させる"}
                          </Button>
                        </div>
                      );
                    })}
                </div>
              )}
            </div>

            {rosterInvites.length > 0 && (
              <div style={{ marginTop: 14 }}>
                <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6 }}>
                  発行済みの招待({rosterInvites.length} 件)
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {rosterInvites.map((inv) => {
                    const joined = inv.joined;
                    const busy = actionBusy === `remove:${inv.account}`;
                    return (
                      <div key={inv.inviteToken} style={rosterRow}>
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div className="truncate" style={{ fontSize: 14, fontWeight: 600 }}>
                            {inv.name}
                            <span style={{ marginLeft: 6, fontSize: 11, color: joined ? "var(--green)" : "var(--text-secondary)" }}>
                              {joined ? "参加済み" : "未参加"}
                            </span>
                          </div>
                          <div className="truncate" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                            {roleLabel(inv.role)} ・ @{shortAccount(inv.account)}
                          </div>
                        </div>
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => void copyInviteFromRoster(inv.inviteToken)}
                        >
                          {joined ? "リンクを再コピー" : "リンクをコピー"}
                        </Button>
                        {!joined && (
                          <Button
                            variant="danger"
                            size="sm"
                            disabled={actionBusy !== null}
                            onClick={() => void removeParticipantOrInvite(inv.account, inv.name, false)}
                          >
                            {busy ? "更新中…" : "取り消す"}
                          </Button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        )}

        {!isHost && (
          <p style={{ margin: 0, fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.7 }}>
            {isSpeaker
              ? "スピーカーとして入室しています。「ミュート解除」を押すとマイクからの音声が暗号化されて配信されます。"
              : "リスナーとして入室しています。音声は聴けますが、発言はできません。"}
            録音・文字起こしはありません。
          </p>
        )}
      </div>

      {/* 下部コントロール */}
      <div
        style={{
          position: "fixed",
          left: 0,
          right: 0,
          bottom: mobile ? "calc(56px + env(safe-area-inset-bottom, 0px))" : 0,
          zIndex: 250,
          display: "flex",
          justifyContent: "center",
          pointerEvents: "none",
          padding: "0 12px 12px",
        }}
      >
        <div
          style={{
            pointerEvents: "auto",
            display: "flex",
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
            justifyContent: "center",
            padding: "10px 12px",
            borderRadius: "var(--radius-card)",
            border: "1px solid var(--border)",
            backgroundColor: "rgba(0,0,0,0.88)",
            backdropFilter: "blur(8px)",
            maxWidth: 620,
            width: "100%",
            boxSizing: "border-box",
          }}
        >
          {isSpeaker ? (
            <Button
              variant={localMicOn ? "secondary" : "primary"}
              disabled={micBusy || connection !== "connected" || !e2eeEnabled || !!encryptionError}
              onClick={() => void toggleMic()}
            >
              {micBusy ? "マイク準備中…" : localMicOn ? "マイクをミュート" : "ミュート解除して発言"}
            </Button>
          ) : (
            <span style={{ fontSize: 13, color: "var(--text-secondary)", padding: "0 6px" }}>
              リスナー(聴くだけ)
            </span>
          )}
          {audioBlocked && (
            <Button variant="secondary" onClick={() => void enableAudio()}>
              音声を有効にする
            </Button>
          )}
          <Button variant="danger" onClick={leaveRoom}>
            {isHost ? "退出(ルームは継続)" : "退出"}
          </Button>
        </div>
      </div>
    </div>
  );
}

function SpeakerCard({ p }: { p: SpaceAudioParticipant }) {
  return (
    <div
      style={{
        borderRadius: "var(--radius-card)",
        border: p.isSpeaking ? "2px solid var(--green)" : "1px solid var(--border)",
        background: "var(--surface)",
        padding: "14px 10px",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        gap: 6,
        textAlign: "center",
        minWidth: 0,
      }}
    >
      <div
        style={{
          borderRadius: "var(--radius-pill)",
          padding: 3,
          boxShadow: p.isSpeaking ? "0 0 0 3px rgba(0,186,124,0.35)" : "none",
        }}
      >
        <Avatar name={p.name} seed={p.identity} size={54} />
      </div>
      <div className="truncate" style={{ fontWeight: 700, fontSize: 14, maxWidth: "100%" }}>
        {p.name}
        {p.isLocal ? "(あなた)" : ""}
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", justifyContent: "center" }}>
        <span
          style={{
            fontSize: 11,
            padding: "2px 7px",
            borderRadius: "var(--radius-pill)",
            background: p.role === "host" ? "var(--blue-soft)" : "rgba(255,255,255,0.06)",
            color: p.role === "host" ? "var(--blue)" : "var(--text-secondary)",
            fontWeight: 700,
          }}
        >
          {roleLabel(p.role)}
        </span>
        {p.micEnabled ? (
          <span
            style={{
              fontSize: 11,
              color: p.isSpeaking ? "var(--green)" : "var(--text-secondary)",
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
            }}
          >
            <span
              aria-hidden
              style={{
                width: 7,
                height: 7,
                borderRadius: "var(--radius-pill)",
                backgroundColor: p.isSpeaking ? "var(--green)" : "var(--text-secondary)",
              }}
            />
            {p.isSpeaking ? "発言中" : "マイクオン"}
          </span>
        ) : (
          <span
            style={{
              fontSize: 11,
              color: "var(--text-secondary)",
              display: "inline-flex",
              alignItems: "center",
              gap: 3,
            }}
          >
            <Icon name="mute" size={13} />
            ミュート
          </span>
        )}
      </div>
    </div>
  );
}

const cardBox: React.CSSProperties = {
  borderRadius: "var(--radius-card)",
  border: "1px solid var(--border)",
  background: "var(--surface)",
  padding: 16,
};

const pill: React.CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: 5,
  padding: "3px 9px",
  borderRadius: "var(--radius-pill)",
  border: "1px solid var(--border)",
  background: "var(--surface)",
  fontSize: 12,
  fontWeight: 600,
  color: "var(--text-primary)",
};

function alertBox(color: string): React.CSSProperties {
  return {
    border: `1px solid ${color}`,
    borderRadius: "var(--radius-card)",
    padding: "10px 12px",
    fontSize: 13,
    lineHeight: 1.7,
    background: "var(--surface)",
    color: "var(--text-primary)",
  };
}

const inputStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "9px 10px",
  borderRadius: "var(--radius-input)",
  border: "1px solid var(--border)",
  backgroundColor: "var(--black)",
  color: "var(--text-primary)",
  fontSize: 14,
  outline: "none",
};

const labelCol: React.CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: 5,
};

const labelText: React.CSSProperties = {
  fontSize: 12,
  color: "var(--text-secondary)",
};

const rosterRow: React.CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 8,
  padding: "7px 8px",
  borderRadius: "var(--radius-control)",
  border: "1px solid var(--border)",
  background: "rgba(255,255,255,0.02)",
  flexWrap: "wrap",
};
