import React from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { Avatar } from "../components/Avatar";
import { useViewportWidth } from "../components/AppLayout";
import { ScreenNavigationProvider } from "../components/ScreenNavigation";
import { HomeScreen } from "./Home";
import { useUiStore } from "../store";
import { getAccountId, getMyProfile, listContacts, notifySpaceActive, type ContactInfo } from "../backend";
import { friendlyError, messageTime, reportQuiet } from "../format";
import { countGraphemes } from "../graphemes";
import {
  SPACE_CHAT_HISTORY_LIMIT,
  SPACE_CHAT_MAX_GRAPHEMES,
  SPACE_REACTIONS,
  type SpaceChatMessage,
  type SpaceReactionEvent,
} from "../spaceChat";
import {
  SpaceApiError,
  acceptSpacePromotion,
  cancelSpaceInvite,
  clearHostedSpacePendingRotation,
  createSpaceInvite,
  createSpaceShareLink,
  declineSpacePromotion,
  declineSpaceSpeakRequest,
  e2eeBrowserSupported,
  endSpace,
  forgetHostedSpace,
  forgetSpaceLinkMemberToken,
  forgetSpaceLinkMemberTokenIfMatches,
  generateRoomKeyHex,
  generateRotationId,
  linkSecretCommitment,
  spaceRotationTargetAccounts,
  getSpaceConfig,
  getSpaceMemberToken,
  getSpaceRoom,
  getSpaceRoster,
  getSpaceState,
  isSpaceRuntime,
  joinSpaceAsHost,
  joinSpaceWithInvite,
  joinSpaceWithLink,
  leaveSpace,
  listSpaceJoinRequests,
  openRoomKey,
  openRoomKeyForLink,
  readHostedSpaces,
  readSpaceLinkMemberToken,
  rememberSpaceLinkMemberToken,
  resolveSpaceJoinRequest,
  reuseOrGenerateLinkSecret,
  rotateSpaceKey,
  sealRoomKeyForAccount,
  sealRoomKeyForLink,
  setSpaceCohost,
  setSpacePublic,
  setSpaceSpeakRequest,
  shortAccount,
  spaceInviteLink,
  spaceJoinLink,
  stageHostedSpaceRotation,
  stepDownFromSpeaker,
  updateHostedSpaceKey,
  updateHostedSpaceLink,
  updateHostedSpaceLinkSecret,
  updateSpaceMemberRole,
  type HostedSpaceRecord,
  type SpaceJoinRequestInfo,
  type SpaceJoinResponse,
  type SpaceKeyEnvelope,
  type SpaceLinkEnvelope,
  type SpaceRole,
  type SpaceRoomView,
  type SpaceRosterResponse,
} from "../spaces";
import {
  createBackgroundScheduler,
  screenWakeLockApi,
  type ScreenWakeLockSentinelLike,
} from "../spaceBackground";
import {
  prepareAndroidSpaceMicrophone,
  requestAndroidSpaceNotificationPermission,
  stopAndroidSpaceService,
  subscribeAndroidSpaceActions,
  syncAndroidSpaceService,
} from "../spaceAndroidBridge";
import {
  SpaceAudioSession,
  type SpaceAudioParticipant,
  type SpaceCameraFacing,
  type SpaceConnectionUiState,
} from "../spaceAudio";
import {
  forgetSpaceChatHistory,
  readSpaceChatHistory,
  writeSpaceChatHistory,
} from "../spaceChatHistory";
import {
  readSpaceNoiseMode,
  writeSpaceNoiseMode,
  type SpaceNoiseMode,
} from "../spaceNoise";
import {
  clearSpaceMediaSession,
  setSpaceMediaSession,
  setSpaceMediaSessionPlaybackState,
} from "../spaceMediaSession";
import { planJoinRequestApproval } from "../spaceJoinApproval";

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
  const rotationId = generateRotationId();
  const keyHex = generateRoomKeyHex();
  const remaining = spaceRotationTargetAccounts(roster, opts.kickAccount);
  const envelopes = await sealForAccounts(roomId, newEpoch, keyHex, remaining);
  const selfEnvelopes = await sealRoomKeyForAccount(roomId, newEpoch, keyHex, hostAccount);
  // 共有 URL が発行済みなら、残るリンク参加者・今後の参加者のため新しい世代で包み直す。
  const hosted = readHostedSpaces().find(
    (r) => r.roomId === roomId && r.hostAccount === hostAccount,
  );
  const sharedLinkSecret =
    hosted?.linkToken && hosted.linkSecret && /^[0-9a-f]{64}$/.test(hosted.linkSecret)
      ? hosted.linkSecret
      : null;
  const sharedLinkCommit = sharedLinkSecret
    ? await linkSecretCommitment(sharedLinkSecret)
    : undefined;
  const linkEnvelope: SpaceLinkEnvelope | undefined = sharedLinkSecret
    ? await sealRoomKeyForLink(roomId, newEpoch, keyHex, sharedLinkSecret)
    : undefined;
  // 応答だけ失われた場合でも自分のローテーションの鍵を復元できるよう、候補の
  // 自分用ラップと要求 ID は別枠で保存する(確定済みの現在鍵は上書きしない)。
  stageHostedSpaceRotation(roomId, newEpoch, selfEnvelopes, rotationId);
  try {
    await rotateSpaceKey(roomId, {
      hostKey,
      epoch: newEpoch,
      rotationId,
      kickAccount: opts.kickAccount,
      kickMemberId: opts.kickMemberId,
      envelopes,
      ...(linkEnvelope ? { linkEnvelope } : {}),
      ...(sharedLinkCommit ? { linkCommitment: sharedLinkCommit } : {}),
    });
  } catch (e) {
    let serverRoster: SpaceRosterResponse | null = null;
    try {
      serverRoster = await getSpaceRoster(roomId, hostKey);
    } catch {
      serverRoster = null;
    }
    const sameRotation =
      serverRoster?.room.epoch === newEpoch &&
      serverRoster.room.rotationId === rotationId;
    if (serverRoster && sameRotation) {
      // サーバーでは自分のキック・世代更新が確定していた。保存済みの候補を現在の鍵にする。
      updateHostedSpaceKey(roomId, newEpoch, selfEnvelopes, rotationId);
      if (hosted?.linkToken && sharedLinkSecret) {
        updateHostedSpaceLink(
          roomId,
          serverRoster.link?.linkToken ?? hosted.linkToken,
          sharedLinkSecret,
          newEpoch,
          sharedLinkCommit,
        );
      }
      return { epoch: newEpoch, keyHex };
    }
    if (
      serverRoster &&
      (serverRoster.room.epoch > newEpoch ||
        (serverRoster.room.epoch === newEpoch && serverRoster.room.rotationId !== rotationId))
    ) {
      // 別のローテーションが確定済み。こちらが生成した鍵は配られていないので候補を破棄する。
      clearHostedSpacePendingRotation(roomId, rotationId);
      throw new Error("別の端末やタブで鍵が更新されました。最新の状態を確認して、入り直してください");
    }
    // サーバーがまだ旧世代、または確認できない。リクエストが遅れてコミットする
    // 可能性があるため候補(rotationId 付き)は保持し、状態ポーリングの回復に任せる。
    throw e;
  }
  // 送信成功(応答到着)で候補を現在の鍵へ確定する。
  updateHostedSpaceKey(roomId, newEpoch, selfEnvelopes, rotationId);
  if (hosted?.linkToken && sharedLinkSecret) {
    updateHostedSpaceLink(
      roomId,
      hosted.linkToken,
      sharedLinkSecret,
      newEpoch,
      sharedLinkCommit,
    );
  }
  return { epoch: newEpoch, keyHex };
}

export function SpaceRoomScreen() {
  const params = useParams<{ id: string }>();
  const roomId = params.id ?? "";
  const [searchParams] = useSearchParams();
  const inviteToken = searchParams.get("invite") ?? "";
  const linkTokenParam = searchParams.get("link") ?? "";
  const linkSecretParam = (searchParams.get("k") ?? "").toLowerCase();
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const setSpaceActive = useUiStore((s) => s.setSpaceActive);
  const mobile = useViewportWidth() < 688;

  const [phase, setPhase] = React.useState<Phase>("loading");
  // スペース内タイムライン表示。SpaceRoom はマウントしたままにし、音声・接続を維持する。
  const [showTimeline, setShowTimeline] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState("");
  const [endedReason, setEndedReason] = React.useState("スペースは終了しました");
  const [room, setRoom] = React.useState<SpaceRoomView | null>(null);
  const [role, setRole] = React.useState<SpaceRole>("listener");
  const [displayName, setDisplayName] = React.useState("");
  const [epoch, setEpoch] = React.useState(0);
  const [hostKey, setHostKey] = React.useState<string | null>(null);
  const [cohost, setCohost] = React.useState(false);
  const [memberToken, setMemberToken] = React.useState("");
  const [participants, setParticipants] = React.useState<SpaceAudioParticipant[]>([]);
  const [connection, setConnection] = React.useState<SpaceConnectionUiState>("disconnected");
  const [audioBlocked, setAudioBlocked] = React.useState(false);
  /** OS のメディア通知などからローカル音声出力だけを一時停止しているか。 */
  const [audioPaused, setAudioPaused] = React.useState(false);
  const [e2eeEnabled, setE2eeEnabled] = React.useState(false);
  const [encryptionError, setEncryptionError] = React.useState("");
  const [keyNudge, setKeyNudge] = React.useState(0);
  const [micBusy, setMicBusy] = React.useState(false);
  const [localMicActive, setLocalMicActive] = React.useState(false);
  /** prepareAndroidSpaceMicrophone 完了〜マイク公開完了の過渡期に FGS が降格されないよう保護する。 */
  const [micPreparing, setMicPreparing] = React.useState(false);
  const [cameraBusy, setCameraBusy] = React.useState(false);
  const [cameraFacing, setCameraFacing] = React.useState<SpaceCameraFacing>("user");
  const [noiseMode, setNoiseMode] = React.useState<SpaceNoiseMode>(() => readSpaceNoiseMode());
  const [noiseBusy, setNoiseBusy] = React.useState(false);
  const [roster, setRoster] = React.useState<SpaceRosterResponse | null>(null);
  const [joinRequests, setJoinRequests] = React.useState<SpaceJoinRequestInfo[]>([]);
  const [publicBusy, setPublicBusy] = React.useState(false);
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
  const [shareLink, setShareLink] = React.useState("");
  const [shareLinkBusy, setShareLinkBusy] = React.useState(false);
  const [speakRequested, setSpeakRequested] = React.useState(false);
  const [promoteRequested, setPromoteRequested] = React.useState(false);
  const [promoteBusy, setPromoteBusy] = React.useState(false);
  const [speakBusy, setSpeakBusy] = React.useState(false);
  const [roleSwitching, setRoleSwitching] = React.useState(false);
  const [chatMessages, setChatMessages] = React.useState<SpaceChatMessage[]>([]);
  const [myAccount, setMyAccount] = React.useState("");
  const [chatDraft, setChatDraft] = React.useState("");
  const [chatSending, setChatSending] = React.useState(false);
  const [chatError, setChatError] = React.useState("");
  const [reactions, setReactions] = React.useState<
    Array<SpaceReactionEvent & { key: string; expiresAt: number }>
  >([]);

  const sessionRef = React.useRef<SpaceAudioSession | null>(null);
  const leaveRoomRef = React.useRef<() => void>(() => {});
  const localMicActiveRef = React.useRef(false);
  localMicActiveRef.current = localMicActive;
  // レンダー時の state 同期に頼らず、準備開始〜終了を同期的に追跡する
  // (Android の権限確認待ちの間に通知からミュートされた場合も取りこぼさない)。
  const micPreparingRef = React.useRef(false);
  const micMuteRequestedRef = React.useRef(false);
  const audioPausedRef = React.useRef(false);
  const epochRef = React.useRef(0);
  const keyRef = React.useRef("");
  const hostAccountRef = React.useRef("");
  const lastKeyNudgeRef = React.useRef(0);
  const roleRef = React.useRef<SpaceRole>("listener");
  const cohostRef = React.useRef(false);
  const roleSwitchingRef = React.useRef(false);
  const viaLinkRef = React.useRef(false);
  const linkSecretRef = React.useRef("");
  const wsUrlRef = React.useRef("");
  const memberTokenRef = React.useRef("");
  const chatListRef = React.useRef<HTMLDivElement | null>(null);
  const chatMessagesRef = React.useRef<SpaceChatMessage[]>([]);
  const myAccountRef = React.useRef("");
  /** 入室のたびに進める世代。古い非同期処理の結果を新しいルームへ持ち込まない。 */
  const roomGenRef = React.useRef(0);
  /** 退出処理の多重実行を防ぐ。 */
  const leavingRef = React.useRef(false);
  /** 共有 URL の発行・作り直しを直列化する(並行実行でリンク秘密と封筒が食い違わないように)。 */
  const shareLinkChainRef = React.useRef<Promise<void>>(Promise.resolve());
  const shareLinkInflightRef = React.useRef(0);
  const shareLinkRepairAtRef = React.useRef(0);
  const actionBusyRef = React.useRef<string | null>(null);
  const approveJoinRequestInflightRef = React.useRef<Set<string>>(new Set());
  /** 最新の roster(自動承認で既存メンバーの招待トークンを晒さない判定に使う)。 */
  const rosterRef = React.useRef<SpaceRosterResponse | null>(null);
  /** 自動承認が一時的に失敗したリクエストの再試行時刻。 */
  const autoJoinRetryAfterRef = React.useRef<Map<string, number>>(new Map());
  const roomPublic = room?.public === true;

  React.useEffect(() => {
    actionBusyRef.current = actionBusy;
  }, [actionBusy]);

  const pushReaction = React.useCallback((reaction: SpaceReactionEvent) => {
    const key = `${reaction.from}:${reaction.id}:${reaction.at}`;
    setReactions((prev) => [
      ...prev.slice(-15),
      { ...reaction, key, expiresAt: Date.now() + 3600 },
    ]);
  }, []);

  /** チャットを 1 件足し、同じタブの履歴にも残す(退出・再入室時の表示用)。 */
  const appendChatMessage = React.useCallback(
    (message: SpaceChatMessage) => {
      const key = `${message.from}:${message.id}`;
      const prev = chatMessagesRef.current;
      if (prev.some((m) => `${m.from}:${m.id}` === key)) return;
      const next = [...prev, message].slice(-SPACE_CHAT_HISTORY_LIMIT);
      chatMessagesRef.current = next;
      setChatMessages(next);
      const account = myAccountRef.current;
      if (account) writeSpaceChatHistory(account, roomId, next);
    },
    [roomId],
  );

  /** ルーム終了・退出させられたときに、そのタブの履歴を消す。 */
  const clearChatHistory = React.useCallback(() => {
    const account = myAccountRef.current;
    if (account) {
      forgetSpaceChatHistory(account, roomId);
      forgetSpaceLinkMemberToken(account, roomId);
    }
    chatMessagesRef.current = [];
    setChatMessages([]);
  }, [roomId]);

  // リアクションは数秒で自動的に消す。
  React.useEffect(() => {
    if (reactions.length === 0) return;
    const timers = reactions.map((r) =>
      window.setTimeout(
        () => setReactions((prev) => prev.filter((x) => x.key !== r.key)),
        Math.max(0, r.expiresAt - Date.now()),
      ),
    );
    return () => {
      for (const t of timers) window.clearTimeout(t);
    };
  }, [reactions]);

  // チャットの新着で一番下へスクロールする。
  React.useEffect(() => {
    const el = chatListRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [chatMessages, showTimeline]);

  // 入室(招待リンク / 共有URL / ホスト再入室 / 招待なしの案内)。
  React.useEffect(() => {
    let alive = true;
    let session: SpaceAudioSession | null = null;
    // この入室処理が発行・獲得したメンバートークン。後片付けをこの効果の分だけに
    // 限定する(旧効果が新しい入室の席を消さない)。
    let joinedToken: string | null = null;
    let leaveSent = false;
    // この入室処理が viaLink で獲得したトークン(退出成功後に保存トークンを削除する)。
    let viaLinkToken: string | null = null;
    const sendLeave = () => {
      if (leaveSent || !joinedToken) return;
      leaveSent = true;
      const token = joinedToken;
      const account = myAccountRef.current;
      const linkMember = viaLinkToken === token;
      void leaveSpace(roomId, token)
        .then(() => {
          // 退出がサーバーに届いたときだけ保存トークンを忘れる。失敗時に消すと
          // メンバー登録が残ったまま member_token_required で再入室できなくなる。
          if (linkMember && account) {
            forgetSpaceLinkMemberTokenIfMatches(account, roomId, token);
          }
        })
        .catch((e) => reportQuiet("space leave", e, "debug"));
    };

    roomGenRef.current += 1;
    shareLinkChainRef.current = Promise.resolve();
    shareLinkRepairAtRef.current = 0;
    leavingRef.current = false;
    setActionBusy(null);
    setInviteBusy(false);
    setSpeakBusy(false);
    setMicBusy(false);
    setLocalMicActive(false);
    setMicPreparing(false);
    micPreparingRef.current = false;
    setCameraBusy(false);
    setCameraFacing("user");
    setPhase("loading");
    setShowTimeline(false);
    setErrorMsg("");
    setEndedReason("スペースは終了しました");
    setEncryptionError("");
    setParticipants([]);
    setRoster(null);
    rosterRef.current = null;
    setJoinRequests([]);
    setPublicBusy(false);
    setLastInvite(null);
    setInviteError("");
    setConnection("disconnected");
    setAudioBlocked(false);
    audioPausedRef.current = false;
    setAudioPaused(false);
    setE2eeEnabled(false);
    setHostKey(null);
    setMemberToken("");
    setRole("listener");
    setCohost(false);
    setShareLink("");
    setShareLinkBusy(false);
    setSpeakRequested(false);
    setPromoteRequested(false);
    setPromoteBusy(false);
    setRoleSwitching(false);
    chatMessagesRef.current = [];
    setChatMessages([]);
    myAccountRef.current = "";
    setMyAccount("");
    setChatDraft("");
    setChatSending(false);
    setChatError("");
    setReactions([]);
    roleRef.current = "listener";
    cohostRef.current = false;
    roleSwitchingRef.current = false;
    viaLinkRef.current = false;
    linkSecretRef.current = "";
    wsUrlRef.current = "";
    memberTokenRef.current = "";
    lastKeyNudgeRef.current = 0;
    sessionRef.current = null;

    if (!roomId) {
      setErrorMsg("スペース ID が不正です");
      setPhase("error");
      return;
    }
    if (!isSpaceRuntime()) {
      setErrorMsg(
        "音声スペースは Web 版と Android アプリ版で利用できます。ブラウザ版の kamelio を開くか、Android アプリ版をご利用ください。",
      );
      setPhase("error");
      return;
    }
    if (!e2eeBrowserSupported()) {
      setErrorMsg(
        "このブラウザは音声スペースに対応していません。Chrome または Edge の最新版でお試しください。",
      );
      setPhase("error");
      return;
    }

    (async () => {
      const config = await getSpaceConfig();
      if (!alive) return;
      if (!config.enabled) {
        throw new Error("現在の接続先では音声スペースを利用できません");
      }
      const account = await getAccountId();
      if (!alive) return;
      if (!account) throw new Error("アカウントを読み込めませんでした。サインインし直してください");
      myAccountRef.current = account;
      const profile = await getMyProfile().catch(() => null);
      if (!alive) return;
      const myAvatar =
        profile?.avatar && profile.avatar.length <= 400 && profile.avatar.startsWith("km1|image/")
          ? profile.avatar
          : "";

      let join: SpaceJoinResponse;
      let keyHex: string;
      let joinedAsHost = false;
      let joinedViaLink = false;

      if (inviteToken) {
        join = await joinSpaceWithInvite(roomId, inviteToken, account, myAvatar);
        joinedToken = join.memberToken;
        if (!alive) {
          // 応答到着前に画面を離れた場合も、発行された席を残さない。
          sendLeave();
          return;
        }
        // 参加 API が成功した時点で席は発行済み。鍵の復号や接続に失敗しても
        // 後片付けできるよう先に記録する。
        memberTokenRef.current = join.memberToken;
        if (!join.envelopes || join.envelopes.length === 0) {
          throw new Error("まだ参加の準備ができていません。ホストに確認してください");
        }
        keyHex = await openRoomKey(roomId, join.epoch, join.hostAccount, join.envelopes);
        if (!alive) return;
      } else {
        let hosted: HostedSpaceRecord | undefined = readHostedSpaces().find(
          (r) => r.roomId === roomId && r.hostAccount === account,
        );
        if (hosted) {
          join = await joinSpaceAsHost(roomId, hosted.hostKey, myAvatar);
          joinedToken = join.memberToken;
          if (!alive) {
            sendLeave();
            return;
          }
          memberTokenRef.current = join.memberToken;
          joinedAsHost = true;
          let opened: string | null = null;
          // 確定済みの現在鍵: 世代と要求 ID が一致する(またはどちらも旧形式で無い)ときだけ使う。
          const keyMatchesServer =
            (!!hosted.rotationId &&
              !!join.room.rotationId &&
              hosted.rotationId === join.room.rotationId) ||
            (!hosted.rotationId && !join.room.rotationId);
          if (hosted.epoch === join.epoch && hosted.selfEnvelopes.length > 0 && keyMatchesServer) {
            try {
              opened = await openRoomKey(roomId, join.epoch, account, hosted.selfEnvelopes);
            } catch (e) {
              reportQuiet("space open own key", e, "debug");
            }
          }
          // 応答だけ失われたローテーション: サーバーの世代と要求 ID が一致する候補だけを確定する。
          const pendingRotation = hosted.pendingRotation;
          if (
            !opened &&
            pendingRotation &&
            join.room.rotationId &&
            pendingRotation.epoch === join.epoch &&
            pendingRotation.rotationId === join.room.rotationId &&
            pendingRotation.selfEnvelopes.length > 0
          ) {
            try {
              const nextKey = await openRoomKey(
                roomId,
                pendingRotation.epoch,
                account,
                pendingRotation.selfEnvelopes,
              );
              if (!alive) return;
              updateHostedSpaceKey(
                roomId,
                pendingRotation.epoch,
                pendingRotation.selfEnvelopes,
                pendingRotation.rotationId,
              );
              opened = nextKey;
            } catch (e) {
              reportQuiet("space open staged own key", e, "debug");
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
        } else if (linkTokenParam) {
          if (!/^[0-9a-f]{64}$/.test(linkSecretParam)) {
            throw new Error("参加URLが不完全です。共有されたURLをそのまま開いてください");
          }
          const guestName = (profile?.name || "").trim() || `ゲスト ${shortAccount(account)}`;
          const savedMemberToken = readSpaceLinkMemberToken(account, roomId);
          const joinByLink = (memberToken?: string) =>
            joinSpaceWithLink(roomId, {
              link: linkTokenParam,
              account,
              name: guestName,
              avatar: myAvatar,
              ...(memberToken ? { memberToken } : {}),
            });
          try {
            join = await joinByLink(savedMemberToken || undefined);
          } catch (e) {
            // 保存済みトークンが古い(別タブで再接続済み等)ときは一度だけ外して試す。
            if (
              savedMemberToken &&
              e instanceof SpaceApiError &&
              (e.code === "member_invalid" || e.code === "member_token_required")
            ) {
              forgetSpaceLinkMemberToken(account, roomId);
              join = await joinByLink();
            } else {
              throw e;
            }
          }
          joinedToken = join.memberToken;
          viaLinkToken = join.memberToken;
          rememberSpaceLinkMemberToken(account, roomId, join.memberToken);
          if (!alive) {
            // 応答到着前に画面を離れた場合も、発行された viaLink 席を残さない。
            sendLeave();
            return;
          }
          // 参加 API が成功した時点で席とメンバートークンは発行/ローテーション済み。
          // 鍵オープン失敗など以降の中断でも /leave できるよう先に記録する。
          viaLinkRef.current = true;
          memberTokenRef.current = join.memberToken;
          if (!join.linkEnvelope) {
            throw new Error("参加 URL の準備ができていません。ホストに新しい URL を確認してください");
          }
          keyHex = await openRoomKeyForLink(
            roomId,
            join.epoch,
            join.hostAccount,
            linkSecretParam,
            join.linkEnvelope,
          );
          if (!alive) return;
          linkSecretRef.current = linkSecretParam;
          joinedViaLink = true;
        } else {
          const pub = await getSpaceRoom(roomId);
          if (!alive) return;
          setRoom(pub.room);
          setPhase("prejoin");
          return;
        }
      }
      if (!alive) return;

      const nextHostKey = joinedAsHost && !inviteToken
        ? readHostedSpaces().find((r) => r.roomId === roomId)?.hostKey ?? null
        : null;

      setMyAccount(account);
      // 同じタブで前に見ていた履歴を、参加に成功した(まだ開いている)ルームでのみ戻す。
      const restored = readSpaceChatHistory(account, roomId);
      if (restored.length > 0) {
        chatMessagesRef.current = restored;
        setChatMessages(restored);
      }

      setRoom(join.room);
      roleRef.current = join.role;
      cohostRef.current = join.cohost === true;
      viaLinkRef.current = joinedViaLink || join.viaLink === true;
      wsUrlRef.current = join.wsUrl;
      setRole(join.role);
      setCohost(join.cohost === true);
      setDisplayName(join.name);
      setEpoch(join.epoch);
      setSpeakRequested(join.speakRequested === true);
      setPromoteRequested(join.role === "listener" && join.promoteRequested === true);
      if (viaLinkRef.current && linkTokenParam && linkSecretRef.current) {
        setShareLink(spaceJoinLink(roomId, linkTokenParam, linkSecretRef.current));
      }
      epochRef.current = join.epoch;
      keyRef.current = keyHex;
      hostAccountRef.current = join.hostAccount;
      memberTokenRef.current = join.memberToken;
      setMemberToken(join.memberToken);
      setHostKey(nextHostKey);
      setPhase("joining");

      session = new SpaceAudioSession({
        roomId,
        role: join.role,
        identity: join.identity,
        name: join.name,
        account,
        avatar: join.avatar || myAvatar,
        noiseMode: readSpaceNoiseMode(),
        cohost: join.cohost === true,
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
          onChat: (message) => {
            if (alive) appendChatMessage(message);
          },
          onReaction: (reaction) => {
            if (alive) pushReaction(reaction);
          },
          onHostMuted: () => {
            if (alive) showToast("ホストによりマイクがミュートされました");
          },
          onNoiseFallback: () => {
            if (alive) showToast("強めのノイズキャンセルを開始できませんでした。標準の抑制で続けます");
          },
          onLocalMediaError: (kind, err) => {
            if (!alive) return;
            showToast(
              friendlyError(
                err,
                kind === "mic"
                  ? "マイクを再接続できませんでした。もう一度マイクをオンにしてください"
                  : "カメラを再接続できませんでした。もう一度カメラをオンにしてください",
              ),
            );
          },
          onLocalMicActiveChange: (active) => {
            if (alive) setLocalMicActive(active);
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
          if (sessionRef.current === session) sessionRef.current = null;
          throw new Error(`音声スペースに接続できませんでした: ${friendlyError(e, "接続に失敗しました")}`);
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
      // 参加 API が成功した後に鍵の復号・接続などで失敗した場合も席を残さない。
      if (joinedToken) {
        const token = joinedToken;
        const ownsRef = memberTokenRef.current === token;
        sendLeave();
        if (ownsRef) {
          memberTokenRef.current = "";
          viaLinkRef.current = false;
        }
        if (viaLinkToken) {
          // sendLeave が成功時に保存トークンを消すため、ここでは先に破棄しない。
          viaLinkToken = null;
        }
      }
      if (!alive) return;
      if (e instanceof SpaceApiError && (e.code === "room_ended" || e.code === "room_not_found")) {
        forgetHostedSpace(roomId);
        clearChatHistory();
      } else if (e instanceof SpaceApiError && (e.code === "link_banned" || e.code === "invite_invalid")) {
        clearChatHistory();
      }
      setErrorMsg(friendlyError(e, "スペースに参加できませんでした"));
      setPhase("error");
    });

    return () => {
      alive = false;
      // 入室処理・ハンドラの古い非同期結果を新しいルームやアンマウント後へ持ち込まない。
      roomGenRef.current += 1;
      keyRef.current = "";
      epochRef.current = 0;
      linkSecretRef.current = "";
      // 退出ボタン以外の画面移動・アンマウントでも、この入室で獲得した席を解放する
      // (退出ボタンで先に退出済みなら memberTokenRef が空なので二重送信しない)。
      if (joinedToken && memberTokenRef.current === joinedToken) {
        sendLeave();
        memberTokenRef.current = "";
        viaLinkRef.current = false;
      }
      if (viaLinkToken) {
        // 退出成功時は sendLeave 側で保存トークンを消す(失敗時は再入室用に残す)。
        viaLinkToken = null;
      }
      memberTokenRef.current = "";
      const s = sessionRef.current;
      sessionRef.current = null;
      if (s) void s.disconnect();
    };
  }, [roomId, inviteToken, linkTokenParam, linkSecretParam, pushReaction, showToast, appendChatMessage, clearChatHistory]);

  const managerCredential = hostKey ?? (cohost && memberToken ? memberToken : "");

  const refreshRoster = React.useCallback(async (expectedGen?: number) => {
    if (!managerCredential) return;
    const gen = expectedGen ?? roomGenRef.current;
    try {
      const r = await getSpaceRoster(roomId, managerCredential);
      if (roomGenRef.current !== gen) return;
      rosterRef.current = r;
      setRoster(r);
      setRoom(r.room);
    } catch (e) {
      reportQuiet("space roster", e, "debug");
    }
  }, [roomId, managerCredential]);

  const toggleRoomPublic = async () => {
    if (!hostKey || publicBusy) return;
    const gen = roomGenRef.current;
    const next = !roomPublic;
    setPublicBusy(true);
    try {
      const res = await setSpacePublic(roomId, hostKey, next);
      if (roomGenRef.current !== gen) return;
      setRoom(res.room);
      if (!next) setJoinRequests([]);
      showToast(next ? "公開スペース一覧に掲載しました" : "公開スペース一覧から外しました");
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "公開設定を変更できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setPublicBusy(false);
    }
  };

  const approveJoinRequestCore = React.useCallback(
    async (
      req: SpaceJoinRequestInfo,
      auto: boolean,
    ): Promise<"approved" | "denied" | "skipped" | "failed"> => {
      if (!hostKey) return "skipped";
      // roster 未取得の間は既存メンバーかを判別できないため承認しない
      // (既存の話者・共同ホストの招待トークン再発行を防ぐ)。
      const currentRoster = rosterRef.current;
      if (!currentRoster) {
        if (!auto) showToast("メンバー一覧の取得中です。しばらくしてからお試しください");
        return "skipped";
      }
      const approvalPlan = planJoinRequestApproval(currentRoster, req.account);
      if (approvalPlan.kind === "existing-member") {
        // 既存メンバーのリクエストはサーバーが受付時に拒否する(受付後にメンバーに
        // なった競合分もここで除外する)。既存メンバーの再接続は元の招待/共有 URL へ。
        setJoinRequests((cur) => cur.filter((x) => x.account !== req.account));
        if (!auto) showToast("この相手はすでにメンバーです（再接続は元の招待または参加 URL から）");
        return "skipped";
      }
      if (approvalPlan.kind === "existing-invite-skip") {
        // スピーカー招待などの既存招待を公開参加リクエストの承認でリスナー招待に
        // 上書きしない(元の招待リンクと役割を保持する)。リスナー招待なら既存の
        // トークンをそのまま使って参加させる(以前の承認が未参加のまま残った場合等)。
        setJoinRequests((cur) => cur.filter((x) => x.account !== req.account));
        if (!auto) {
          showToast(
            "この相手には既存の招待があります。既存の招待リンクを使うか、招待を取り消してから承認してください",
          );
        }
        return "skipped";
      }
      if (approveJoinRequestInflightRef.current.has(req.requestId)) return "skipped";
      const gen = roomGenRef.current;
      const epochNow = epochRef.current;
      const keyHex = keyRef.current;
      if (!epochNow || !keyHex) {
        if (!auto) showToast("ルーム鍵の準備ができるまでお待ちください");
        return "skipped";
      }
      approveJoinRequestInflightRef.current.add(req.requestId);
      if (!auto) {
        actionBusyRef.current = `joinreq:${req.requestId}`;
        setActionBusy(`joinreq:${req.requestId}`);
      }
      let createdInviteToken: string | null = null;
      try {
        let inviteTokenForApproval =
          approvalPlan.kind === "reuse-listener-invite" ? approvalPlan.inviteToken : "";
        if (!inviteTokenForApproval) {
          const envelopes = await sealRoomKeyForAccount(roomId, epochNow, keyHex, req.account);
          if (roomGenRef.current !== gen) return "skipped";
          const inv = await createSpaceInvite(roomId, {
            hostKey,
            account: req.account,
            role: "listener",
            name: req.name,
            envelopes,
            // 以前の画面離脱などでメンバー登録が残っている場合も、その役割を
            // 変えずに再接続できるよう既存招待を使い回す。
            keepJoinedRole: true,
          });
          createdInviteToken = inv.inviteToken;
          inviteTokenForApproval = inv.inviteToken;
          if (roomGenRef.current !== gen) {
            const unusedInvite = createdInviteToken;
            createdInviteToken = null;
            void cancelSpaceInvite(roomId, {
              hostKey,
              account: req.account,
              inviteToken: unusedInvite,
            }).catch((err) => reportQuiet("space cancel unused invite", err, "debug"));
            return "skipped";
          }
        }
        await resolveSpaceJoinRequest(roomId, {
          hostKey,
          requestId: req.requestId,
          action: "approve",
          inviteToken: inviteTokenForApproval,
        });
        createdInviteToken = null;
        if (roomGenRef.current !== gen) return "skipped";
        setJoinRequests((cur) =>
          cur.filter((x) => x.requestId !== req.requestId && x.account !== req.account),
        );
        if (!auto) showToast(`${req.name} さんの参加を承認しました`);
        await refreshRoster(gen);
        return "approved";
      } catch (e) {
        const failedInviteToken = createdInviteToken;
        createdInviteToken = null;
        if (failedInviteToken) {
          // リクエスト失効・別タブ処理済みなどで承認できなかった場合、作成済みの
          // 招待が未使用のまま席と封筒容量を占め続けないよう取り消す(承認済みの
          // リクエストが参照している招待はサーバー側が残す)。
          void cancelSpaceInvite(roomId, {
            hostKey,
            account: req.account,
            inviteToken: failedInviteToken,
          }).catch((err) => reportQuiet("space cancel failed invite", err, "debug"));
        }
        if (roomGenRef.current !== gen) return "skipped";
        if (
          e instanceof SpaceApiError &&
          [
            "listener_full",
            "bad_account",
            "invite_self",
            "member_role_locked",
            "member_link_exists",
            "already_member",
          ].includes(e.code)
        ) {
          await resolveSpaceJoinRequest(roomId, {
            hostKey,
            requestId: req.requestId,
            action: "deny",
          }).catch(() => undefined);
          if (roomGenRef.current !== gen) return "skipped";
          setJoinRequests((cur) =>
            cur.filter((x) => x.requestId !== req.requestId && x.account !== req.account),
          );
          if (!auto) showToast(friendlyError(e, "参加リクエストを承認できませんでした"));
          else reportQuiet("space auto approve denied", e, "debug");
          return "denied";
        }
        if (!auto) showToast(friendlyError(e, "参加リクエストを承認できませんでした"));
        else reportQuiet("space auto approve", e, "debug");
        return "failed";
      } finally {
        approveJoinRequestInflightRef.current.delete(req.requestId);
        if (!auto && roomGenRef.current === gen) {
          actionBusyRef.current = null;
          setActionBusy(null);
        }
      }
    },
    [hostKey, refreshRoster, roomId, showToast],
  );

  const approveJoinRequest = async (req: SpaceJoinRequestInfo) => {
    if (!hostKey || actionBusy || approveJoinRequestInflightRef.current.size > 0) return;
    if (!rosterRef.current) {
      showToast("メンバー一覧を取得してから承認してください");
      void refreshRoster();
      return;
    }
    await approveJoinRequestCore(req, false);
  };

  const denyJoinRequest = async (req: SpaceJoinRequestInfo) => {
    if (!hostKey || actionBusy) return;
    const gen = roomGenRef.current;
    setActionBusy(`joinreq:${req.requestId}`);
    try {
      await resolveSpaceJoinRequest(roomId, {
        hostKey,
        requestId: req.requestId,
        action: "deny",
      });
      if (roomGenRef.current !== gen) return;
      setJoinRequests((cur) =>
        cur.filter((x) => x.requestId !== req.requestId && x.account !== req.account),
      );
      showToast(`${req.name} さんの参加リクエストを断りました`);
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "参加リクエストを処理できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const issueShareLink = React.useCallback(
    (reissue: boolean): Promise<string | null> => {
      if (!hostKey) return Promise.resolve(null);
      const gen = roomGenRef.current;
      const targetRoom = roomId;
      const currentHostKey = hostKey;
      shareLinkInflightRef.current += 1;
      const releaseInflight = () => {
        shareLinkInflightRef.current = Math.max(0, shareLinkInflightRef.current - 1);
      };
      const task = shareLinkChainRef.current
        .catch(() => undefined)
        .then(async (): Promise<string | null> => {
          if (roomGenRef.current !== gen) return null;
          // 実際に発行する時点の鍵・世代を使う(古い呼び出しが直列待ちの後で
          // 前の世代の鍵を包まないように)。
          const keyHex = keyRef.current;
          const epochNow = epochRef.current;
          const hostAcc = hostAccountRef.current;
          if (!keyHex || !hostAcc || !epochNow) return null;
          const hosted = readHostedSpaces().find(
            (r) => r.roomId === targetRoom && r.hostAccount === hostAcc,
          );
          // リンクを作り直してもリンク鍵は維持する(接続中のリンク参加者が次の世代も復号できる)。
          const secret = reuseOrGenerateLinkSecret(hosted?.linkSecret);
          const commitment = await linkSecretCommitment(secret);
          // リクエスト前に秘密とコミットメントを保存し、応答消失後の再試行・
          // 並行呼び出しでもサーバーの封筒と手元の URL が同じ秘密になるようにする。
          updateHostedSpaceLinkSecret(targetRoom, secret, commitment);
          const envelope = await sealRoomKeyForLink(targetRoom, epochNow, keyHex, secret);
          if (roomGenRef.current !== gen) return null;
          if (epochRef.current !== epochNow || keyRef.current !== keyHex) return null;
          const res = await createSpaceShareLink(targetRoom, {
            hostKey: currentHostKey,
            epoch: epochNow,
            envelope,
            newToken: reissue,
            commitment,
          });
          // 応答が返ったら、待つ間に世代が進んでいてもサーバーが確定した
          // トークンと秘密を保存する(再発行が成功していれば URL は有効なまま)。
          updateHostedSpaceLink(targetRoom, res.linkToken, secret, res.epoch, commitment);
          if (roomGenRef.current !== gen) return null;
          return spaceJoinLink(targetRoom, res.linkToken, secret);
        });
      task.then(releaseInflight, releaseInflight);
      shareLinkChainRef.current = task.then(
        () => undefined,
        () => undefined,
      );
      return task;
    },
    [roomId, hostKey],
  );

  // 入室後の状態ポーリング: 終了・キック・鍵の世代更新を受け取る。
  // モバイルブラウザのバックグラウンドでも間引かれにくい Worker タイマーを使う。
  React.useEffect(() => {
    if (phase !== "in-room" || !roomId || !memberToken) return;
    let alive = true;
    const scheduler = createBackgroundScheduler();
    let cancelTimer: (() => void) | null = null;

    const finish = (reason: string) => {
      if (!alive) return;
      const tokenToLeave = memberTokenRef.current;
      roomGenRef.current += 1;
      keyRef.current = "";
      epochRef.current = 0;
      linkSecretRef.current = "";
      memberTokenRef.current = "";
      if (tokenToLeave) {
        // 終了・キック・権限無効で画面を閉じる場合も、残っていれば席を解放する。
        void leaveSpace(roomId, tokenToLeave).catch((e) =>
          reportQuiet("space leave on finish", e, "debug"),
        );
      }
      roleSwitchingRef.current = false;
      setSpeakRequested(false);
      clearChatHistory();
      // 終了検知で画面を閉じる場合も、ホスト記録(hostKey を含む)を残さない。
      forgetHostedSpace(roomId);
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
          const hostedStart = readHostedSpaces().find(
            (x) => x.roomId === roomId && x.hostAccount === hostAccountRef.current,
          );
          const r = await getSpaceRoster(roomId, hostKey);
          if (!alive) return;
          // 待つ間にローカルでローテーション等が進んだ場合、古い応答で
          // 画面や hosted 記録を巻き戻さない(次回のポーリングに任せる)。
          if (r.room.epoch >= epochRef.current) {
            rosterRef.current = r;
            setRoster(r);
            setRoom(r.room);
            if (!r.room.active) {
              finish("ホストがスペースを終了しました");
              return;
            }
            let hosted = readHostedSpaces().find(
              (x) => x.roomId === roomId && x.hostAccount === hostAccountRef.current,
            );
            const hostedChangedDuring =
              hostedStart?.linkToken !== hosted?.linkToken ||
              hostedStart?.linkEpoch !== hosted?.linkEpoch ||
              hostedStart?.linkSecret !== hosted?.linkSecret ||
              hostedStart?.linkCommit !== hosted?.linkCommit;
            if (r.link && hosted?.linkSecret && /^[0-9a-f]{64}$/.test(hosted.linkSecret)) {
              const linkSecret = hosted.linkSecret;
              const hostedCommit = hosted.linkCommit;
              if (
                hostedCommit &&
                r.link.commitment &&
                /^[0-9a-f]{64}$/.test(r.link.commitment) &&
                r.link.commitment !== hostedCommit
              ) {
                // 別タブ等が別のリンク秘密で封筒を上書きしている。手元の秘密で作り直す。
                if (
                  shareLinkInflightRef.current === 0 &&
                  Date.now() - shareLinkRepairAtRef.current > 10_000
                ) {
                  shareLinkRepairAtRef.current = Date.now();
                  void issueShareLink(true)
                    .then((link) => {
                      if (alive && link) setShareLink(link);
                    })
                    .catch((e) => reportQuiet("space share link repair", e, "warn"));
                }
              } else if (
                shareLinkInflightRef.current === 0 &&
                !hostedChangedDuring &&
                (hosted.linkToken !== r.link.linkToken || hosted.linkEpoch !== r.link.epoch)
              ) {
                // サーバー側のトークン・世代に合わせる(秘密は手元の有効なもの)。
                updateHostedSpaceLink(
                  roomId,
                  r.link.linkToken,
                  linkSecret,
                  r.link.epoch,
                  hostedCommit,
                );
                hosted = { ...hosted, linkToken: r.link.linkToken, linkEpoch: r.link.epoch };
                if (r.link.epoch === epochRef.current) {
                  setShareLink(spaceJoinLink(roomId, r.link.linkToken, linkSecret));
                }
              }
            }
            if (r.room.epoch > epochRef.current) {
              let recovered = false;
              // 確定済みの現在鍵、または応答だけ失われた自分のローテーション候補から、
              // サーバーの世代と要求 ID が一致するものだけを開く。
              const pendingRotation = hosted?.pendingRotation;
              const candidates: Array<{
                epoch: number;
                envelopes: SpaceKeyEnvelope[];
                rotationId?: string;
                pending: boolean;
              }> = [];
              if (
                hosted &&
                hosted.epoch === r.room.epoch &&
                hosted.selfEnvelopes.length > 0 &&
                ((!!hosted.rotationId && r.room.rotationId === hosted.rotationId) ||
                  (!hosted.rotationId && !r.room.rotationId))
              ) {
                candidates.push({
                  epoch: hosted.epoch,
                  envelopes: hosted.selfEnvelopes,
                  rotationId: hosted.rotationId,
                  pending: false,
                });
              }
              if (
                pendingRotation &&
                r.room.rotationId &&
                pendingRotation.epoch === r.room.epoch &&
                pendingRotation.rotationId === r.room.rotationId &&
                pendingRotation.selfEnvelopes.length > 0
              ) {
                candidates.push({
                  epoch: pendingRotation.epoch,
                  envelopes: pendingRotation.selfEnvelopes,
                  rotationId: pendingRotation.rotationId,
                  pending: true,
                });
              }
              for (const candidate of candidates) {
                try {
                  const nextKey = await openRoomKey(
                    roomId,
                    candidate.epoch,
                    hostAccountRef.current,
                    candidate.envelopes,
                  );
                  if (!alive) return;
                  const s = sessionRef.current;
                  if (s) await s.updateKey(nextKey);
                  if (!alive) return;
                  if (candidate.pending) {
                    updateHostedSpaceKey(
                      roomId,
                      candidate.epoch,
                      candidate.envelopes,
                      candidate.rotationId,
                    );
                  }
                  keyRef.current = nextKey;
                  epochRef.current = r.room.epoch;
                  setEpoch(r.room.epoch);
                  setEncryptionError("");
                  setKeyNudge(0);
                  recovered = true;
                  break;
                } catch (e) {
                  reportQuiet("space host key recovery", e, "warn");
                }
              }
              if (!recovered) {
                setEncryptionError(
                  "別のタブで鍵が更新されました。最新の状態にするには入り直してください。",
                );
              }
            } else if (r.room.epoch === epochRef.current) {
              setEncryptionError((prev) =>
                prev.startsWith("別のタブで鍵が更新されました") ||
                prev ===
                  "別の端末やタブで鍵が更新されました。最新の状態を確認して、入り直してください"
                  ? ""
                  : prev,
              );
            }
          }
        } else {
          const st = await getSpaceState(roomId, memberToken, epochRef.current);
          if (!alive) return;
          if (!st.active || st.ended) {
            finish("スペースが終了しました");
            return;
          }
          // 役割の切り替え中(挙手の承認や自主降格)は、状態の適用を次のポーリングに回す。
          if (!roleSwitchingRef.current) {
            if (typeof st.speakRequested === "boolean") {
              setSpeakRequested(st.speakRequested);
            }
            if (typeof st.promoteRequested === "boolean") {
              setPromoteRequested(st.promoteRequested && roleRef.current === "listener");
            }
            // ホストが共有 URL を作り直したら、リンク参加者の表示 URL も最新に追従する。
            if (viaLinkRef.current && st.linkToken && linkSecretRef.current) {
              const currentToken = st.linkToken;
              const currentSecret = linkSecretRef.current;
              setShareLink((prev) => {
                const next = spaceJoinLink(roomId, currentToken, currentSecret);
                return prev === next ? prev : next;
              });
            }
            // 挙手の承認・却下やホスト操作で役割・共同ホスト権限が変わったら、
            // 新しいトークンで接続し直す(共同ホストは LiveKit metadata にも載るため)。
            const nextRole = st.role ?? roleRef.current;
            const nextCohost = typeof st.cohost === "boolean" ? st.cohost : cohostRef.current;
            const roleChanged = nextRole !== roleRef.current;
            const cohostChanged = nextCohost !== cohostRef.current;
            if (roleChanged || cohostChanged) {
              roleSwitchingRef.current = true;
              setRoleSwitching(true);
              try {
                const refreshed = await getSpaceMemberToken(roomId, memberToken);
                if (!alive) return;
                const s = sessionRef.current;
                if (!s) return;
                await s.reconnectWithToken(
                  refreshed.wsUrl || wsUrlRef.current,
                  refreshed.livekitToken,
                  nextRole,
                  nextCohost,
                );
                if (!alive) return;
                roleRef.current = nextRole;
                cohostRef.current = nextCohost;
                setRole(nextRole);
                setCohost(nextCohost);
                setSpeakRequested(false);
                setPromoteRequested(false);
                setEncryptionError("");
                if (roleChanged) {
                  showToast(
                    nextRole === "speaker"
                      ? "スピーカーに承認されました。「ミュート解除して発言」から話せます"
                      : "リスナーに戻りました",
                  );
                } else if (nextCohost) {
                  showToast("共同ホストの権限が付与されました");
                } else {
                  showToast("共同ホストの権限が取り消されました");
                }
              } catch (e) {
                reportQuiet("space role switch", e, "warn");
                if (alive) {
                  setLocalMicActive(false);
                  setEncryptionError(
                    `役割の切り替えに失敗しました。少し待って自動で再試行します: ${friendlyError(e)}`,
                  );
                }
              } finally {
                roleSwitchingRef.current = false;
                if (alive) setRoleSwitching(false);
              }
              if (!alive) return;
            }
            if (st.epoch > epochRef.current) {
              let nextKey: string | null = null;
              if (viaLinkRef.current) {
                if (!st.linkEnvelope) {
                  setEncryptionError("更新を待っています…");
                } else {
                  try {
                    nextKey = await openRoomKeyForLink(
                      roomId,
                      st.epoch,
                      hostAccountRef.current,
                      linkSecretRef.current,
                      st.linkEnvelope,
                    );
                  } catch (e) {
                    reportQuiet("space update link key", e, "warn");
                    if (alive) {
                      setEncryptionError(
                        "更新を確認できませんでした。参加URLを開き直すか、ホストに確認してください。",
                      );
                    }
                  }
                }
              } else {
                const envs = st.envelopes ?? [];
                if (envs.length === 0) {
                  setEncryptionError("更新を待っています…");
                } else {
                  try {
                    nextKey = await openRoomKey(
                      roomId,
                      st.epoch,
                      hostAccountRef.current,
                      envs,
                    );
                  } catch (e) {
                    reportQuiet("space update key", e, "warn");
                    if (alive) {
                      setEncryptionError(
                        "更新を確認できませんでした。ホストに再招待を依頼してください。",
                      );
                    }
                  }
                }
              }
              if (nextKey) {
                if (!alive) return;
                if (sessionRef.current) await sessionRef.current.updateKey(nextKey);
                if (!alive) return;
                keyRef.current = nextKey;
                epochRef.current = st.epoch;
                setEpoch(st.epoch);
                setEncryptionError("");
                setKeyNudge(0);
              }
            }
          }
        }
      } catch (e) {
        if (!alive) return;
        if (e instanceof SpaceApiError) {
          if (e.code === "member_invalid") {
            // ホストに退出させられた場合だけでなく、同じアカウントで別のタブや
            // 端末から参加し直した場合も旧いトークンは無効になる。
            finish("このスペースの参加権限が無効になりました。ホストに退出させられたか、別のタブ・端末で参加し直した可能性があります");
            return;
          }
          if (e.code === "room_not_found" || e.code === "room_ended") {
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
        cancelTimer = scheduler.schedule(() => void tick(), role === "host" ? 2000 : 1500);
      }
    };

    const baseDelayMs = role === "host" ? 800 : 2000;
    const initialDelayMs = keyNudge > 0 ? 60 : baseDelayMs;
    cancelTimer = scheduler.schedule(() => void tick(), initialDelayMs);
    return () => {
      alive = false;
      cancelTimer?.();
      scheduler.dispose();
    };
  }, [phase, roomId, memberToken, role, hostKey, keyNudge, showToast, issueShareLink, clearChatHistory]);

  // 共同ホストは話者管理のため roster を定期取得する(元のホストは上のポーリング内で取得する)。
  React.useEffect(() => {
    if (phase !== "in-room" || role === "host" || !cohost || !memberToken) return;
    let alive = true;
    const scheduler = createBackgroundScheduler();
    let cancelTimer: (() => void) | null = null;
    const tick = async () => {
      try {
        const r = await getSpaceRoster(roomId, memberToken);
        if (!alive) return;
        rosterRef.current = r;
        setRoster(r);
        setRoom(r.room);
      } catch (e) {
        if (alive) reportQuiet("space cohost roster", e, "debug");
      }
      if (alive) cancelTimer = scheduler.schedule(() => void tick(), 2000);
    };
    cancelTimer = scheduler.schedule(() => void tick(), 800);
    return () => {
      alive = false;
      cancelTimer?.();
      scheduler.dispose();
    };
  }, [phase, role, cohost, roomId, memberToken]);

  // 公開スペースの参加リクエストをホストが定期確認し、承認操作なしで自動承認する。
  const hasRoster = roster !== null;
  React.useEffect(() => {
    if (phase !== "in-room" || role !== "host" || !hostKey || !roomPublic) {
      setJoinRequests([]);
      return;
    }
    let alive = true;
    const scheduler = createBackgroundScheduler();
    let cancelTimer: (() => void) | null = null;
    const tick = async () => {
      try {
        const r = await listSpaceJoinRequests(roomId, hostKey);
        if (!alive) return;
        const liveIds = new Set(r.requests.map((q) => q.requestId));
        for (const id of autoJoinRetryAfterRef.current.keys()) {
          if (!liveIds.has(id)) autoJoinRetryAfterRef.current.delete(id);
        }
        // roster 未取得の間は既存メンバーかを判別できないので自動承認しない。
        // 次の 1 秒ごとの巡回(または roster 更新による effect 再実行)で再試行する。
        if (!rosterRef.current) {
          if (alive) {
            setJoinRequests([]);
            cancelTimer = scheduler.schedule(() => void tick(), 1000);
          }
          return;
        }
        // 既存メンバーのリクエストはサーバーが受付時に拒否する。受付後にメンバーに
        // なった競合分は即座に拒否して依頼者を待たせない(既存メンバーの招待トークンを
        // アカウント ID だけで自動承認で漏らさない)。
        const existingAccounts = new Set(rosterRef.current.members.map((m) => m.account));
        for (const req of r.requests.filter((q) => existingAccounts.has(q.account))) {
          void resolveSpaceJoinRequest(roomId, {
            hostKey,
            requestId: req.requestId,
            action: "deny",
          }).catch((err) => reportQuiet("space deny existing member request", err, "debug"));
        }
        let remaining = r.requests.filter((q) => !existingAccounts.has(q.account));
        for (const req of [...remaining]) {
          if (!alive || actionBusyRef.current !== null) break;
          if (!remaining.some((x) => x.requestId === req.requestId)) continue;
          const retryAt = autoJoinRetryAfterRef.current.get(req.requestId) ?? 0;
          if (retryAt > Date.now()) continue;
          const result = await approveJoinRequestCore(req, true);
          if (!alive) return;
          if (result === "approved" || result === "denied") {
            autoJoinRetryAfterRef.current.delete(req.requestId);
            remaining = remaining.filter((x) => x.account !== req.account);
          } else if (result === "failed" || result === "skipped") {
            // 1 件の失敗・スキップで後続の参加リクエストまで止めない。
            autoJoinRetryAfterRef.current.set(req.requestId, Date.now() + 5000);
            continue;
          }
        }
        if (alive) setJoinRequests(remaining);
      } catch (e) {
        if (alive) reportQuiet("space join requests", e, "debug");
      }
      if (alive) cancelTimer = scheduler.schedule(() => void tick(), 1000);
    };
    cancelTimer = scheduler.schedule(() => void tick(), 300);
    return () => {
      alive = false;
      cancelTimer?.();
      scheduler.dispose();
    };
  }, [phase, role, hostKey, roomId, roomPublic, keyNudge, hasRoster, approveJoinRequestCore]);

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

  // ホストは入室後すぐ共有 URL(リスナー参加用)を用意する。世代が変わったら包み直す。
  React.useEffect(() => {
    if (phase !== "in-room" || role !== "host" || !hostKey) return;
    let alive = true;
    const hosted = readHostedSpaces().find(
      (r) => r.roomId === roomId && r.hostAccount === hostAccountRef.current,
    );
    if (
      hosted?.linkToken &&
      hosted.linkSecret &&
      /^[0-9a-f]{64}$/.test(hosted.linkSecret) &&
      hosted.linkEpoch === epochRef.current
    ) {
      setShareLink(spaceJoinLink(roomId, hosted.linkToken, hosted.linkSecret));
      setShareLinkBusy(false);
      return;
    }
    setShareLinkBusy(true);
    issueShareLink(false)
      .then((link) => {
        if (alive && link) setShareLink(link);
      })
      .catch((e) => {
        if (alive) reportQuiet("space share link", e, "warn");
      })
      .finally(() => {
        if (alive) setShareLinkBusy(false);
      });
    return () => {
      alive = false;
    };
  }, [phase, role, hostKey, roomId, epoch, issueShareLink]);

  // バックグラウンド再生: スペース中は自動ロックを抑止し、OS のメディア通知/ロック画面に
  // スペース名と再生/一時停止を出す。一時停止はローカル出力だけを止め、接続は維持する。
  const pauseMediaOutput = React.useCallback(() => {
    audioPausedRef.current = true;
    setAudioPaused(true);
    const s = sessionRef.current;
    if (s) {
      void s.setOutputPaused(true).catch((e) => reportQuiet("space pause output", e, "debug"));
    }
  }, []);

  const resumeMediaOutput = React.useCallback(() => {
    audioPausedRef.current = false;
    setAudioPaused(false);
    const s = sessionRef.current;
    if (s) {
      void s.setOutputPaused(false).catch((e) => reportQuiet("space resume output", e, "debug"));
    }
  }, []);

  React.useEffect(() => {
    if (phase !== "in-room") return;
    setSpaceActive(true);
    void notifySpaceActive(true).catch((e) => reportQuiet("set_space_active", e, "debug"));
    requestAndroidSpaceNotificationPermission();
    return () => {
      setSpaceActive(false);
      stopAndroidSpaceService();
      void notifySpaceActive(false).catch((e) => reportQuiet("set_space_active", e, "debug"));
    };
  }, [phase, setSpaceActive]);

  // Android アプリ版: スペース参加中は Foreground Service(MEDIA_PLAYBACK / MICROPHONE)を
  // 維持し、他アプリ切替や画面オフでも音声受信・マイク発言が止まらないようにする。
  React.useEffect(() => {
    if (phase !== "in-room") {
      stopAndroidSpaceService();
      return;
    }
    syncAndroidSpaceService({
      active: true,
      title: room?.title,
      hostName: room?.hostName,
      micActive: localMicActive || micPreparing,
    });
  }, [phase, room?.title, room?.hostName, localMicActive, micPreparing]);

  // Android 常駐通知の「ミュート」「退出」ボタンからの操作を受け取る。
  React.useEffect(() => {
    if (phase !== "in-room") return;
    return subscribeAndroidSpaceActions({
      onMute: () => {
        const s = sessionRef.current;
        if (!s) return;
        if (!localMicActiveRef.current) {
          if (micPreparingRef.current) {
            // マイク取得の準備中に押された場合、待機中の有効化を中止する。
            micMuteRequestedRef.current = true;
            void s
              .setMicrophoneEnabled(false)
              .catch((e) => reportQuiet("android notify mute", e, "debug"));
            syncAndroidSpaceService({
              active: true,
              title: room?.title,
              hostName: room?.hostName,
              micActive: false,
            });
            showToast("マイクをミュートしました");
          }
          return;
        }
        void s
          .setMicrophoneEnabled(false)
          .then(() => {
            syncAndroidSpaceService({
              active: true,
              title: room?.title,
              hostName: room?.hostName,
              micActive: false,
            });
            showToast("マイクをミュートしました");
          })
          .catch((e) => reportQuiet("android notify mute", e, "debug"));
      },
      onLeave: () => {
        leaveRoomRef.current();
      },
    });
  }, [phase, showToast, room?.title, room?.hostName]);

  // Android Chrome 等の自動再生制限で入室直後に止まっていた無音ループ・音声出力を、
  // 画面上の最初の操作で確実に解除し、別アプリ切替後のバックグラウンド再生を安定させる。
  React.useEffect(() => {
    if (phase !== "in-room") return;
    const onGesture = () => {
      sessionRef.current?.unlockAudioFromGesture();
    };
    document.addEventListener("pointerdown", onGesture, { passive: true });
    document.addEventListener("keydown", onGesture, { passive: true });
    return () => {
      document.removeEventListener("pointerdown", onGesture);
      document.removeEventListener("keydown", onGesture);
    };
  }, [phase]);

  React.useEffect(() => {
    if (phase !== "in-room") return;
    const title = room?.title?.trim() || "音声スペース";
    const host = room?.hostName?.trim() || "";
    setSpaceMediaSession(
      {
        title,
        artist: host ? `${host} の音声スペース` : "kamelio 音声スペース",
      },
      { onPlay: resumeMediaOutput, onPause: pauseMediaOutput },
    );
    setSpaceMediaSessionPlaybackState(audioPausedRef.current ? "paused" : "playing");
    return () => clearSpaceMediaSession();
  }, [phase, room?.title, room?.hostName, pauseMediaOutput, resumeMediaOutput]);

  React.useEffect(() => {
    if (phase !== "in-room") return;
    setSpaceMediaSessionPlaybackState(audioPaused ? "paused" : "playing");
  }, [phase, audioPaused]);

  React.useEffect(() => {
    if (phase !== "in-room") return;
    let alive = true;
    let lastForegroundAt = 0;
    let wakeLock: ScreenWakeLockSentinelLike | null = null;
    const releaseWakeLock = () => {
      const current = wakeLock;
      wakeLock = null;
      if (current && !current.released) {
        void current.release().catch(() => undefined);
      }
    };
    const acquireWakeLock = async () => {
      if (!alive || document.visibilityState !== "visible") return;
      if (wakeLock && !wakeLock.released) return;
      wakeLock = null;
      const api = screenWakeLockApi();
      if (!api) return;
      try {
        const sentinel = await api.request("screen");
        if (!alive || document.visibilityState !== "visible") {
          if (!sentinel.released) void sentinel.release().catch(() => undefined);
          return;
        }
        wakeLock = sentinel;
        sentinel.addEventListener?.("release", () => {
          if (wakeLock === sentinel) wakeLock = null;
        });
      } catch (e) {
        reportQuiet("space wake lock", e, "debug");
      }
    };
    const onForeground = () => {
      if (document.visibilityState === "hidden") return;
      void acquireWakeLock();
      const now = Date.now();
      if (now - lastForegroundAt < 500) return;
      lastForegroundAt = now;
      const s = sessionRef.current;
      if (s) {
        void s
          .resumeAfterBackground()
          .catch((e) => reportQuiet("space resume background", e, "debug"));
      }
      // 復帰直後に状態ポーリングを即時実行し、退出・役割変更・鍵更新を反映する。
      setKeyNudge((n) => n + 1);
    };
    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        releaseWakeLock();
        return;
      }
      onForeground();
    };
    if (document.visibilityState === "visible") void acquireWakeLock();
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("pageshow", onForeground);
    window.addEventListener("focus", onForeground);
    return () => {
      alive = false;
      releaseWakeLock();
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("pageshow", onForeground);
      window.removeEventListener("focus", onForeground);
    };
  }, [phase]);

  const isHost = role === "host";
  const canManage = isHost || cohost;
  const isSpeaker = role === "host" || role === "speaker";
  const local = participants.find((p) => p.isLocal);
  // 連絡先のプロフィールアイコンは、サーバーや metadata にアバター参照が無い
  // 古い経路でも表示できるようにフォールバックとして使う。
  const contactAvatars = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const c of contacts) {
      if (c.account && c.avatar) map.set(c.account, c.avatar);
    }
    return map;
  }, [contacts]);
  const avatarFor = (account: string | undefined, ownAvatar = ""): string =>
    ownAvatar || (account ? contactAvatars.get(account) ?? "" : "");
  const remoteParticipantCount = participants.filter((p) => !p.isLocal).length;
  /** 自分(ホスト)以外の参加者がおらず、退出ボタンでルームを終了する状態か。 */
  const hostLeavesAlone =
    isHost && !!hostKey && connection === "connected" && remoteParticipantCount === 0;
  const speakers = participants.filter((p) => p.role === "host" || p.role === "speaker");
  const listeners = participants.filter((p) => p.role === "listener");
  const localIdentity = local?.identity ?? "";
  const draftLen = countGraphemes(chatDraft.trim());
  const chatOverLimit = draftLen > SPACE_CHAT_MAX_GRAPHEMES;
  const canChat =
    phase === "in-room" && connection === "connected" && e2eeEnabled && !encryptionError;
  const speakRequests = roster?.speakRequests ?? [];
  const requestedIdentities = new Set(speakRequests.map((r) => r.identity));
  const canReaction = canChat && !roleSwitching;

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
    const gen = roomGenRef.current;
    const epochNow = epochRef.current;
    const keyHex = keyRef.current;
    if (!keyHex) return;
    setInviteError("");
    const account = inviteAccount.trim().toLowerCase();
    const name = inviteName.trim();
    if (!/^[0-9a-f]{64}$/.test(account)) {
      setInviteError("招待する相手のアカウント ID（64 桁の 16 進数）を入力してください");
      return;
    }
    if (!name) {
      setInviteError("相手の表示名を入力してください");
      return;
    }
    if (roster && roster.room.epoch !== epochNow) {
      setInviteError("スペースの状態が変わりました。少し待ってからやり直してください");
      return;
    }
    setInviteBusy(true);
    try {
      const envelopes = await sealRoomKeyForAccount(roomId, epochNow, keyHex, account);
      if (roomGenRef.current !== gen) return;
      const inv = await createSpaceInvite(roomId, {
        hostKey,
        account,
        role: inviteRole,
        name,
        envelopes,
      });
      if (roomGenRef.current !== gen) return;
      const link = spaceInviteLink(roomId, inv.inviteToken);
      setLastInvite({ link, name: inv.name, account: inv.account, role: inv.role });
      const copied = await copyText(link);
      if (roomGenRef.current !== gen) return;
      showToast(copied ? "招待リンクを発行してコピーしました" : "招待リンクを発行しました");
      setInviteAccount("");
      setInviteName("");
      setContactPick("");
      await refreshRoster(gen);
    } catch (e) {
      if (roomGenRef.current === gen) {
        setInviteError(friendlyError(e, "招待を発行できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setInviteBusy(false);
    }
  };

  const removeParticipantOrInvite = async (account: string, name: string, joined: boolean) => {
    if (!hostKey || actionBusy) return;
    const gen = roomGenRef.current;
    const epochNow = epochRef.current;
    if (!epochNow) return;
    const label = joined ? `${name} さんを退出させますか？` : `${name} さんへの招待を取り消しますか？`;
    const ok = window.confirm(
      `${label}\n残っている参加者はそのままスペースに参加できます。`,
    );
    if (!ok || roomGenRef.current !== gen) return;
    setActionBusy(`remove:${account}`);
    try {
      const fresh = await getSpaceRoster(roomId, hostKey);
      if (roomGenRef.current !== gen) return;
      if (fresh.room.epoch !== epochRef.current) {
        throw new Error("スペースの状態が変わりました。画面を読み直してからやり直してください");
      }
      const rotated = await rotateRoomKeyHostSide({
        roomId,
        hostKey,
        hostAccount: hostAccountRef.current,
        roster: fresh,
        kickAccount: account,
      });
      // ここから先はサーバー側のキック・世代更新が確定済み。
      // 待つ間に画面が別のルームへ変わっていたら、旧ルームの状態を書き込まない。
      if (roomGenRef.current !== gen) return;
      keyRef.current = rotated.keyHex;
      epochRef.current = rotated.epoch;
      setEpoch(rotated.epoch);
      if (lastInvite?.account === account) setLastInvite(null);
      try {
        const s = sessionRef.current;
        if (s) await s.updateKey(rotated.keyHex);
      } catch (e) {
        reportQuiet("space rotate update key", e, "warn");
        if (roomGenRef.current === gen) {
          setEncryptionError("鍵は更新されましたが、この端末では切り替えに失敗しました。お手数ですが入り直してください。");
        }
      }
      if (roomGenRef.current !== gen) return;
      showToast(joined ? `${name} さんを退出させました` : `${name} さんへの招待を取り消しました`);
      await refreshRoster(gen);
      if (roomGenRef.current !== gen) return;
      // 退出・取り消しはアカウント単位の拒否なので、相手が参加URLを知っていれば
      // 別アカウントで再びリスナー参加できる(新しい世代も復号される)。
      // 完全に入れないようにするには参加URLの作り直しが必要なことをホストへ明示し、
      // その場で作り直せるようにする。
      if (fresh.link) {
        const reissue = window.confirm(
          `${joined ? "退出させたアカウント" : "招待を取り消したアカウント"}は、同じ参加URLからは入れなくなります。\nただし、参加URLを知っている人は別のアカウントで参加できます。\n\n完全に入れないようにするには、参加URLを作り直してください。参加中の人はそのまま続けられます。\n\n参加 URL を今すぐ作り直しますか？`,
        );
        if (!reissue || roomGenRef.current !== gen) return;
        setShareLinkBusy(true);
        try {
          const link = await issueShareLink(true);
          if (roomGenRef.current !== gen) return;
          if (!link) throw new Error("参加URLを作り直せませんでした");
          setShareLink(link);
          const copied = await copyText(link);
          if (roomGenRef.current !== gen) return;
          showToast(copied ? "新しい参加URLを発行してコピーしました" : "新しい参加URLを発行しました");
        } catch (e) {
          if (roomGenRef.current === gen) {
            showToast(friendlyError(e, "参加URLを作り直せませんでした"));
          }
        } finally {
          if (roomGenRef.current === gen) setShareLinkBusy(false);
        }
      }
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "退出させられませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const endRoomNow = async () => {
    if (!hostKey || actionBusy) return;
    const gen = roomGenRef.current;
    const ok = window.confirm("スペースを終了しますか？\n参加者全員の接続が切れ、このスペースには入れなくなります。");
    if (!ok || roomGenRef.current !== gen) return;
    setActionBusy("end");
    try {
      await endSpace(roomId, hostKey);
      forgetHostedSpace(roomId);
      if (roomGenRef.current !== gen) return;
      // 終了したルームのハンドラ(招待・再発行・トースト等)を以後動かさない。
      roomGenRef.current += 1;
      clearChatHistory();
      setActionBusy(null);
      keyRef.current = "";
      epochRef.current = 0;
      linkSecretRef.current = "";
      memberTokenRef.current = "";
      roleSwitchingRef.current = false;
      const s = sessionRef.current;
      sessionRef.current = null;
      setEndedReason("スペースを終了しました");
      setPhase("ended");
      showToast("スペースを終了しました");
      if (s) await s.disconnect();
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "スペースを終了できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const finishLeaving = (tokenToLeave: string) => {
    if (tokenToLeave) {
      const account = myAccountRef.current;
      const linkMember = viaLinkRef.current;
      void leaveSpace(roomId, tokenToLeave)
        .then(() => {
          if (linkMember && account) {
            forgetSpaceLinkMemberTokenIfMatches(account, roomId, tokenToLeave);
          }
        })
        .catch((e) => reportQuiet("space leave", e, "debug"));
    }
    memberTokenRef.current = "";
    viaLinkRef.current = false;
    keyRef.current = "";
    epochRef.current = 0;
    linkSecretRef.current = "";
    roleSwitchingRef.current = false;
    const s = sessionRef.current;
    sessionRef.current = null;
    if (s) void s.disconnect();
    navigate("/spaces");
  };

  const leaveRoom = () => {
    if (leavingRef.current) return;
    const tokenToLeave = memberTokenRef.current;
    // ホスト以外の参加者がいない状態で退出するときは、ルームを終了して削除する。
    // 接続断中は他の参加者の有無を確かめられないため終了しない。
    if (hostLeavesAlone && hostKey) {
      leavingRef.current = true;
      setActionBusy("leave");
      const gen = roomGenRef.current;
      void endSpace(roomId, hostKey)
        .then(() => {
          forgetHostedSpace(roomId);
          if (roomGenRef.current !== gen) return;
          clearChatHistory();
          showToast("スペースを終了しました");
          finishLeaving(tokenToLeave);
        })
        .catch((e) => {
          if (roomGenRef.current !== gen) return;
          // 終了できなくても退出自体は続ける。ホスト記録を残すので後から再参加・終了できる。
          showToast(friendlyError(e, "スペースを終了できませんでした"));
          finishLeaving(tokenToLeave);
        });
      return;
    }
    finishLeaving(tokenToLeave);
  };
  leaveRoomRef.current = leaveRoom;

  const toggleCamera = async () => {
    const session = sessionRef.current;
    if (!session || cameraBusy || micBusy || noiseBusy) return;
    const gen = roomGenRef.current;
    const turningOn = !local?.videoTrack;
    if (turningOn) {
      const ok = window.confirm(
        "カメラをオンにしますか？\nカメラの映像は接続中のスペース参加者に共有されます。",
      );
      if (!ok || roomGenRef.current !== gen) return;
    }
    setCameraBusy(true);
    try {
      const actual = await session.setCameraEnabled(turningOn);
      if (roomGenRef.current === gen) {
        setCameraFacing(actual);
        if (turningOn && cameraFacing === "environment" && actual !== "environment") {
          showToast("この端末では外カメラを利用できないため、内カメラで開始しました");
        }
      }
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "カメラを使用できませんでした。ブラウザのカメラ許可を確認してください"));
      }
    } finally {
      if (roomGenRef.current === gen) setCameraBusy(false);
    }
  };

  const changeCameraFacing = async (next: SpaceCameraFacing) => {
    const session = sessionRef.current;
    if (!session || cameraBusy || micBusy || noiseBusy || next === cameraFacing) return;
    const gen = roomGenRef.current;
    if (local?.videoTrack) {
      const ok = window.confirm(
        `${next === "environment" ? "外カメラ" : "内カメラ"}に切り替えますか？\nカメラの映像は接続中のスペース参加者に共有されます。`,
      );
      if (!ok || roomGenRef.current !== gen) return;
    }
    setCameraBusy(true);
    try {
      const actual = await session.setCameraFacing(next);
      if (roomGenRef.current === gen) {
        setCameraFacing(actual);
        if (next === "environment" && actual !== "environment") {
          showToast("この端末では外カメラを利用できないため、内カメラのままにしました");
        }
      }
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(
          friendlyError(
            e,
            "カメラを切り替えられませんでした。外カメラに対応した端末か、ブラウザのカメラ許可を確認してください",
          ),
        );
      }
    } finally {
      if (roomGenRef.current === gen) setCameraBusy(false);
    }
  };

  const toggleMic = async () => {
    const session = sessionRef.current;
    if (!session || micBusy || noiseBusy || cameraBusy) return;
    const gen = roomGenRef.current;
    const turningOn = !(local?.micEnabled ?? false);
    setMicBusy(true);
    try {
      if (turningOn) {
        micMuteRequestedRef.current = false;
        // 権限確認・FGS 昇格の待ちに入る前から準備中として記録する
        // (待機中に通知のミュートが押されても micMuteRequestedRef で取り消せる)。
        micPreparingRef.current = true;
        setMicPreparing(true);
        // Android アプリ版では、アプリがフォアグラウンドにある間にマイク権限と
        // MICROPHONE Foreground Service の昇格を済ませてからマイクを取得する。
        const prepared = await prepareAndroidSpaceMicrophone({
          title: room?.title,
          hostName: room?.hostName,
        });
        if (roomGenRef.current !== gen) return;
        if (!prepared) {
          showToast(
            "マイクの使用が許可されませんでした。端末のアプリ設定からマイク権限を許可してください",
          );
          return;
        }
        if (micMuteRequestedRef.current) {
          // 権限確認・FGS 昇格の待ちの間に通知のミュートが押された。
          setLocalMicActive(false);
          syncAndroidSpaceService({
            active: true,
            title: room?.title,
            hostName: room?.hostName,
            micActive: false,
          });
          showToast("マイクをミュートしました");
          return;
        }
      }
      await session.setMicrophoneEnabled(turningOn);
    } catch (e) {
      if (turningOn && roomGenRef.current === gen) {
        syncAndroidSpaceService({
          active: true,
          title: room?.title,
          hostName: room?.hostName,
          micActive: false,
        });
      }
      if (roomGenRef.current === gen) {
        showToast(
          friendlyError(e, "マイクを使用できませんでした。マイクの許可設定を確認してください"),
        );
      }
    } finally {
      if (roomGenRef.current === gen) {
        micPreparingRef.current = false;
        setMicPreparing(false);
        setMicBusy(false);
      }
    }
  };

  const changeNoiseMode = async (next: SpaceNoiseMode) => {
    if (next === noiseMode || noiseBusy || micBusy) return;
    const gen = roomGenRef.current;
    const session = sessionRef.current;
    setNoiseBusy(true);
    try {
      if (session) await session.setNoiseMode(next);
      writeSpaceNoiseMode(next);
      if (roomGenRef.current === gen) setNoiseMode(next);
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "ノイズキャンセルを切り替えられませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setNoiseBusy(false);
    }
  };

  const enableAudio = async () => {
    const gen = roomGenRef.current;
    audioPausedRef.current = false;
    setAudioPaused(false);
    try {
      await sessionRef.current?.startAudio();
    } catch (e) {
      if (roomGenRef.current === gen) showToast(friendlyError(e, "音声を再生できませんでした"));
    }
  };

  const copyInviteFromRoster = async (token: string) => {
    const gen = roomGenRef.current;
    const copied = await copyText(spaceInviteLink(roomId, token));
    if (roomGenRef.current !== gen) return;
    showToast(copied ? "招待リンクをコピーしました" : "コピーできませんでした。リンクを長押ししてコピーしてください");
  };

  const copyLastInvite = async () => {
    if (!lastInvite) return;
    const gen = roomGenRef.current;
    const link = lastInvite.link;
    const copied = await copyText(link);
    if (roomGenRef.current !== gen) return;
    showToast(copied ? "招待リンクをコピーしました" : "コピーできませんでした。リンクを長押ししてコピーしてください");
  };

  const copyShareLink = async () => {
    if (!shareLink) return;
    const gen = roomGenRef.current;
    const link = shareLink;
    const copied = await copyText(link);
    if (roomGenRef.current !== gen) return;
    showToast(copied ? "参加URLをコピーしました" : "コピーできませんでした。URLを長押ししてコピーしてください");
  };

  const ensureShareLinkNow = async () => {
    if (shareLinkBusy || actionBusy || !isHost) return;
    const gen = roomGenRef.current;
    setShareLinkBusy(true);
    try {
      const link = await issueShareLink(false);
      if (roomGenRef.current !== gen) return;
      if (!link) throw new Error("参加 URL を発行できませんでした");
      setShareLink(link);
      const copied = await copyText(link);
      if (roomGenRef.current !== gen) return;
      showToast(copied ? "参加URLを発行してコピーしました" : "参加URLを発行しました");
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "参加URLを発行できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setShareLinkBusy(false);
    }
  };

  const reissueShareLink = async () => {
    if (!hostKey || shareLinkBusy || actionBusy) return;
    const gen = roomGenRef.current;
    const ok = window.confirm(
      "参加 URL を作り直しますか？\nこれまでに共有した URL は使えなくなります。参加中の人はそのまま続けられます。",
    );
    if (!ok || roomGenRef.current !== gen) return;
    setShareLinkBusy(true);
    try {
      const link = await issueShareLink(true);
      if (roomGenRef.current !== gen) return;
      if (!link) throw new Error("参加 URL を発行できませんでした");
      setShareLink(link);
      const copied = await copyText(link);
      if (roomGenRef.current !== gen) return;
      showToast(copied ? "新しい参加URLを発行してコピーしました" : "新しい参加URLを発行しました");
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "参加URLを作り直せませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setShareLinkBusy(false);
    }
  };

  const toggleSpeakRequest = async () => {
    if (!memberToken || speakBusy) return;
    const gen = roomGenRef.current;
    const token = memberToken;
    const next = !speakRequested;
    setSpeakBusy(true);
    try {
      const res = await setSpaceSpeakRequest(roomId, token, next);
      if (roomGenRef.current !== gen || memberTokenRef.current !== token) return;
      setSpeakRequested(res.requested);
      showToast(
        res.requested
          ? "挙手しました。ホストの承認を待っています"
          : "挙手を取り下げました",
      );
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "挙手を送れませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setSpeakBusy(false);
    }
  };

  const acceptPromotion = async () => {
    if (!memberToken || promoteBusy || roleSwitching) return;
    const gen = roomGenRef.current;
    const token = memberToken;
    setPromoteBusy(true);
    try {
      const res = await acceptSpacePromotion(roomId, token);
      if (roomGenRef.current !== gen || memberTokenRef.current !== token) return;
      if (res.role !== "speaker") throw new Error("スピーカーに昇格できませんでした");
      setPromoteRequested(false);
      setKeyNudge((n) => n + 1);
      showToast("スピーカーへの昇格に同意しました。スピーカーに切り替わります");
    } catch (e) {
      if (roomGenRef.current === gen) {
        if (
          e instanceof SpaceApiError &&
          (e.code === "promotion_not_requested" ||
            e.code === "speaker_full" ||
            e.code === "member_invalid" ||
            e.code === "room_ended")
        ) {
          setPromoteRequested(false);
          setKeyNudge((n) => n + 1);
        }
        showToast(friendlyError(e, "スピーカーへの昇格に同意できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setPromoteBusy(false);
    }
  };

  const declinePromotion = async () => {
    if (!memberToken || promoteBusy || roleSwitching) return;
    const gen = roomGenRef.current;
    const token = memberToken;
    setPromoteBusy(true);
    try {
      await declineSpacePromotion(roomId, token);
      if (roomGenRef.current !== gen || memberTokenRef.current !== token) return;
      setPromoteRequested(false);
      showToast("スピーカーへの昇格を断りました");
    } catch (e) {
      if (roomGenRef.current === gen) {
        if (e instanceof SpaceApiError && (e.code === "member_invalid" || e.code === "room_ended")) {
          setPromoteRequested(false);
          setKeyNudge((n) => n + 1);
        }
        showToast(friendlyError(e, "スピーカーへの昇格を断れませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setPromoteBusy(false);
    }
  };

  const stepDownAsSpeaker = async () => {
    if (!memberToken || roleSwitching || roleSwitchingRef.current) return;
    const gen = roomGenRef.current;
    const token = memberToken;
    const ok = window.confirm("リスナーに戻りますか？\nマイクはオフになり、発言できなくなります。");
    if (!ok || roomGenRef.current !== gen) return;
    roleSwitchingRef.current = true;
    setRoleSwitching(true);
    try {
      const res = await stepDownFromSpeaker(roomId, token);
      if (roomGenRef.current !== gen) return;
      if (res.role !== "listener") throw new Error("リスナーに戻れませんでした");
      const refreshed = await getSpaceMemberToken(roomId, token);
      if (roomGenRef.current !== gen) return;
      const s = sessionRef.current;
      if (s) {
        await s.reconnectWithToken(
          refreshed.wsUrl || wsUrlRef.current,
          refreshed.livekitToken,
          "listener",
          cohostRef.current,
        );
      }
      if (roomGenRef.current !== gen) return;
      roleRef.current = "listener";
      setRole("listener");
      setSpeakRequested(false);
      setPromoteRequested(false);
      showToast("リスナーに戻りました");
    } catch (e) {
      if (roomGenRef.current === gen && !(e instanceof Error && e.message === "切断されました")) {
        showToast(friendlyError(e, "リスナーに戻れませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) {
        roleSwitchingRef.current = false;
        setRoleSwitching(false);
      }
    }
  };

  const changeMemberRole = async (
    memberId: string,
    name: string,
    nextRole: "speaker" | "listener",
  ) => {
    if (!managerCredential || actionBusy) return;
    const gen = roomGenRef.current;
    setActionBusy(`role:${memberId}:${nextRole}`);
    try {
      const res = await updateSpaceMemberRole(roomId, {
        hostKey: managerCredential,
        memberId,
        role: nextRole,
      });
      if (roomGenRef.current !== gen) return;
      await refreshRoster(gen);
      if (roomGenRef.current !== gen) return;
      if (nextRole === "speaker") {
        showToast(
          res.role === "speaker"
            ? `${name} さんをスピーカーに承認しました`
            : `${name} さんにスピーカーへの昇格を依頼しました(同意待ち)`,
        );
      } else {
        showToast(`${name} さんをリスナーに戻しました`);
      }
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "役割を変更できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const changeCohost = async (memberId: string, name: string, enabled: boolean) => {
    if (!hostKey || actionBusy) return;
    const gen = roomGenRef.current;
    setActionBusy(`cohost:${memberId}`);
    try {
      await setSpaceCohost(roomId, { hostKey, memberId, enabled });
      if (roomGenRef.current !== gen) return;
      await refreshRoster(gen);
      if (roomGenRef.current !== gen) return;
      showToast(
        enabled
          ? `${name} さんに共同ホスト権限を付与しました`
          : `${name} さんの共同ホスト権限を取り消しました`,
      );
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "共同ホスト権限を変更できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const declineSpeak = async (memberId: string, name: string) => {
    if (!managerCredential || actionBusy) return;
    const gen = roomGenRef.current;
    setActionBusy(`decline:${memberId}`);
    try {
      await declineSpaceSpeakRequest(roomId, { hostKey: managerCredential, memberId });
      if (roomGenRef.current !== gen) return;
      await refreshRoster(gen);
      if (roomGenRef.current !== gen) return;
      showToast(`${name} さんの挙手を却下しました`);
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "挙手を却下できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const muteSpeaker = async (identity: string) => {
    const session = sessionRef.current;
    if (!session || actionBusy) return;
    const gen = roomGenRef.current;
    setActionBusy(`mute:${identity}`);
    try {
      await session.muteSpeakerByHost(identity);
      if (roomGenRef.current === gen) showToast("ミュート指示を送りました");
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "ミュート指示を送れませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const muteAllSpeakers = async () => {
    const session = sessionRef.current;
    if (!session || actionBusy) return;
    const gen = roomGenRef.current;
    const targets = speakers.filter((p) => !p.isLocal && p.micEnabled);
    if (targets.length === 0) {
      showToast("ミュートするスピーカーはいません");
      return;
    }
    setActionBusy("mute:all");
    try {
      for (const t of targets) {
        await session.muteSpeakerByHost(t.identity);
        if (roomGenRef.current !== gen) return;
      }
      showToast(`${targets.length} 人へミュート指示を送りました`);
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "ミュート指示を送れませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setActionBusy(null);
    }
  };

  const sendChat = async () => {
    if (chatSending) return;
    const session = sessionRef.current;
    if (!session) {
      setChatError("接続していません");
      return;
    }
    const gen = roomGenRef.current;
    setChatSending(true);
    setChatError("");
    try {
      await session.sendChat(chatDraft);
      if (roomGenRef.current !== gen) return;
      setChatDraft("");
    } catch (e) {
      if (roomGenRef.current === gen) {
        setChatError(friendlyError(e, "チャットを送信できませんでした"));
      }
    } finally {
      if (roomGenRef.current === gen) setChatSending(false);
    }
  };

  const sendReaction = async (emoji: string) => {
    const session = sessionRef.current;
    if (!session) return;
    const gen = roomGenRef.current;
    try {
      await session.sendReaction(emoji);
    } catch (e) {
      if (roomGenRef.current === gen) {
        showToast(friendlyError(e, "リアクションを送れませんでした"));
      }
    }
  };

  // ---- 画面 ----
  if (phase === "loading") {
    return (
      <div>
        <ScreenHeader title="スペース" subtitle="入室の準備中" />
        <div style={{ padding: 24, color: "var(--text-secondary)" }}>スペースに接続しています…</div>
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
        <ScreenHeader title={room?.title || "スペース"} subtitle="URL で参加できる音声スペース" />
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
                  このスペースに参加するには、ホストから届いた招待リンクか共有された参加 URL を
                  サインインした状態で開いてください。参加 URL からはリスナーとして参加できます。
                </p>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 12 }}>
                  <span style={pill}>参加 URL でリスナー参加</span>
                  <span style={pill}>招待リンクでスピーカー参加</span>
                  <span style={pill}>挙手・チャット・リアクション</span>
                  <span style={pill}>スピーカー 最大 5 人 / リスナー 最大 30 人</span>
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
              音声の接続は終了しました。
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

  if (phase === "in-room" && showTimeline) {
    return (
      <ScreenNavigationProvider
        onNavigate={(to, options) => {
          // タイムラインの投稿やプロフィールを開くと SpaceRoom がアンマウントされて
          // 退出処理が走る。誤タップでそのまま退出しないよう確認してから遷移する。
          if (
            window.confirm(
              "スペースから退出して移動しますか？\n退出すると、このスペースの音声は聞けなくなります。",
            )
          ) {
            navigate(to, options);
          }
        }}
      >
        <HomeScreen
          embedded
          spaceTitle={room?.title?.trim() || "音声スペース"}
          onBackToSpace={() => {
            setShowTimeline(false);
            window.scrollTo({ top: 0 });
          }}
        />
      </ScreenNavigationProvider>
    );
  }

  const connecting = phase === "joining" || connection === "connecting";
  const localMicOn = local?.micEnabled ?? false;
  const localCameraOn = !!local?.videoTrack;
  const hasSpeakerVideo = speakers.some((p) => p.videoTrack);
  const rosterMembers = roster?.members ?? [];
  const rosterInvites = roster?.invites ?? [];

  return (
    <div style={{ paddingBottom: mobile ? "calc(132px + env(safe-area-inset-bottom, 0px))" : 96 }}>
      <ScreenHeader
        title={room?.title || "スペース"}
        subtitle={`${displayName || "参加者"} ・ ${roleLabel(role)}${cohost ? " / 共同ホスト" : ""}`}
      >
        {phase === "in-room" && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              setShowTimeline(true);
              window.scrollTo({ top: 0 });
            }}
            style={{ flexShrink: 0 }}
          >
            タイムライン
          </Button>
        )}
      </ScreenHeader>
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
            <Icon name="shield" size={14} /> {e2eeEnabled ? "E2EE 有効" : "接続準備中"}
          </span>
          <span style={pill}>{roleLabel(role)}</span>
          {cohost && (
            <span style={{ ...pill, color: "var(--blue)", borderColor: "var(--blue)" }}>
              共同ホスト
            </span>
          )}
          {roleSwitching && (
            <span style={{ ...pill, color: "var(--yellow)", borderColor: "var(--yellow)" }}>
              役割を切り替え中…
            </span>
          )}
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
              音声が再生されていません。「音声を有効にする」を押してください。
            </span>
            <Button variant="secondary" size="sm" onClick={() => void enableAudio()}>
              音声を有効にする
            </Button>
          </div>
        )}
        {audioPaused && (
          <div role="status" style={{ ...alertBox("var(--yellow)"), display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span style={{ flex: 1, minWidth: 180 }}>
              音声の再生を一時停止しています。接続は続いているので、通知の再生ボタンまたはここから再開できます。
            </span>
            <Button variant="secondary" size="sm" onClick={resumeMediaOutput}>
              音声を再開
            </Button>
          </div>
        )}
        {phase === "in-room" && connection === "disconnected" && (
          <div
            role="alert"
            style={{ ...alertBox("var(--yellow)"), display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}
          >
            <span style={{ flex: 1, minWidth: 180 }}>
              音声の接続が切れました。退出して入り直してください。
            </span>
            <Button variant="secondary" size="sm" onClick={leaveRoom}>
              退出して入り直す
            </Button>
          </div>
        )}
        {/* スピーカー昇格の同意待ち(リスナー本人のみ) */}
        {!isSpeaker && promoteRequested && (
          <section
            className="card"
            style={{
              padding: 14,
              border: "1px solid rgba(29,155,240,0.65)",
              background: "rgba(29,155,240,0.08)",
            }}
          >
            <h2 style={{ margin: 0, fontSize: 16 }}>スピーカーへの昇格リクエスト</h2>
            <p style={{ margin: "6px 0 10px", fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.7 }}>
              ホストが話者(スピーカー)への昇格を依頼しています。同意するとマイクを使って発言できるようになります。
            </p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <Button
                disabled={promoteBusy || roleSwitching}
                onClick={() => void acceptPromotion()}
              >
                {promoteBusy ? "処理中…" : "同意してスピーカーになる"}
              </Button>
              <Button
                variant="secondary"
                disabled={promoteBusy || roleSwitching}
                onClick={() => void declinePromotion()}
              >
                断る(リスナーのまま)
              </Button>
            </div>
          </section>
        )}

        {/* 参加URL(共有リンク)。ホストは入室後に自動発行、リンク参加者も再共有できる。 */}
        {(isHost || shareLink) && (
          <section className="card" style={{ padding: 12 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: 14, marginBottom: 6 }}>
              <Icon name="share" size={16} />
              <span>参加URL</span>
            </div>
            {shareLink ? (
              <>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    readOnly
                    value={shareLink}
                    aria-label="スペースの参加URL"
                    onFocus={(e) => e.currentTarget.select()}
                    style={{ ...inputStyle, fontSize: 12, flex: "1 1 220px", minWidth: 0 }}
                  />
                  <Button variant="secondary" size="sm" onClick={() => void copyShareLink()}>
                    コピー
                  </Button>
                  {isHost && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={shareLinkBusy || actionBusy !== null}
                      onClick={() => void reissueShareLink()}
                    >
                      {shareLinkBusy ? "発行中…" : "作り直す"}
                    </Button>
                  )}
                </div>
                <div style={{ marginTop: 6, fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6 }}>
                  URL を知っている人はサインイン後にリスナーとして参加できます。
                  URL を共有した範囲の人は音声・映像を受け取れるため、共有先にご注意ください。
                </div>
              </>
            ) : (
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                  {shareLinkBusy ? "参加URLを準備中…" : "参加URLをまだ発行できていません。"}
                </span>
                {isHost && !shareLinkBusy && actionBusy === null && (
                  <Button variant="secondary" size="sm" onClick={() => void ensureShareLinkNow()}>
                    参加URLを発行
                  </Button>
                )}
              </div>
            )}
          </section>
        )}

        {/* 公開スペース設定(ホストのみ) */}
        {isHost && (
          <section className="card" style={{ padding: 12 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: 14, flex: 1, minWidth: 160 }}>
                <Icon name="space" size={16} />
                <span>公開スペース</span>
              </div>
              <Button
                variant={roomPublic ? "secondary" : "primary"}
                size="sm"
                disabled={publicBusy || actionBusy !== null || phase !== "in-room"}
                onClick={() => void toggleRoomPublic()}
              >
                {publicBusy ? "変更中…" : roomPublic ? "公開をやめる" : "公開スペースとして掲載"}
              </Button>
            </div>
            <div style={{ marginTop: 6, fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6 }}>
              {roomPublic
                ? "公開スペース一覧に表示しています。参加リクエストは自動で承認され、リスナーとして入室できます。"
                : "オンにすると「公開スペース」一覧に表示され、だれでも参加できるようになります。参加者はリスナーとして入室します。"}
            </div>
          </section>
        )}

        {/* 公開スペースの参加リクエスト(ホストのみ) */}
        {isHost && roomPublic && joinRequests.length > 0 && (
          <section
            className="card"
            style={{ padding: 14, border: "1px solid rgba(29,155,240,0.55)" }}
          >
            <h2 style={{ margin: 0, fontSize: 16 }}>
              公開スペースの参加リクエスト({joinRequests.length} 人)
            </h2>
            <p style={{ margin: "6px 0 0", fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6 }}>
              公開スペースの参加リクエストは自動で承認されます。ここに残っている場合のみ、手動で承認・拒否できます。
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 10 }}>
              {joinRequests.map((req) => {
                const busy = actionBusy === `joinreq:${req.requestId}`;
                return (
                  <div key={req.requestId} style={rosterRow}>
                    <Avatar name={req.name} seed={req.account} avatarRef={req.avatar} size={30} />
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="truncate" style={{ fontSize: 14, fontWeight: 600 }}>
                        {req.name}
                      </div>
                      <div className="truncate" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        リスナー ・ @{shortAccount(req.account)}
                      </div>
                    </div>
                    <Button
                      size="sm"
                      disabled={actionBusy !== null}
                      onClick={() => void approveJoinRequest(req)}
                    >
                      {busy ? "承認中…" : "承認"}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={actionBusy !== null}
                      onClick={() => void denyJoinRequest(req)}
                    >
                      拒否
                    </Button>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* スピーカー */}
        <section>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              marginBottom: 8,
              flexWrap: "wrap",
            }}
          >
            <h2 style={{ margin: 0, fontSize: 16 }}>スピーカー</h2>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                接続中 {speakers.length} 人(最大 5 人・ホスト含む)
              </span>
              {canManage && (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={actionBusy !== null}
                  onClick={() => void muteAllSpeakers()}
                >
                  {actionBusy === "mute:all" ? "送信中…" : "全員ミュート"}
                </Button>
              )}
            </div>
          </div>
          {speakers.length === 0 ? (
            <div style={{ ...cardBox, color: "var(--text-secondary)", fontSize: 14 }}>
              スピーカーが入室するとここに表示されます。
            </div>
          ) : (
            <div style={{ display: "grid", gridTemplateColumns: `repeat(auto-fit, minmax(${hasSpeakerVideo ? 220 : 150}px, 1fr))`, gap: 10 }}>
              {speakers.map((p) => {
                const m = roster?.members.find((x) => x.identity === p.identity);
                const busyRole = m ? actionBusy === `role:${m.memberId}:listener` : false;
                const busyMute = actionBusy === `mute:${p.identity}`;
                return (
                  <div key={p.identity} style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                    <SpeakerCard p={p} avatarRef={avatarFor(p.account, p.avatar)} />
                    {canManage && p.role === "speaker" && !p.isLocal && (
                      <div style={{ display: "flex", gap: 6, justifyContent: "center", flexWrap: "wrap" }}>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={actionBusy !== null}
                          onClick={() => void muteSpeaker(p.identity)}
                        >
                          {busyMute ? "送信中…" : "ミュート"}
                        </Button>
                        {m && (
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={actionBusy !== null}
                            onClick={() => void changeMemberRole(m.memberId, p.name, "listener")}
                          >
                            {busyRole ? "変更中…" : "リスナーに戻す"}
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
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
              {listeners.map((p) => {
                const handUp =
                  (p.isLocal && speakRequested) || (canManage && requestedIdentities.has(p.identity));
                return (
                  <span
                    key={p.identity}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 6,
                      padding: "4px 10px 4px 4px",
                      borderRadius: "var(--radius-pill)",
                      background: "var(--surface)",
                      border: handUp ? "1px solid var(--blue)" : "1px solid var(--border)",
                      fontSize: 13,
                      maxWidth: "100%",
                    }}
                  >
                    <Avatar name={p.name} seed={p.identity} avatarRef={avatarFor(p.account, p.avatar)} size={26} />
                    <span className="truncate" style={{ maxWidth: 160 }}>
                      {p.name}
                      {p.isLocal ? "(あなた)" : ""}
                    </span>
                    {handUp && (
                      <span style={{ fontSize: 11, color: "var(--blue)", fontWeight: 700 }}>挙手中</span>
                    )}
                  </span>
                );
              })}
            </div>
          )}
        </section>

        {/* 挙手の承認待ち(ホスト/共同ホスト) */}
        {canManage && speakRequests.length > 0 && (
          <section
            className="card"
            style={{ padding: 14, border: "1px solid rgba(29,155,240,0.55)" }}
          >
            <h2 style={{ margin: 0, fontSize: 16 }}>
              挙手して発言したい人({speakRequests.length} 人)
            </h2>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 10 }}>
              {speakRequests.map((req) => {
                const busyRole = actionBusy === `role:${req.memberId}:speaker`;
                const busyDecline = actionBusy === `decline:${req.memberId}`;
                return (
                  <div key={req.memberId} style={rosterRow}>
                    <Avatar name={req.name} seed={req.identity} avatarRef={avatarFor(req.account, req.avatar)} size={30} />
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="truncate" style={{ fontSize: 14, fontWeight: 600 }}>
                        {req.name}
                        <span style={{ marginLeft: 6, fontSize: 11, color: "var(--blue)" }}>挙手中</span>
                      </div>
                      <div className="truncate" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        リスナー ・ @{shortAccount(req.account)}
                      </div>
                    </div>
                    <Button
                      size="sm"
                      disabled={actionBusy !== null}
                      onClick={() => void changeMemberRole(req.memberId, req.name, "speaker")}
                    >
                      {busyRole ? "承認中…" : "話者に承認"}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={actionBusy !== null}
                      onClick={() => void declineSpeak(req.memberId, req.name)}
                    >
                      {busyDecline ? "却下中…" : "却下"}
                    </Button>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* スペース内チャット(E2EE データストリーム。接続中の参加者だけに届く) */}
        <section className="card" style={{ padding: 14 }}>
          <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <h2 style={{ margin: 0, fontSize: 16 }}>スペース内チャット</h2>
            <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              接続中の人にだけ届きます(このタブ内では退出後も履歴を表示)
            </span>
          </div>
          <div
            ref={chatListRef}
            aria-live="polite"
            style={{
              marginTop: 10,
              height: 220,
              overflowY: "auto",
              display: "flex",
              flexDirection: "column",
              gap: 10,
              padding: "10px 8px",
              borderRadius: "var(--radius-control)",
              border: "1px solid var(--border)",
              background: "var(--inset-bg)",
            }}
          >
            {chatMessages.length === 0 ? (
              <div style={{ margin: "auto", textAlign: "center", fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.7 }}>
                まだメッセージはありません。
                <br />
                リスナーも送信できます(1000 文字まで)。
              </div>
            ) : (
              chatMessages.map((m) => {
                const p = participants.find((x) => x.identity === m.from);
                const isLocalMsg =
                  m.from === localIdentity ||
                  (!!myAccount && !!m.account && m.account === myAccount);
                const name = m.name || p?.name || (isLocalMsg ? displayName : "参加者") || "参加者";
                const msgAccount = m.account || p?.account || "";
                const msgAvatar = m.avatar || (p ? avatarFor(p.account, p.avatar) : avatarFor(msgAccount));
                return (
                  <div key={`${m.from}:${m.id}`} style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
                    <Avatar name={name} seed={m.from} avatarRef={msgAvatar} size={26} />
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "baseline", gap: 6, flexWrap: "wrap" }}>
                        <span style={{ fontWeight: 700, fontSize: 13 }}>
                          {name}
                          {isLocalMsg ? "(あなた)" : ""}
                        </span>
                        <span style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                          {roleLabel(p?.role ?? m.role ?? (isLocalMsg ? role : "listener"))} ・{" "}
                          {messageTime(Math.floor(m.at / 1000))}
                        </span>
                      </div>
                      <div
                        style={{
                          fontSize: 14,
                          lineHeight: 1.55,
                          whiteSpace: "pre-wrap",
                          wordBreak: "break-word",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {m.body}
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
            <span style={{ fontSize: 12, color: "var(--text-secondary)", marginRight: 2 }}>リアクション</span>
            {SPACE_REACTIONS.map((emoji) => (
              <button
                key={emoji}
                type="button"
                disabled={!canReaction}
                aria-label={`リアクション ${emoji} を送る`}
                title={`${emoji} を送る`}
                onClick={() => void sendReaction(emoji)}
                style={{ ...reactionButtonStyle, opacity: canReaction ? 1 : 0.45 }}
              >
                {emoji}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", alignItems: "flex-end", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
            <textarea
              value={chatDraft}
              onChange={(e) => {
                setChatDraft(e.target.value);
                if (chatError) setChatError("");
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  if (!chatSending && canChat && !chatOverLimit && draftLen > 0) void sendChat();
                }
              }}
              aria-label="スペース内チャットのメッセージ"
              placeholder={
                canChat
                  ? "メッセージを入力(Enter で送信、Shift+Enter で改行)"
                  : "接続が完了すると送信できます"
              }
              rows={2}
              disabled={!canChat || chatSending}
              style={{
                ...inputStyle,
                flex: "1 1 220px",
                minHeight: 54,
                resize: "vertical",
                fontFamily: "inherit",
                lineHeight: 1.5,
              }}
            />
            <Button
              onClick={() => void sendChat()}
              disabled={!canChat || chatSending || draftLen === 0 || chatOverLimit}
            >
              {chatSending ? "送信中…" : "送信"}
            </Button>
          </div>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
              marginTop: 6,
              fontSize: 12,
              color: "var(--text-secondary)",
            }}
          >
            <span>
              {!canChat
                ? connection === "connected"
                  ? "接続が完了するまで送信できません"
                  : "接続が完了すると送信できます"
                : chatOverLimit
                  ? null
                  : draftLen > SPACE_CHAT_MAX_GRAPHEMES - 20
                    ? `残り ${SPACE_CHAT_MAX_GRAPHEMES - draftLen} 文字`
                    : "暗号化して送信"}
              {chatOverLimit && canChat && (
                <span style={{ color: "var(--red)", fontWeight: 700 }}>
                  {draftLen - SPACE_CHAT_MAX_GRAPHEMES} 文字オーバー
                </span>
              )}
            </span>
            {chatError && (
              <span role="alert" style={{ color: "var(--red)" }}>
                {chatError}
              </span>
            )}
          </div>
        </section>

        {/* ホスト操作(共同ホストは話者管理のみ) */}
        {canManage && (
          <section className="card" style={{ padding: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <h2 style={{ margin: 0, fontSize: 16, flex: 1 }}>
                {isHost ? "ホスト操作" : "共同ホスト操作"}
              </h2>
              {isHost && (
                <>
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
                </>
              )}
            </div>
            <p style={{ margin: "8px 0 0", fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.7 }}>
              {isHost
                ? "招待リンクは招待したアカウントでサインインしているときだけ使えます。"
                : "共同ホストとして、話者の承認・ミュート・役割変更を行えます(招待・退出・終了はホストのみ)。"}
            </p>

            {isHost && inviteOpen && (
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
                  <span style={labelText}>招待する相手のアカウント ID</span>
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
                    {inviteBusy ? "招待リンクを発行中…" : "招待リンクを発行"}
                  </Button>
                </div>
              </div>
            )}

            {isHost && lastInvite && (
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
                  招待されたアカウントでサインインした状態で、リンクを開いてもらってください。
                  リンクはスペース終了まで有効で、退出させると使えなくなります。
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
                      const busyRole = actionBusy === `role:${m.memberId}:${m.role === "speaker" ? "listener" : "speaker"}`;
                      const busyCancelPromote = actionBusy === `role:${m.memberId}:listener`;
                      const busyMute = actionBusy === `mute:${m.identity}`;
                      const busyCohost = actionBusy === `cohost:${m.memberId}`;
                      return (
                        <div key={m.memberId} style={rosterRow}>
                          <Avatar name={m.name} seed={m.account} avatarRef={avatarFor(m.account, m.avatar)} size={30} />
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div className="truncate" style={{ fontSize: 14, fontWeight: 600 }}>
                              {m.name}
                              <span style={{ marginLeft: 6, fontSize: 11, color: online ? "var(--green)" : "var(--text-secondary)" }}>
                                {online ? "接続中" : "オフライン"}
                              </span>
                            </div>
                            <div className="truncate" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                              {roleLabel(m.role)} ・ @{shortAccount(m.account)}
                              {m.cohost ? " ・ 共同ホスト" : ""}
                              {m.role === "listener" && m.promoteRequested ? " ・ 昇格の同意待ち" : ""}
                            </div>
                          </div>
                          {m.role === "speaker" && online && (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={actionBusy !== null}
                              onClick={() => void muteSpeaker(m.identity)}
                            >
                              {busyMute ? "送信中…" : "ミュート"}
                            </Button>
                          )}
                          {m.role === "speaker" ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={actionBusy !== null}
                              onClick={() => void changeMemberRole(m.memberId, m.name, "listener")}
                            >
                              {busyRole ? "変更中…" : "リスナーに戻す"}
                            </Button>
                          ) : m.promoteRequested ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={actionBusy !== null}
                              onClick={() => void changeMemberRole(m.memberId, m.name, "listener")}
                            >
                              {busyCancelPromote ? "取消中…" : "昇格依頼を取り消す"}
                            </Button>
                          ) : (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={actionBusy !== null}
                              onClick={() => void changeMemberRole(m.memberId, m.name, "speaker")}
                            >
                              {busyRole ? "依頼中…" : "話者に昇格"}
                            </Button>
                          )}
                          {isHost && (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={actionBusy !== null}
                              onClick={() => void changeCohost(m.memberId, m.name, !m.cohost)}
                            >
                              {busyCohost
                                ? "変更中…"
                                : m.cohost
                                  ? "共同ホスト権限を取り消す"
                                  : "共同ホスト権限を付与"}
                            </Button>
                          )}
                          {isHost && (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={actionBusy !== null}
                              onClick={() => void removeParticipantOrInvite(m.account, m.name, true)}
                            >
                              {busy ? "更新中…" : "退出させる"}
                            </Button>
                          )}
                        </div>
                      );
                    })}
                </div>
              )}
            </div>

            {isHost && rosterInvites.length > 0 && (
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
                        <Avatar
                          name={inv.name}
                          seed={inv.account}
                          avatarRef={contactAvatars.get(inv.account) ?? ""}
                          size={30}
                        />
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
              ? "スピーカーとして参加中です。「ミュート解除して発言」を押すとマイクの音声が配信されます。"
              : "リスナーとして参加中です。発言するには挙手してホストに承認してもらう必要があります。チャットも送信できます。"}
            録音・文字起こしは行いません。
          </p>
        )}
      </div>

      {/* リアクションの演出(名前は出さず、絵文字だけを短く浮かせる) */}
      {reactions.length > 0 && (
        <div
          aria-hidden
          style={{
            position: "fixed",
            right: mobile ? 10 : 24,
            bottom: mobile
              ? "calc(140px + env(safe-area-inset-bottom, 0px))"
              : 96,
            zIndex: 260,
            display: "flex",
            flexDirection: "column",
            alignItems: "flex-end",
            gap: 4,
            pointerEvents: "none",
          }}
        >
          {reactions.map((r) => (
            <div
              key={r.key}
              className="space-reaction-float"
              style={{ fontSize: 26, lineHeight: 1, filter: "drop-shadow(0 2px 4px rgba(0,0,0,0.45))" }}
            >
              {r.emoji}
            </div>
          ))}
        </div>
      )}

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
            backgroundColor: "var(--floating-bg)",
            backdropFilter: "blur(8px)",
            maxWidth: 620,
            width: "100%",
            boxSizing: "border-box",
          }}
        >
          {isSpeaker ? (
            <>
              <Button
                variant={localMicOn ? "secondary" : "primary"}
                disabled={micBusy || cameraBusy || noiseBusy || roleSwitching || connection !== "connected" || !e2eeEnabled || (!localMicOn && !!encryptionError)}
                onClick={() => void toggleMic()}
              >
                {micBusy ? "マイク準備中…" : localMicOn ? "マイクをミュート" : "ミュート解除して発言"}
              </Button>
              <Button
                variant={localCameraOn ? "secondary" : "primary"}
                disabled={cameraBusy || micBusy || noiseBusy || roleSwitching || connection !== "connected" || !e2eeEnabled || (!localCameraOn && !!encryptionError)}
                onClick={() => void toggleCamera()}
              >
                {cameraBusy ? "カメラ準備中…" : localCameraOn ? "カメラをオフ" : "カメラをオン"}
              </Button>
              <label
                title="内カメラは自分向き、外カメラは周囲向きです(外カメラ対応端末のみ)。カメラがオフのときは次にオンにしたときの向きになります。"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 12, color: "var(--text-secondary)" }}
              >
                <span>カメラ</span>
                <select
                  aria-label="使用するカメラ"
                  value={cameraFacing}
                  disabled={cameraBusy || micBusy || noiseBusy || roleSwitching || connection !== "connected" || !e2eeEnabled || !!encryptionError}
                  onChange={(e) => {
                    const next = e.target.value;
                    if (next === "user" || next === "environment") {
                      void changeCameraFacing(next);
                    }
                  }}
                  style={{
                    fontSize: 12,
                    padding: "4px 6px",
                    background: "var(--black)",
                    color: "var(--text-primary)",
                    border: "1px solid var(--border)",
                    borderRadius: "var(--radius-control)",
                  }}
                >
                  <option value="user">内カメラ</option>
                  <option value="environment">外カメラ</option>
                </select>
              </label>
              <label
                title="標準: ブラウザ標準の抑制 / 強め: 環境音をさらに抑える / オフ: ノイズ抑制なし(エコーキャンセルと自動音量調整は有効)"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 12, color: "var(--text-secondary)" }}
              >
                <span>ノイズ</span>
                <select
                  aria-label="ノイズキャンセル"
                  value={noiseMode}
                  disabled={noiseBusy || micBusy || roleSwitching}
                  onChange={(e) => {
                    const next = e.target.value;
                    if (next === "standard" || next === "strong" || next === "off") {
                      void changeNoiseMode(next);
                    }
                  }}
                  style={{
                    fontSize: 12,
                    padding: "4px 6px",
                    background: "var(--black)",
                    color: "var(--text-primary)",
                    border: "1px solid var(--border)",
                    borderRadius: "var(--radius-control)",
                  }}
                >
                  <option value="standard">標準</option>
                  <option value="strong">強め</option>
                  <option value="off">オフ</option>
                </select>
              </label>
              {!isHost && (
                <Button
                  variant="secondary"
                  disabled={roleSwitching || noiseBusy}
                  onClick={() => void stepDownAsSpeaker()}
                >
                  {roleSwitching ? "切り替え中…" : "リスナーに戻る"}
                </Button>
              )}
            </>
          ) : (
            <>
              <span style={{ fontSize: 13, color: "var(--text-secondary)", padding: "0 6px" }}>
                {roleSwitching
                  ? "役割を切り替え中…"
                  : promoteRequested
                    ? "スピーカー昇格の確認待ち"
                    : speakRequested
                      ? "挙手中(ホストの承認待ち)"
                      : "リスナー(聴くだけ)"}
              </span>
              {!promoteRequested && (
                <Button
                  variant={speakRequested ? "secondary" : "primary"}
                  disabled={speakBusy || roleSwitching || connection === "disconnected"}
                  onClick={() => void toggleSpeakRequest()}
                >
                  {speakBusy
                    ? "送信中…"
                    : speakRequested
                      ? "挙手を取り下げる"
                      : "挙手して話す"}
                </Button>
              )}
            </>
          )}
          {audioBlocked && (
            <Button variant="secondary" onClick={() => void enableAudio()}>
              音声を有効にする
            </Button>
          )}
          <Button variant="danger" onClick={leaveRoom} disabled={actionBusy === "leave"}>
            {actionBusy === "leave"
              ? "終了中…"
              : isHost
                ? hostLeavesAlone
                  ? "退出（スペースを終了）"
                  : "退出（スペースは継続）"
                : "退出"}
          </Button>
        </div>
      </div>
    </div>
  );
}

function SpeakerCard({ p, avatarRef }: { p: SpaceAudioParticipant; avatarRef?: string }) {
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
      {p.videoTrack ? (
        <div
          style={{
            width: "100%",
            borderRadius: "var(--radius-control)",
            overflow: "hidden",
            boxShadow: p.isSpeaking ? "0 0 0 3px rgba(0,186,124,0.35)" : "none",
          }}
        >
          <SpaceVideoView
            track={p.videoTrack}
            label={`${p.name} のカメラ映像`}
            mirrored={p.isLocal && (p.cameraFacing ?? "user") === "user"}
          />
        </div>
      ) : (
        <div
          style={{
            borderRadius: "var(--radius-pill)",
            padding: 3,
            boxShadow: p.isSpeaking ? "0 0 0 3px rgba(0,186,124,0.35)" : "none",
          }}
        >
          <Avatar name={p.name} seed={p.identity} avatarRef={avatarRef} size={54} />
        </div>
      )}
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
            background: p.role === "host" ? "var(--blue-soft)" : "var(--chip-bg)",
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

function SpaceVideoView({
  track,
  label,
  mirrored,
}: {
  track: MediaStreamTrack;
  label: string;
  mirrored?: boolean;
}) {
  const videoRef = React.useRef<HTMLVideoElement | null>(null);
  React.useEffect(() => {
    const el = videoRef.current;
    if (!el) return;
    el.srcObject = new MediaStream([track]);
    el.muted = true;
    void el.play().catch(() => undefined);
    return () => {
      el.srcObject = null;
    };
  }, [track]);
  return (
    <video
      ref={videoRef}
      autoPlay
      playsInline
      muted
      aria-label={label}
      style={{
        display: "block",
        width: "100%",
        aspectRatio: "16 / 9",
        objectFit: "cover",
        background: "#000",
        transform: mirrored ? "scaleX(-1)" : undefined,
      }}
    />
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
  background: "var(--inset-bg)",
  flexWrap: "wrap",
};

const reactionButtonStyle: React.CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  width: 34,
  height: 30,
  padding: 0,
  borderRadius: "var(--radius-pill)",
  border: "1px solid var(--border)",
  background: "var(--surface)",
  fontSize: 16,
  lineHeight: 1,
  cursor: "pointer",
};
