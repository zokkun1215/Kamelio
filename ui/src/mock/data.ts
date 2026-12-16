// ブラウザ開発(vite dev)専用のモックデータ。backend.ts からだけ使う。
// 実機(Tauri)では一切使わない(実在しない投稿やメッセージを本物に見せない)。
import type { ContactInfo, MessageInfo, MyProfile, NotifInfo, PostInfo } from "../backend";

export const now = () => Math.floor(Date.now() / 1000);

export const phrase = [
  "abandon", "ability", "able", "about", "above", "absent",
  "absorb", "abstract", "absurd", "abuse", "access", "accident",
  "account", "accuse", "achieve", "acid", "acoustic", "acquire",
  "across", "act", "action", "actor", "actress", "actual",
].join(" ");

export const linkCode = ["48213", "09371", "66120", "73418", "21057", "90843", "13372", "58210", "34901", "77104", "62239", "05518"];
export const link = { join: 0, accept: 0 };

const ME = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const DEV = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

export const me: MyProfile = {
  account: ME,
  name: "自分のアカウント",
  bio: "kamelio を試している。E2EE で守られた分散 SNS。",
  avatar: "",
  following: 2,
  followers: 2,
  header: "",
  pinned: "",
  published: true,
  device_revoked: false,
};

export const contacts: ContactInfo[] = [
  {
    account: "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9001",
    name: "佐藤 葵",
    devices: 2,
    avatar: "",
    bio: "分散技術とプライバシー。写真を撮ります。",
    following: true,
    verified: true,
  },
  {
    account: "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f900102",
    name: "Kenji Mori",
    devices: 1,
    avatar: "",
    bio: "cryptography / rust / running",
    following: true,
    verified: false,
  },
];

let seq = 10;
function post(author: string, name: string, body: string, ago: number, extra: Partial<PostInfo> = {}): PostInfo {
  seq += 1;
  const id = seq.toString(16).padStart(64, "0");
  return {
    id,
    key: `${author}.${DEV}.${seq}.${id}`,
    author,
    author_name: name,
    author_avatar: "",
    body,
    at: now() - ago,
    from_me: author === ME,
    atts: [],
    reply_to: null,
    repost_of: null,
    like_count: 0,
    reply_count: 0,
    repost_count: 0,
    liked: false,
    reposted: false,
    bookmarked: false,
    verified: false,
    mentions: [],
    ...extra,
  };
}

export const posts: PostInfo[] = [
  post(contacts[0].account, contacts[0].name, "kamelio のノードを自宅のラズパイに立ててみた。メールボックス方式だから、相手がオフラインでもちゃんと届く。", 7200, { like_count: 3, verified: true }),
  post(contacts[1].account, contacts[1].name, "ML-KEM-1024 + X25519 のハイブリッド鍵合意、実装は思ったより素直だった。", 18000, { like_count: 1 }),
  post(ME, me.name, "はじめての投稿です。", 86400),
];
posts.push(post(contacts[1].account, contacts[1].name, "おめでとうございます!", 80000, { reply_to: posts[2].key }));
posts[2].reply_count = 1;

export function isReaction(p: PostInfo): boolean {
  return p.body.trim() === "" && p.atts.length === 0 && !p.repost_of && !p.reply_to;
}

export function addPost(
  body: string,
  atts: string[],
  opts: { replyTo?: string; quoteOf?: string; mentions?: string[]; poll?: { options: string[]; days: number; multi: boolean } } = {},
): PostInfo {
  const replyTo = opts.replyTo;
  const mentions = (opts.mentions ?? []).map((a) => ({
    account: a,
    name: contacts.find((c) => c.account === a)?.name ?? `${a.slice(0, 8)}…`,
  }));
  const p = post(ME, me.name, body, 0, {
    atts,
    reply_to: replyTo ?? null,
    repost_of: opts.quoteOf ?? null,
    mentions,
    poll: opts.poll
      ? {
          options: [...opts.poll.options],
          end: now() + opts.poll.days * 86400,
          multi: opts.poll.multi,
          counts: opts.poll.options.map(() => 0),
          total: 0,
          my_votes: [],
        }
      : undefined,
  });
  posts.unshift(p);
  const parent = replyTo ? posts.find((x) => x.key === replyTo) : undefined;
  if (parent) parent.reply_count += 1;
  return p;
}

export function deletePost(key: string) {
  const i = posts.findIndex((x) => x.key === key);
  if (i >= 0) posts.splice(i, 1);
}

export function react(key: string, action: string) {
  const p = posts.find((x) => x.key === key);
  if (!p) return;
  if (action === "like" && !p.liked) {
    p.liked = true;
    p.like_count += 1;
  } else if (action === "unlike" && p.liked) {
    p.liked = false;
    p.like_count -= 1;
  } else if (action === "repost" && !p.reposted) {
    p.reposted = true;
    p.repost_count += 1;
    posts.unshift(post(ME, me.name, "", 0, { repost_of: key }));
  } else if (action === "unrepost" && p.reposted) {
    p.reposted = false;
    p.repost_count -= 1;
    const i = posts.findIndex((x) => x.from_me && x.repost_of === key && x.body === "");
    if (i >= 0) posts.splice(i, 1);
  }
}

export const messages: Record<string, MessageInfo[]> = {
  [contacts[0].account]: [
    { id: "m1", peer: contacts[0].account, from_me: false, body: "こんにちは!kamelio つながった?", at: now() - 4000, atts: [], read: false, unsent: false },
    { id: "m2", peer: contacts[0].account, from_me: true, body: "つながったよ。E2EE できてる", at: now() - 3900, atts: [], read: false, unsent: false },
  ],
};

export const notifications: NotifInfo[] = [
  {
    id: "n1",
    kind: "reply",
    actor: contacts[1].account,
    actor_name: contacts[1].name,
    actor_avatar: "",
    post_key: posts[3].key,
    text: "おめでとうございます!",
    post_preview: "",
    at: now() - 80000,
    unread: true,
  },
  {
    id: "n2",
    kind: "like",
    actor: contacts[0].account,
    actor_name: contacts[0].name,
    actor_avatar: "",
    post_key: posts[2].key,
    text: "",
    post_preview: posts[2].body,
    at: now() - 82000,
    unread: false,
  },
];

export const media = new Map<string, string>();
