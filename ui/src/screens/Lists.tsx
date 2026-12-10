import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ScreenHeader } from "../components/ScreenHeader";
import { PostCard } from "../components/PostCard";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { Icon } from "../components/Icon";
import { shortId, useUiStore } from "../store";
import { friendlyError } from "../format";
import {
  createList,
  deleteList,
  getLists,
  listTimeline,
  patchNodeCountsAsync,
  renameList,
  setListMember,
  type ListInfo,
  type PostInfo,
} from "../backend";

// リストはこの端末だけのもの(相手にもノードにも知られない)。メンバーの投稿は、
// フォローしていなくてもタイムラインの同期で取ってくる。
export function ListsScreen() {
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const [lists, setLists] = React.useState<ListInfo[] | null>(null);
  const [name, setName] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const load = React.useCallback(() => {
    let alive = true;
    getLists()
      .then((xs) => alive && setLists(xs))
      .catch((e) => {
        if (!alive) return;
        setLists([]);
        showToast(friendlyError(e));
      });
    return () => {
      alive = false;
    };
  }, [showToast]);
  React.useEffect(load, [load]);

  const create = async () => {
    const n = name.trim();
    if (!n || busy) return;
    setBusy(true);
    try {
      const id = await createList(n);
      setName("");
      navigate(`/lists/${id}`);
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <ScreenHeader title="リスト" />
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void create();
        }}
        style={{ display: "flex", gap: 8, padding: 16, borderBottom: "1px solid var(--border)" }}
      >
        <input
          className="text-input"
          aria-label="新しいリストの名前"
          placeholder="新しいリストの名前"
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
          }}
        />
        <Button type="submit" disabled={!name.trim() || busy} style={{ flexShrink: 0 }}>
          {busy ? "作成中…" : "作成"}
        </Button>
      </form>
      {lists === null ? (
        <div style={{ padding: 16 }}>
          <div className="skeleton" style={{ height: 56 }} />
        </div>
      ) : lists.length === 0 ? (
        <div className="empty-state">
          <strong>リストはまだありません</strong>
          リストを作成してユーザーページの「リストに追加」からアカウントを追加すると、そのアカウントの投稿だけをまとめて読めます。
          リストはこの端末だけの設定で、追加した相手には知られません。
        </div>
      ) : (
        lists.map((l) => (
          <button
            key={l.id}
            type="button"
            className="row-hover"
            onClick={() => navigate(`/lists/${l.id}`)}
            style={{ display: "flex", alignItems: "center", gap: 12, width: "100%", padding: "12px 16px", background: "none", border: "none", borderBottom: "1px solid var(--border)", color: "inherit", cursor: "pointer", textAlign: "left" }}
          >
            <span style={{ width: 40, height: 40, borderRadius: 8, backgroundColor: "var(--surface)", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--blue)", flexShrink: 0 }}>
              <Icon name="list" size={20} />
            </span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div className="truncate" style={{ fontWeight: 700 }}>{l.name}</div>
              <div style={{ color: "var(--text-secondary)", fontSize: 14 }}>{l.members.length} 人</div>
            </div>
          </button>
        ))
      )}
    </div>
  );
}

export function ListScreen() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const showToast = useUiStore((s) => s.showToast);
  const feedVersion = useUiStore((s) => s.feedVersion);
  const [list, setList] = React.useState<ListInfo | null | undefined>(undefined);
  const [posts, setPosts] = React.useState<PostInfo[] | null>(null);
  const [tab, setTab] = React.useState<"posts" | "members">("posts");
  const [renaming, setRenaming] = React.useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const reqRef = React.useRef(0);

  const load = React.useCallback(() => {
    // 別のリストへ移ったあとに前のリストの遅れた応答で上書きしない。
    const req = ++reqRef.current;
    const alive = () => reqRef.current === req;
    getLists()
      .then((ls) => alive() && setList(ls.find((l) => l.id === id) ?? null))
      .catch((e) => {
        if (!alive()) return;
        setList(null);
        showToast(friendlyError(e));
      });
    listTimeline(id)
      .then((p) => {
        if (!alive()) return;
        setPosts(p);
        patchNodeCountsAsync(p, alive, (updater) => setPosts((cur) => (cur ? updater(cur) : cur)));
      })
      .catch((e) => {
        if (!alive()) return;
        setPosts([]);
        showToast(friendlyError(e));
      });
    return () => {
      reqRef.current += 1;
    };
  }, [id, showToast]);
  React.useEffect(load, [load, feedVersion]);
  React.useEffect(() => {
    setList(undefined);
    setPosts(null);
    setRenaming(null);
    setConfirmDelete(false);
  }, [id]);

  const rename = async () => {
    const n = renaming?.trim();
    if (!n || busy) return;
    setBusy(true);
    try {
      await renameList(id, n);
      setRenaming(null);
      load();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await deleteList(id);
      showToast("リストを削除しました");
      navigate("/lists", { replace: true });
    } catch (e) {
      showToast(friendlyError(e));
      setBusy(false);
    }
  };
  const removeMember = async (account: string) => {
    if (busy) return;
    setBusy(true);
    try {
      await setListMember(id, account, false);
      load();
    } catch (e) {
      showToast(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  if (list === null) {
    return (
      <div>
        <ScreenHeader title="リスト" showBack />
        <div className="empty-state">
          <strong>リストが見つかりません</strong>
        </div>
      </div>
    );
  }

  return (
    <div>
      <ScreenHeader title={list?.name ?? "リスト"} subtitle={list ? `${list.members.length} 人` : undefined} showBack />
      <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 16px", borderBottom: "1px solid var(--border)", flexWrap: "wrap" }}>
        {renaming !== null ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void rename();
            }}
            style={{ display: "flex", gap: 8, flex: 1 }}
          >
            <input
              className="text-input"
              aria-label="リストの名前"
              value={renaming}
              onChange={(e) => setRenaming(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.nativeEvent.isComposing || e.keyCode === 229)) e.preventDefault();
                if (e.key === "Escape") setRenaming(null);
              }}
              autoFocus
            />
            <Button type="submit" disabled={!renaming.trim() || busy} style={{ flexShrink: 0 }}>
              保存
            </Button>
            <Button type="button" variant="secondary" disabled={busy} onClick={() => setRenaming(null)} style={{ flexShrink: 0 }}>
              キャンセル
            </Button>
          </form>
        ) : (
          <>
            <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setRenaming(list?.name ?? "")}>
              名前を変更
            </Button>
            {confirmDelete ? (
              <>
                <span style={{ fontSize: 13 }}>削除しますか？</span>
                <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setConfirmDelete(false)}>
                  やめる
                </Button>
                <Button variant="danger" style={{ height: 32, fontSize: 13 }} disabled={busy} onClick={() => void remove()}>
                  削除
                </Button>
              </>
            ) : (
              <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => setConfirmDelete(true)}>
                リストを削除
              </Button>
            )}
          </>
        )}
      </div>
      <div role="tablist" style={{ display: "flex", borderBottom: "1px solid var(--border)" }}>
        {(
          [
            ["posts", "投稿"],
            ["members", "メンバー"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className="row-hover"
            style={{ flex: 1, background: "none", border: "none", padding: "16px 0", fontSize: 15, fontWeight: tab === key ? 700 : 500, color: tab === key ? "var(--text-primary)" : "var(--text-secondary)", cursor: "pointer", position: "relative" }}
          >
            {label}
            {tab === key && (
              <span style={{ position: "absolute", bottom: 0, left: "50%", transform: "translateX(-50%)", width: 56, height: 4, borderRadius: 2, backgroundColor: "var(--blue)" }} />
            )}
          </button>
        ))}
      </div>
      {tab === "members" ? (
        !list || list.members.length === 0 ? (
          <div className="empty-state">
            <strong>メンバーはいません</strong>
            ユーザーページの「リストに追加」からアカウントを追加できます。
          </div>
        ) : (
          list.members.map((m) => (
            <div key={m.account} style={{ display: "flex", alignItems: "center", gap: 12, padding: "8px 16px", borderBottom: "1px solid var(--border)" }}>
              <button
                type="button"
                onClick={() => navigate(`/u/${m.account}`)}
                style={{ display: "flex", alignItems: "center", gap: 12, flex: 1, minWidth: 0, background: "none", border: "none", padding: 0, color: "inherit", cursor: "pointer", textAlign: "left" }}
              >
                <Avatar name={m.name} seed={m.account} avatarRef={m.avatar} size={40} />
                <div style={{ minWidth: 0 }}>
                  <div className="truncate" style={{ fontWeight: 700 }}>{m.name}</div>
                  <div style={{ color: "var(--text-secondary)", fontSize: 14 }}>@{shortId(m.account)}</div>
                </div>
              </button>
              <Button variant="secondary" style={{ height: 32, fontSize: 13 }} onClick={() => void removeMember(m.account)}>
                外す
              </Button>
            </div>
          ))
        )
      ) : posts === null ? (
        <div style={{ padding: 16 }}>
          <div className="skeleton" style={{ height: 72 }} />
        </div>
      ) : posts.length === 0 ? (
        <div className="empty-state">
          <strong>まだ投稿がありません</strong>
          メンバーの投稿は、次のタイムラインの同期で届きます。
        </div>
      ) : (
        posts.map((p) => <PostCard key={p.key} post={p} onChanged={load} />)
      )}
    </div>
  );
}
