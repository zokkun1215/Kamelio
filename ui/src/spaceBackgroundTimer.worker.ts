// バックグラウンドタブでもタイマー間引きの影響を抑える軽量タイマー Worker。
// メインスレッドの setTimeout はモバイルブラウザの非表示タブで 1 分以上に
// 間引かれることがあるが、音声再生中の Dedicated Worker タイマーは追従しやすい。

type TimerRequest =
  | { type: "schedule"; id: number; delayMs: number }
  | { type: "cancel"; id: number };

const timers = new Map<number, ReturnType<typeof setTimeout>>();

self.onmessage = (event: MessageEvent<TimerRequest>) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "cancel") {
    const t = timers.get(msg.id);
    if (t !== undefined) {
      clearTimeout(t);
      timers.delete(msg.id);
    }
    return;
  }
  if (msg.type === "schedule") {
    const existing = timers.get(msg.id);
    if (existing !== undefined) clearTimeout(existing);
    const delay = Math.max(0, Math.min(Number(msg.delayMs) || 0, 60_000));
    const t = setTimeout(() => {
      timers.delete(msg.id);
      self.postMessage({ type: "fire", id: msg.id });
    }, delay);
    timers.set(msg.id, t);
  }
};
