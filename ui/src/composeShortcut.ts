// キーボードショートカットの判定。DOM に依存しない純粋な関数にしてテストできるようにする。

export interface ComposeShortcutOptions {
  /** フォーカス中の要素が文字入力を受け付けるか。 */
  targetEditable: boolean;
  /** 投稿モーダルが既に開いているか。 */
  composeOpen: boolean;
  /** 他のモーダル・メニューが開いているか。 */
  modalOpen: boolean;
}

export interface ComposeShortcutEvent {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  repeat?: boolean;
  isComposing?: boolean;
  keyCode?: number;
  defaultPrevented?: boolean;
}

/** キーイベントの対象が文字入力欄か。 */
export function isEditableEventTarget(target: unknown): boolean {
  if (typeof target !== "object" || target === null) return false;
  const el = target as { tagName?: unknown; isContentEditable?: unknown };
  if (el.isContentEditable === true) return true;
  const tag = typeof el.tagName === "string" ? el.tagName.toUpperCase() : "";
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

/** 修飾キーなしの n キーで新規投稿を開くべきか。 */
export function shouldOpenCompose(
  event: ComposeShortcutEvent,
  options: ComposeShortcutOptions,
): boolean {
  if (event.defaultPrevented || event.repeat) return false;
  // IME の変換中・変換確定の Enter 等で誤爆させない。
  if (event.isComposing || event.keyCode === 229) return false;
  if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return false;
  if (event.key.toLowerCase() !== "n") return false;
  return !options.targetEditable && !options.composeOpen && !options.modalOpen;
}
