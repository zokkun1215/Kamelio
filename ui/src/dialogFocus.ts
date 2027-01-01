import React from "react";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type=\"hidden\"])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex=\"-1\"])",
].join(",");

function focusableIn(container: HTMLElement | null): HTMLElement[] {
  if (!container) return [];
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute("hidden") && el.getClientRects().length > 0,
  );
}

/**
 * モーダル/ダイアログのフォーカス管理。開いたときにコンテナ内の最初の操作可能要素へ移し、
 * Tab/Shift+Tab をコンテナ内に閉じ込め、閉じたら開く前にフォーカスのあった要素へ戻す。
 * コンポーネントは常にマウントされたまま `active` で表示を切り替える場合も使える。
 */
export function useDialogFocus(
  active: boolean,
  containerRef: React.RefObject<HTMLElement | null>,
): void {
  const openerRef = React.useRef<HTMLElement | null>(null);
  React.useEffect(() => {
    if (!active) return;
    openerRef.current =
      typeof document !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const container = containerRef.current;
    const focusable = focusableIn(container);
    // autoFocus 等で既にダイアログ内へフォーカス済みなら、その位置を奪わない。
    if (!container?.contains(document.activeElement)) {
      (focusable[0] ?? container)?.focus();
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Tab") return;
      const current = containerRef.current;
      if (!current) return;
      const items = focusableIn(current);
      if (items.length === 0) {
        e.preventDefault();
        current.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const activeEl = document.activeElement;
      if (e.shiftKey) {
        if (activeEl === first || !current.contains(activeEl)) {
          e.preventDefault();
          last.focus();
        }
      } else if (activeEl === last || !current.contains(activeEl)) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      const opener = openerRef.current;
      openerRef.current = null;
      if (opener?.isConnected) opener.focus();
    };
  }, [active, containerRef]);
}
