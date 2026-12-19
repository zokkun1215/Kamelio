// スイッチ(トグル)。オンは青(--blue)、オフはグレー(--text-secondary)で、
// 黒い背景の上でも状態が分かるようにする。
// かつてオンを未定義の var(--accent) で描いていたため透明になり、
// オフも --surface(ほぼ黒)で背景に溶けていた(2026-12-08)。

export function Toggle({
  checked,
  onChange,
  label,
  disabled = false,
  busy = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  disabled?: boolean;
  busy?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      aria-busy={busy || undefined}
      disabled={disabled || busy}
      onClick={() => onChange(!checked)}
      style={{
        width: 40,
        height: 22,
        borderRadius: "var(--radius-pill)",
        border: "none",
        cursor: busy ? "wait" : disabled ? "default" : "pointer",
        backgroundColor: checked ? "var(--blue)" : "var(--text-secondary)",
        position: "relative",
        flexShrink: 0,
        transition: "background-color 0.15s",
        opacity: disabled && !busy ? 0.5 : 1,
        padding: 0,
      }}
    >
      <span
        style={{
          position: "absolute",
          top: 3,
          left: checked ? 21 : 3,
          width: 16,
          height: 16,
          borderRadius: "var(--radius-control)",
          backgroundColor: "#fff",
          transition: "left 0.15s",
        }}
      />
    </button>
  );
}
