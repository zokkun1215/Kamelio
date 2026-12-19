import React from "react";

// DESIGN.md: ボタンは pill 形状。primary はアクセント色、secondary は輪郭線。
type Variant = "primary" | "secondary" | "danger" | "large";
type Size = "md" | "sm";

export function Button({
  variant = "primary",
  size = "md",
  children,
  onClick,
  disabled,
  fullWidth,
  style,
  type,
}: {
  variant?: Variant;
  size?: Size;
  children: React.ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  fullWidth?: boolean;
  style?: React.CSSProperties;
  type?: "button" | "submit";
}) {
  const classes = ["btn", `btn-${variant}`];
  if (variant !== "large") classes.push(size === "sm" ? "btn-sm" : "btn-md");
  return (
    <button
      type={type ?? "button"}
      className={classes.join(" ")}
      onClick={onClick}
      disabled={disabled}
      style={{ ...(fullWidth ? { width: "100%" } : null), ...style }}
    >
      {children}
    </button>
  );
}
