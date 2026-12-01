import React from "react";

// DESIGN.md §4 Buttons: pill-shaped, 36px 高さ、primary は X Blue
type Variant = "primary" | "secondary" | "danger" | "large";

const styles: Record<Variant, React.CSSProperties> = {
  primary: {
    backgroundColor: "var(--blue)",
    color: "#fff",
    border: "none",
    height: 36,
    fontSize: 15,
    padding: "0 16px",
  },
  secondary: {
    backgroundColor: "transparent",
    color: "var(--text-primary)",
    border: "1px solid #536471",
    height: 36,
    fontSize: 15,
    padding: "0 16px",
  },
  danger: {
    backgroundColor: "var(--red)",
    color: "#fff",
    border: "none",
    height: 36,
    fontSize: 15,
    padding: "0 16px",
  },
  large: {
    backgroundColor: "var(--blue)",
    color: "#fff",
    border: "none",
    height: 52,
    fontSize: 17,
    padding: "0 32px",
    width: "100%",
  },
};

export function Button({
  variant = "primary",
  children,
  onClick,
  disabled,
  fullWidth,
  style,
  type,
}: {
  variant?: Variant;
  children: React.ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  fullWidth?: boolean;
  style?: React.CSSProperties;
  type?: "button" | "submit";
}) {
  const [hover, setHover] = React.useState(false);
  const base = styles[variant];
  const hoverBg =
    variant === "primary" || variant === "large"
      ? "var(--blue-hover)"
      : variant === "danger"
        ? "#c81e28"
        : "rgba(239, 243, 244, 0.1)";
  return (
    <button
      type={type ?? "button"}
      onClick={onClick}
      disabled={disabled}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{
        ...base,
        fontWeight: 700,
        borderRadius: "var(--radius-pill)",
        cursor: disabled ? "not-allowed" : "pointer",
        opacity: disabled ? 0.5 : 1,
        transition: "background-color 0.2s, border-color 0.2s",
        backgroundColor: hover && !disabled ? hoverBg : base.backgroundColor,
        width: fullWidth ? "100%" : base.width,
        ...style,
      }}
    >
      {children}
    </button>
  );
}
