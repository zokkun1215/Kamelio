import logoUrl from "../assets/logo.png";

/** kamelio のロゴマーク(赤い花びらと通信ノード)。 */
export function Logo({ size = 32 }: { size?: number }) {
  return (
    <img
      src={logoUrl}
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
      style={{ display: "block", flexShrink: 0 }}
    />
  );
}
