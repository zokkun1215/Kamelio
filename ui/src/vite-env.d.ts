/// <reference types="vite/client" />

declare module "*.onnx?url" {
  const src: string;
  export default src;
}
