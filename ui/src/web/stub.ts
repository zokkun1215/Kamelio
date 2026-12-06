// web 以外のビルドで "kamelio:web-engine" に当たる代替(呼ばれることはない)。

export function webInvoke(): Promise<unknown> {
  return Promise.reject("web engine is not available in this build");
}

export function webEngineError(): string | null {
  return null;
}

export function webEngineReady(): Promise<void> {
  return Promise.resolve();
}
