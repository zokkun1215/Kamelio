// web 以外のビルドで "kamelio:web-engine" に当たる代替(呼ばれることはない)。

export function webInvoke(): Promise<unknown> {
  return Promise.reject("web engine is not available in this build");
}

export function webListen(): () => void {
  return () => {};
}

export function resetWebStorage(): Promise<void> {
  return Promise.reject("web engine is not available in this build");
}
