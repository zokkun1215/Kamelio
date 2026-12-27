// web 以外のビルドで "kamelio:web-engine" に当たる代替(呼ばれることはない)。

export function webInvoke(...args: unknown[]): Promise<unknown> {
  void args;
  return Promise.reject("web engine is not available in this build");
}

export function webListen(): () => void {
  return () => {};
}

export function resetWebStorage(): Promise<void> {
  return Promise.reject("web engine is not available in this build");
}

export function decryptMediaBinary(): Promise<Uint8Array> {
  return Promise.reject("web engine is not available in this build");
}

export function gatewayBase(): string | null {
  return null;
}

export function webRpcStatus(): { reason: string; at: number } | null {
  return null;
}

export function importVaultBackup(): Promise<string> {
  return Promise.reject("web engine is not available in this build");
}

export function webAutoUnlockStatus(): Promise<{ enabled: boolean; vaultFile: string; vaultFiles: string[] }> {
  return Promise.reject("web engine is not available in this build");
}

export function webAutoUnlockEnable(): Promise<{ enabled: boolean; vaultFile: string }> {
  return Promise.reject("web engine is not available in this build");
}

export function webAutoUnlockDisable(): Promise<void> {
  return Promise.reject("web engine is not available in this build");
}

export function webAutoUnlockConsume(): Promise<{ ok: boolean; reason: string; retryable: boolean }> {
  return Promise.resolve({ ok: false, reason: "web engine is not available in this build", retryable: false });
}

export function webAutoUnlockBindLifecycle(): void {}
