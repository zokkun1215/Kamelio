// ブラウザ版の自動ロック解除(非抽出 CryptoKey による Vault 鍵ラップ)。
//
// - 非抽出 CryptoKey(AES-GCM 256)を IndexedDB に保存し、平文の鍵バイト列は
//   IndexedDB にもメインスレッドにも出さず、この Worker の中だけで扱う。
// - 暗号化の AAD に形式バージョンと Vault ファイル名を入れ、別アカウントの
//   レコードへ暗号文を貼り替えても復号できないようにする。
// - タブを閉じてからの経過時間が自動ロック時間(lock_mins)を超えていた場合や、
//   手動ロック・自動ロックが行われた場合はラップを破棄し、パスワード入力に戻す。

export const AUTO_UNLOCK_DB_NAME = "kamelio-autounlock";
const DB_VERSION = 1;
const STORE_NAME = "wraps";
const MATERIAL_VERSION_LEN = 61;
const AES_GCM_IV_LEN = 12;
const AAD_PREFIX = "kamelio-autounlock-v1\0";

export interface AutoUnlockRecord {
  vaultFile: string;
  key: CryptoKey;
  iv: Uint8Array<ArrayBuffer>;
  ct: ArrayBuffer;
  /** 最後にタブを閉じた(またはバックグラウンドへ移った)時刻(ms)。保存・解除直後はその時刻。 */
  lastClosedAt: number;
}

export function autoUnlockAad(vaultFile: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(AAD_PREFIX + vaultFile);
}

/** Vault ファイル名として妥当か(パストラバーサルや NUL 区切り混入を拒否する)。 */
export function isValidVaultFileName(vaultFile: string): boolean {
  return (
    vaultFile.length > 0 &&
    !vaultFile.includes("/") &&
    !vaultFile.includes("\\") &&
    !vaultFile.includes("..") &&
    !vaultFile.includes("\0")
  );
}

/** kamelio_export_unlock_wrap_material の出力を vaultFile とマテリアルに分解する。 */
export function parseWrapExport(
  bytes: Uint8Array,
): { vaultFile: string; material: Uint8Array<ArrayBuffer> } {
  if (bytes.byteLength < 2 + MATERIAL_VERSION_LEN) throw new Error("bad wrap export");
  const nameLen = bytes[0] | (bytes[1] << 8);
  if (bytes.byteLength !== 2 + nameLen + MATERIAL_VERSION_LEN) {
    throw new Error("bad wrap export");
  }
  const vaultFile = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(2, 2 + nameLen));
  if (!isValidVaultFileName(vaultFile)) {
    throw new Error("bad vault file");
  }
  const material = bytes.slice(2 + nameLen);
  return { vaultFile, material };
}

/** IndexedDB から読み出したレコードの型と不変条件を検証する。 */
export function isValidAutoUnlockRecord(
  row: unknown,
  expectedVaultFile?: string,
): row is AutoUnlockRecord {
  if (!row || typeof row !== "object") return false;
  const r = row as Partial<AutoUnlockRecord>;
  if (typeof r.vaultFile !== "string" || !isValidVaultFileName(r.vaultFile)) return false;
  if (expectedVaultFile !== undefined && r.vaultFile !== expectedVaultFile) return false;
  if (
    !r.key ||
    typeof r.key !== "object" ||
    r.key.type !== "secret" ||
    r.key.extractable !== false ||
    r.key.algorithm?.name !== "AES-GCM"
  ) {
    return false;
  }
  if (!(r.iv instanceof Uint8Array) || r.iv.byteLength !== AES_GCM_IV_LEN) return false;
  if (!(r.ct instanceof ArrayBuffer) || r.ct.byteLength === 0) return false;
  if (typeof r.lastClosedAt !== "number" || !Number.isFinite(r.lastClosedAt) || r.lastClosedAt <= 0) {
    return false;
  }
  return true;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(AUTO_UNLOCK_DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "vaultFile" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("indexedDB open failed"));
    req.onblocked = () => reject(new Error("indexedDB open blocked"));
  });
}

async function withStore<T>(
  mode: IDBTransactionMode,
  fn: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await openDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, mode);
      let settled = false;
      let hasResult = false;
      let result!: T;
      const fail = (err: unknown) => {
        if (settled) return;
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      };
      const req = fn(tx.objectStore(STORE_NAME));
      req.onsuccess = () => {
        result = req.result;
        hasResult = true;
      };
      req.onerror = () => fail(req.error ?? new Error("indexedDB request failed"));
      tx.oncomplete = () => {
        if (settled) return;
        settled = true;
        resolve(hasResult ? result : (undefined as T));
      };
      tx.onerror = () => fail(tx.error ?? new Error("indexedDB transaction failed"));
      tx.onabort = () => fail(tx.error ?? new Error("indexedDB transaction aborted"));
    });
  } finally {
    db.close();
  }
}

export async function saveAutoUnlockRecord(rec: AutoUnlockRecord): Promise<void> {
  await withStore("readwrite", (s) => s.put(rec));
}

export async function loadAutoUnlockRecord(vaultFile: string): Promise<AutoUnlockRecord | null> {
  if (!isValidVaultFileName(vaultFile)) return null;
  const row = await withStore<unknown>("readonly", (s) => s.get(vaultFile));
  if (!isValidAutoUnlockRecord(row, vaultFile)) {
    return null;
  }
  return row;
}

export async function deleteAutoUnlockRecord(vaultFile: string): Promise<void> {
  if (!vaultFile) return;
  await withStore("readwrite", (s) => s.delete(vaultFile));
}

export async function listAutoUnlockVaultFiles(): Promise<string[]> {
  const rows = await withStore<unknown[]>("readonly", (s) => s.getAll());
  return rows
    .filter((r): r is AutoUnlockRecord => isValidAutoUnlockRecord(r))
    .map((r) => r.vaultFile);
}

export async function clearAllAutoUnlockRecords(): Promise<void> {
  await withStore("readwrite", (s) => s.clear());
}

/** 指定 Vault のレコードが既に存在する場合に限り、最終利用・閉鎖時刻を原子的に更新する。
 *  他アカウントの期限を延ばしたり、削除済みレコードを復活させたりしない。 */
export async function touchAutoUnlockClosedAt(vaultFile: string, nowMs: number): Promise<void> {
  if (!isValidVaultFileName(vaultFile) || !Number.isFinite(nowMs) || nowMs <= 0) return;
  const db = await openDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const store = tx.objectStore(STORE_NAME);
      let settled = false;
      const fail = (err: unknown) => {
        if (settled) return;
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      };
      const req = store.get(vaultFile);
      req.onsuccess = () => {
        const row = req.result;
        if (!isValidAutoUnlockRecord(row, vaultFile)) return;
        store.put({ ...row, lastClosedAt: nowMs });
      };
      req.onerror = () => fail(req.error ?? new Error("indexedDB get failed"));
      tx.oncomplete = () => {
        if (settled) return;
        settled = true;
        resolve();
      };
      tx.onerror = () => fail(tx.error ?? new Error("indexedDB tx failed"));
      tx.onabort = () => fail(tx.error ?? new Error("indexedDB tx aborted"));
    });
  } finally {
    db.close();
  }
}

/** アンロック中の Vault 鍵を非抽出 CryptoKey でラップして IndexedDB に保存する。 */
export async function enableAutoUnlock(
  exportWrapBytes: Uint8Array,
  nowMs: number,
): Promise<string> {
  if (!Number.isFinite(nowMs) || nowMs <= 0) {
    throw new Error("invalid timestamp");
  }
  const { vaultFile, material } = parseWrapExport(exportWrapBytes);
  try {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_LEN));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: autoUnlockAad(vaultFile) },
      key,
      material,
    );
    await saveAutoUnlockRecord({ vaultFile, key, iv, ct, lastClosedAt: nowMs });
    return vaultFile;
  } finally {
    material.fill(0);
  }
}

/** ラップを復号して Vault 鍵マテリアルを返す。失敗時は null。 */
export async function decryptAutoUnlockMaterial(
  rec: AutoUnlockRecord,
): Promise<{ vaultFile: string; material: Uint8Array<ArrayBuffer> } | null> {
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: rec.iv,
        additionalData: autoUnlockAad(rec.vaultFile),
      },
      rec.key,
      rec.ct,
    );
    if (plain.byteLength !== MATERIAL_VERSION_LEN) {
      new Uint8Array(plain).fill(0);
      return null;
    }
    return { vaultFile: rec.vaultFile, material: new Uint8Array(plain) };
  } catch {
    return null;
  }
}
