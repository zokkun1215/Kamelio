import { describe, expect, it } from "vitest";
import {
  autoUnlockAad,
  decryptAutoUnlockMaterial,
  isValidAutoUnlockRecord,
  isValidVaultFileName,
  parseWrapExport,
  type AutoUnlockRecord,
} from "./autoUnlock";

describe("autoUnlock helpers", () => {
  it("parseWrapExport splits vault file and 61-byte material", () => {
    const file = "kamelio-vault-abcd.bin";
    const fb = new TextEncoder().encode(file);
    const buf = new Uint8Array(2 + fb.length + 61);
    buf[0] = fb.length & 0xff;
    buf[1] = (fb.length >> 8) & 0xff;
    buf.set(fb, 2);
    buf.fill(7, 2 + fb.length);
    const parsed = parseWrapExport(buf);
    expect(parsed.vaultFile).toBe(file);
    expect(parsed.material.byteLength).toBe(61);
    // 返したマテリアルをゼロ化しても元バッファのヘッダは壊さない(slice)
    parsed.material.fill(0);
    expect(buf[0]).toBe(fb.length & 0xff);
  });

  it("parseWrapExport rejects malformed lengths, invalid UTF-8, traversal and NUL names", () => {
    expect(() => parseWrapExport(new Uint8Array(10))).toThrow();
    for (const bad of ["", "../evil.bin", "a/b.bin", "a\\b.bin", "a..b.bin", "a\0b.bin"]) {
      const fb = new TextEncoder().encode(bad);
      const buf = new Uint8Array(2 + fb.length + 61);
      buf[0] = fb.length;
      buf.set(fb, 2);
      expect(() => parseWrapExport(buf)).toThrow();
    }
    // 不正な UTF-8 バイト列も拒否する。
    const badUtf8 = new Uint8Array(2 + 2 + 61);
    badUtf8[0] = 2;
    badUtf8[2] = 0xff;
    badUtf8[3] = 0xfe;
    expect(() => parseWrapExport(badUtf8)).toThrow();
  });

  it("isValidVaultFileName validates filenames strictly", () => {
    expect(isValidVaultFileName("kamelio-vault-0123456789abcdef.bin")).toBe(true);
    expect(isValidVaultFileName("")).toBe(false);
    expect(isValidVaultFileName("foo..bar")).toBe(false);
    expect(isValidVaultFileName("foo\0bar")).toBe(false);
    expect(isValidVaultFileName("dir/file.bin")).toBe(false);
  });

  it("AAD binds ciphertext to vault file name", () => {
    expect(new TextDecoder().decode(autoUnlockAad("a.bin"))).not.toBe(
      new TextDecoder().decode(autoUnlockAad("b.bin")),
    );
  });

  it("AES-GCM wrap/unwrap roundtrips with non-extractable key and rejects cross-file AAD swap", async () => {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const material = new Uint8Array(61);
    material[0] = 1;
    material.fill(0xab, 1);
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: autoUnlockAad("vault-a.bin") },
      key,
      material,
    );
    const rec: AutoUnlockRecord = {
      vaultFile: "vault-a.bin",
      key,
      iv,
      ct,
      lastClosedAt: 1_700_000_000_000,
    };
    expect(isValidAutoUnlockRecord(rec, "vault-a.bin")).toBe(true);
    expect(isValidAutoUnlockRecord(rec, "vault-b.bin")).toBe(false);
    expect(isValidAutoUnlockRecord({ ...rec, lastClosedAt: 0 }, "vault-a.bin")).toBe(false);
    expect(isValidAutoUnlockRecord({ ...rec, lastClosedAt: Number.NaN }, "vault-a.bin")).toBe(false);
    expect(isValidAutoUnlockRecord({ ...rec, iv: new Uint8Array(8) }, "vault-a.bin")).toBe(false);

    const ok = await decryptAutoUnlockMaterial(rec);
    expect(ok).not.toBeNull();
    expect(ok?.vaultFile).toBe("vault-a.bin");
    expect(ok?.material).toEqual(material);

    // 別 Vault ファイル名へ貼り替えても AAD 不一致で復号できない。
    const swapped = await decryptAutoUnlockMaterial({ ...rec, vaultFile: "vault-b.bin" });
    expect(swapped).toBeNull();
  });
});
