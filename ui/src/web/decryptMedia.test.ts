// wasm の復号側路(kamelio_decrypt_media)を、Rust 側で作った固定のテストベクトルで検証する。
// ベクトルは crates/kamelio-core/examples/media_test_vector.rs で作ったもの
// (平文は PNG のマジックを持つ 308 バイト。断片化・連結は単純なバイト列なので
// このサイズでも復号・検証の糊全体を確かめられる)。
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import init, { kamelio_decrypt_media } from "kamelio:wasm";

const REF =
  "km1|image/png|308|1|fcd94560accd531ccba49ab44059ba03bab9b650dd609b1c282c75b761a7a37f|47fdbe1a25283a335381d65664e4f686a0e782068ebd9306db092aeb410247a0|ff9575e22c8aa610634512d181473d3c346ec956cd260a1faba1addf90982808";
const PLAIN_HEX =
  "89504e470d0a1a0a030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930";
const BLOB_HEX =
  "4b4d4c41545430310000000100000144ff3fd0d43faacedb467284580fd6f4674137242d23bc51920bce47a716111b6e6d614942c873f01b76d64841677f5de1560298922f43be93e3ddacb3bf34e10da2494e8780001f555ecc3298addc0630f03ca7393d600a9fa345e88c33fd5709a7569b6c1746b4d0741e88d22bac0f9bc2411e3a1e4d8e79c6fc2f85f235eb9e50e7e8703c90688ab92400f4bb08da62f00710c9a6a39fd5498e8b54606c0014edd88b4b3eaf6c4e3faeb672979188a940e508a5cc23b799003f9311a79eddeadfeafd226e5fc6b0ed1f9ae444d9a55085999ba87544f9768ff40faf4e8616c3657bbc396be8f1c74f86c4c17996610b9cceee3238d35f1d5b869947c51c8e93c1fdbc8ec8d152e9ebb8abe7c40ceca8a587bbcf8131d752420a63f6ac6c253dd0db61742ce67b7ca06b787cf035434938191024f4c8bafc9b2aeb9d79f5fb897e14e790";

function unhex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function hexOf(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

beforeAll(async () => {
  const wasmPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "pkg", "kamelio_web_bg.wasm");
  const bytes = readFileSync(wasmPath);
  await init({ module_or_path: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) });
});

describe("kamelio_decrypt_media(wasm の復号側路)", () => {
  it("正しい暗号文を平文に復号する", () => {
    const plain = kamelio_decrypt_media(REF, unhex(BLOB_HEX));
    expect(hexOf(new Uint8Array(plain))).toBe(PLAIN_HEX);
  });

  it("目録の連鎖: sha256(平文ハッシュ連結)が参照の目録ハッシュと一致する(並列取得経路の前提)", async () => {
    // JS の並列取得パイプラインは「目録オブジェクト = 断片ハッシュの平文連結」という
    // 形式のうえに組み立てを行う。その前提が実際のエンコードとずれると、目録を
    // 読み違えて何も取れない。実ベクトルで連鎖を固定する(断片は 1 つなので
    // 目録 = 断片のハッシュ 32 バイト、そのハッシュが参照の目録ハッシュ)。
    const blob = unhex(BLOB_HEX);
    const pieceHash = hexOf(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(blob).buffer as ArrayBuffer)));
    const indexHash = hexOf(
      new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(unhex(pieceHash)).buffer as ArrayBuffer)),
    );
    const refIndex = REF.split("|")[4];
    expect(indexHash).toBe(refIndex);
  });

  it("断片化して連結し直しても同じ(連結は順序を保つバイト列)", () => {
    const blob = unhex(BLOB_HEX);
    // 200 KiB 未満なので断片は 1 つ — 部分列への分割と連結が無損失であることだけ確かめる。
    const joined = new Uint8Array(blob.length);
    joined.set(blob.subarray(0, 100), 0);
    joined.set(blob.subarray(100), 100);
    const plain = kamelio_decrypt_media(REF, joined);
    expect(hexOf(new Uint8Array(plain))).toBe(PLAIN_HEX);
  });

  it("改ざんされた暗号文は認証エラーで拒否する", () => {
    const bad = unhex(BLOB_HEX);
    bad[bad.length - 1] ^= 1;
    expect(() => kamelio_decrypt_media(REF, bad)).toThrow();
  });

  it("平文ハッシュの合わない参照では拒否する", () => {
    const wrongHashRef = REF.replace(/[0-9a-f]{64}$/, "00".repeat(32));
    expect(() => kamelio_decrypt_media(wrongHashRef, unhex(BLOB_HEX))).toThrow();
  });

  it("形式の悪い参照は拒否する", () => {
    expect(() => kamelio_decrypt_media("km1|bad", unhex(BLOB_HEX))).toThrow();
  });

  it("長すぎる暗号文は拒否する(チャンクの理論上限を超える)", () => {
    const blob = unhex(BLOB_HEX);
    const huge = new Uint8Array(70 * 1024 + 100);
    huge.set(blob);
    expect(() => kamelio_decrypt_media(REF, huge)).toThrow();
  });
});
