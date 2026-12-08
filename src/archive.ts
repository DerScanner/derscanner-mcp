// Checks an archive before it is uploaded as-is: it must really be a zip or tar (gz) archive,
// and no entry may be a secret file (by name, folder or content). Archives that cannot be
// inspected (encrypted entries, zip64, unknown compression) are refused.
import { gunzipSync, inflateRawSync } from "node:zlib";
import { CREDENTIAL_DIRS } from "./paths.js";
import { hasSecretContent, isSecretName } from "./pack.js";

export interface ArchiveReport { entries: number }

function checkEntryName(name: string): void {
  const clean = name.replace(/\\/g, "/").replace(/^\.\/+/, "");
  const segs = clean.split("/").filter(Boolean);
  const credDir = segs.slice(0, -1).find((s) => CREDENTIAL_DIRS.has(s.toLowerCase()));
  if (credDir) throw new Error(`The archive contains ${clean} inside ${credDir}, a credentials folder. Remove it and try again.`);
  if (isSecretName(clean)) throw new Error(`The archive contains a secret file (${clean}). Remove it and try again.`);
}

function checkEntryContent(name: string, data: Buffer): void {
  if (hasSecretContent(data, name)) throw new Error(`The archive entry ${name} contains a private key or credentials. Remove it and try again.`);
}

export function inspectZip(buf: Buffer, maxEntryBytes: number): ArchiveReport {
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) throw new Error("Not a valid zip archive.");
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("Not a valid zip archive (no central directory).");
  const count = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOff = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdOff === 0xffffffff) throw new Error("Zip64 archives are not supported. Upload the folder instead.");
  if (cdOff + cdSize > eocd) throw new Error("Not a valid zip archive (bad central directory).");
  let p = cdOff;
  for (let i = 0; i < count; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error("Not a valid zip archive (bad entry).");
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const usize = buf.readUInt32LE(p + 24);
    const nlen = buf.readUInt16LE(p + 28);
    const xlen = buf.readUInt16LE(p + 30);
    const clen = buf.readUInt16LE(p + 32);
    const lho = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nlen).toString("utf8");
    p += 46 + nlen + xlen + clen;
    if (name.endsWith("/")) { checkEntryName(name + "x"); continue; }
    checkEntryName(name);
    if (flags & 1) throw new Error(`The archive has an encrypted entry (${name}); it cannot be checked. Upload the folder instead.`);
    if (lho + 30 > buf.length || buf.readUInt32LE(lho) !== 0x04034b50) throw new Error("Not a valid zip archive (bad local header).");
    const start = lho + 30 + buf.readUInt16LE(lho + 26) + buf.readUInt16LE(lho + 28);
    if (start + csize > buf.length) throw new Error("Not a valid zip archive (truncated entry).");
    if (usize > maxEntryBytes) throw new Error(`The archive entry ${name} is larger than the upload limit.`);
    const raw = buf.subarray(start, start + csize);
    let data: Buffer;
    if (method === 0) data = raw;
    else if (method === 8) {
      try { data = inflateRawSync(raw, { maxOutputLength: Math.max(usize, 1) }); } catch { throw new Error(`The archive entry ${name} cannot be read.`); }
    } else throw new Error(`The archive entry ${name} uses an unsupported compression; it cannot be checked.`);
    checkEntryContent(name, data);
  }
  return { entries: count };
}

function octal(b: Buffer): number {
  const s = b.toString("latin1").replace(/\0.*$/s, "").trim();
  return s ? parseInt(s, 8) : 0;
}

export function inspectTar(buf: Buffer, maxEntryBytes: number): ArchiveReport {
  let p = 0;
  let entries = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;
  while (p + 512 <= buf.length) {
    const h = buf.subarray(p, p + 512);
    if (h.every((x) => x === 0)) break;
    const stored = octal(h.subarray(148, 156));
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
    if (sum !== stored) throw new Error("Not a valid tar archive (bad header checksum).");
    const type = String.fromCharCode(h[156] || 48);
    const size = octal(h.subarray(124, 136));
    const prefix = h.subarray(257, 262).toString("latin1") === "ustar" ? h.subarray(345, 500).toString("utf8").replace(/\0.*$/s, "") : "";
    let name = longName ?? paxPath ?? ((prefix ? prefix + "/" : "") + h.subarray(0, 100).toString("utf8").replace(/\0.*$/s, ""));
    const body = buf.subarray(p + 512, p + 512 + size);
    if (p + 512 + size > buf.length) throw new Error("Not a valid tar archive (truncated entry).");
    p += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") { longName = body.toString("utf8").replace(/\0.*$/s, ""); continue; }
    if (type === "x") { const m = /\d+ path=([^\n]*)\n/.exec(body.toString("utf8")); paxPath = m?.[1]; continue; }
    if (type === "g") continue;
    longName = undefined; paxPath = undefined;
    entries++;
    if (type === "5") { checkEntryName(name.replace(/\/?$/, "/x")); continue; }
    checkEntryName(name);
    if (type === "0" || type === "7") {
      if (size > maxEntryBytes) throw new Error(`The archive entry ${name} is larger than the upload limit.`);
      checkEntryContent(name, body);
    }
  }
  if (entries === 0) throw new Error("Not a valid tar archive (no entries).");
  return { entries };
}

/** Validates an archive by its extension; throws with a reason if it must not be uploaded. */
export function inspectArchive(buf: Buffer, name: string, maxBytes: number): ArchiveReport {
  const n = name.toLowerCase();
  if (/\.(zip|jar|war|ear|aar|apk|ipa)$/.test(n)) return inspectZip(buf, maxBytes);
  if (/\.(tgz|tar\.gz)$/.test(n)) {
    if (buf.length < 2 || buf[0] !== 0x1f || buf[1] !== 0x8b) throw new Error("Not a valid gzip archive.");
    let tar: Buffer;
    try { tar = gunzipSync(buf, { maxOutputLength: maxBytes * 4 }); } catch { throw new Error("The gzip archive cannot be read or unpacks to more than the upload limit allows."); }
    return inspectTar(tar, maxBytes);
  }
  if (n.endsWith(".tar")) return inspectTar(buf, maxBytes);
  throw new Error(`Unsupported archive type: ${name}`);
}
