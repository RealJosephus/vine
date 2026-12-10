export const WIDEVINE_SYSTEM_ID = Buffer.from("edef8ba979d64acea3c827dcd51d21ed", "hex");

export function build(kid, extra = new Uint8Array(0)) {
  const k = Buffer.from(kid);
  if (k.length !== 16) throw new RangeError("KID must be 16 bytes");
  const ex = Buffer.from(extra);
  const dataLen = 20 + ex.length;
  const total = 8 + 4 + 16 + 4 + 16 + 4 + dataLen;
  const buf = Buffer.alloc(total);
  let off = 0;
  buf.writeUInt32BE(total, off); off += 4;
  buf.write("pssh", off, 4, "ascii"); off += 4;
  buf.writeUInt32BE(0x01000000, off); off += 4;
  WIDEVINE_SYSTEM_ID.copy(buf, off); off += 16;
  buf.writeUInt32BE(1, off); off += 4;
  k.copy(buf, off); off += 16;
  buf.writeUInt32BE(dataLen, off); off += 4;
  buf[off++] = 0x08; buf[off++] = 0x01; buf[off++] = 0x12; buf[off++] = 0x10;
  k.copy(buf, off); off += 16;
  if (ex.length) ex.copy(buf, off);
  return new Uint8Array(buf);
}

function parseProtoKids(data) {
  const kids = [];
  const seen = new Set();
  let pos = 0;
  while (pos < data.length) {
    let tag = 0, shift = 0;
    while (pos < data.length && shift < 35) {
      const b = data[pos++];
      tag |= (b & 0x7f) << shift;
      if (!(b & 0x80)) break;
      shift += 7;
    }
    const field = tag >>> 3;
    const wire = tag & 7;
    if (wire === 0) {
      while (pos < data.length && (data[pos++] & 0x80)) {}
    } else if (wire === 2) {
      let flen = 0;
      shift = 0;
      while (pos < data.length && shift < 35) {
        const b = data[pos++];
        flen |= (b & 0x7f) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
      }
      if (flen > data.length - pos) break;
      if (field === 2 && flen === 16) {
        const slice = data.subarray(pos, pos + 16);
        const hex = Buffer.from(slice).toString("hex");
        if (!seen.has(hex)) {
          seen.add(hex);
          kids.push(new Uint8Array(slice));
        }
      }
      pos += flen;
    } else if (wire === 1) {
      pos += 8;
    } else if (wire === 5) {
      pos += 4;
    } else {
      break;
    }
  }
  return kids;
}

export function parseKids(blob) {
  const buf = Buffer.from(blob);
  if (buf.length < 32) throw new Error("invalid pssh box");
  const size = buf.readUInt32BE(0);
  if (buf.subarray(4, 8).toString("ascii") !== "pssh" || size < 32 || size > buf.length) {
    throw new Error("not a valid pssh box");
  }
  const version = buf[8];
  let pos = 28;
  const kids = [];
  if (version > 0) {
    if (pos + 4 > size) throw new Error("truncated v1 pssh");
    const count = buf.readUInt32BE(pos);
    pos += 4;
    for (let i = 0; i < count && pos + 16 <= size; i++) {
      kids.push(new Uint8Array(buf.subarray(pos, pos + 16)));
      pos += 16;
    }
  }
  if (kids.length === 0 && pos + 4 <= size) {
    const dlen = buf.readUInt32BE(pos);
    pos += 4;
    if (dlen <= size - pos) return parseProtoKids(buf.subarray(pos, pos + dlen));
  }
  return kids;
}
