import crypto from "node:crypto";

export interface ParsedPacket {
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  proto: "tcp" | "udp" | "icmp" | "other";
  length: number;
  flags: string | null;
  payload_hash: string | null;
  raw_ref: string | null;
  ts: string;
  payload_bytes?: Buffer;
}

const PCAP_MAGICS: Record<number, { le: boolean; ns: boolean }> = {
  0xa1b2c3d4: { le: false, ns: false },
  0xd4c3b2a1: { le: true, ns: false },
  0xa1b23c4d: { le: false, ns: true },
  0x4d3cb2a1: { le: true, ns: true },
};

function readU32(buf: Buffer, offset: number, le: boolean): number {
  return le ? buf.readUInt32LE(offset) : buf.readUInt32BE(offset);
}

function readU16BE(buf: Buffer, offset: number): number {
  return buf.readUInt16BE(offset);
}

function formatIpv4(buf: Buffer, offset: number): string {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

function formatTcpFlags(flagsByte: number): string | null {
  let out = "";
  if (flagsByte & 0x01) out += "F";
  if (flagsByte & 0x02) out += "S";
  if (flagsByte & 0x04) out += "R";
  if (flagsByte & 0x08) out += "P";
  if (flagsByte & 0x10) out += "A";
  if (flagsByte & 0x20) out += "U";
  if (flagsByte & 0x40) out += "E";
  if (flagsByte & 0x80) out += "C";
  return out || null;
}

export class InvalidPcapError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidPcapError";
  }
}

export function parsePcapBuffer(data: Buffer, sourceName: string | null = null): ParsedPacket[] {
  if (data.length < 24) {
    throw new InvalidPcapError("Not a valid pcap capture file (bad magic bytes)");
  }

  const magicBE = data.readUInt32BE(0);
  const meta = PCAP_MAGICS[magicBE];
  if (!meta) {
    throw new InvalidPcapError("Not a valid pcap capture file (bad magic bytes)");
  }

  const { le, ns } = meta;
  const linkType = readU32(data, 20, le);
  let offset = 24;
  const records: ParsedPacket[] = [];

  while (offset + 16 <= data.length) {
    const tsSec = readU32(data, offset, le);
    const tsSub = readU32(data, offset + 4, le);
    const inclLen = readU32(data, offset + 8, le);
    const origLen = readU32(data, offset + 12, le);
    offset += 16;

    if (offset + inclLen > data.length) {
      break;
    }

    const frame = data.subarray(offset, offset + inclLen);
    offset += inclLen;

    let ipOffset = -1;
    if (linkType === 1 && frame.length >= 14) {
      let ethertype = readU16BE(frame, 12);
      let l2Len = 14;
      if (ethertype === 0x8100 && frame.length >= 18) {
        ethertype = readU16BE(frame, 16);
        l2Len = 18;
      }
      if (ethertype === 0x0800) {
        ipOffset = l2Len;
      }
    } else if (linkType === 101) {
      ipOffset = 0;
    } else if (linkType === 0 && frame.length >= 4) {
      const family = frame.readUInt32LE(0);
      if (family === 2) ipOffset = 4;
    } else if (linkType === 113 && frame.length >= 16) {
      const ethertype = readU16BE(frame, 14);
      if (ethertype === 0x0800) ipOffset = 16;
    }

    if (ipOffset < 0 || ipOffset + 20 > frame.length) {
      continue;
    }

    const version = (frame[ipOffset] >> 4) & 0x0f;
    if (version !== 4) {
      continue;
    }

    const ihl = (frame[ipOffset] & 0x0f) * 4;
    if (ihl < 20 || ipOffset + ihl > frame.length) {
      continue;
    }

    const ipProto = frame[ipOffset + 9];
    const srcIp = formatIpv4(frame, ipOffset + 12);
    const dstIp = formatIpv4(frame, ipOffset + 16);
    const l4Offset = ipOffset + ihl;

    let proto: ParsedPacket["proto"] = "other";
    let srcPort: number | null = null;
    let dstPort: number | null = null;
    let flags: string | null = null;
    let payloadOffset = l4Offset;

    if (ipProto === 6 && l4Offset + 20 <= frame.length) {
      proto = "tcp";
      srcPort = readU16BE(frame, l4Offset) || null;
      dstPort = readU16BE(frame, l4Offset + 2) || null;
      const dataOffset = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
      flags = formatTcpFlags(frame[l4Offset + 13]);
      payloadOffset = l4Offset + Math.max(20, dataOffset);
    } else if (ipProto === 17 && l4Offset + 8 <= frame.length) {
      proto = "udp";
      srcPort = readU16BE(frame, l4Offset) || null;
      dstPort = readU16BE(frame, l4Offset + 2) || null;
      payloadOffset = l4Offset + 8;
    } else if (ipProto === 1) {
      proto = "icmp";
      payloadOffset = Math.min(frame.length, l4Offset + 8);
    }

    const payloadBytes = payloadOffset < frame.length ? frame.subarray(payloadOffset) : Buffer.alloc(0);
    const payloadHash =
      payloadBytes.length > 0 ? crypto.createHash("sha256").update(payloadBytes).digest("hex") : null;

    const millis = tsSec * 1000 + Math.floor(ns ? tsSub / 1_000_000 : tsSub / 1_000);
    const ts = new Date(millis || Date.now()).toISOString();

    records.push({
      src_ip: srcIp,
      src_port: srcPort,
      dst_ip: dstIp,
      dst_port: dstPort,
      proto,
      length: origLen || frame.length,
      flags,
      payload_hash: payloadHash,
      raw_ref: sourceName,
      ts,
      payload_bytes: payloadBytes.length > 0 ? Buffer.from(payloadBytes) : undefined,
    });
  }

  return records;
}
