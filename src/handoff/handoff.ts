import { RecordError, array, compare, digest, distinct, jsonText, number, object, sha, token } from '../input.js';
import { decodePacket, encodePacket, MAX_PACKAGE_BYTES } from '../protocol/envelope.js';
import { encodeFrame, type FrameInput, type SampleFrame } from '../protocol/frame.js';
import type { Probe } from '../protocol/frame.js';
import { MAX_SAMPLES, type Sample } from '../protocol/samples.js';

/**
 * TCH1 旧机交接卷。
 *
 * 旧机一次只能读取不超过 256 字节的单帧，并要求逐包交接。温箱来件转成普通
 * (raw) 表示后单帧可能超过该上限，因此这里把每个已验证的来源帧按样本切成多
 * 段，每段都是旧机可直接签收的 TCB1 分段包：
 *
 *  - 分段帧一律使用 raw 普通编码；
 *  - 每个分段帧实测字节数 <= LEGACY_FRAME_BYTES，末尾读数随最后一段完整保留；
 *  - 分段帧头保留探头、采样起点分钟、校准号，并携带来源定位字段，旧机重读后
 *    两路测量、采样分钟和校准归属与来件一致；
 *  - 只有摘要可验证且不含坏帧的来件才能签收，无法证明的坏帧不会变成任何一段。
 *
 * TCH1 封套仿照 TCV1：前部为规范化 JSON 目录，其后按目录顺序保存各分段 TCB1
 * 包的原始字节，末尾是封套摘要。分段可以分次或乱序送达，身份全部由内容摘要
 * 决定，重复构建产生字节一致的输出。
 */

export const LEGACY_FRAME_BYTES = 256;
const MAGIC = Buffer.from('TCH1');
const HEADER = 12;
const SEAL = 32;
/** 目录条目约 0.5 KiB，预算按整个来件字节预算可能产生的最多分段给出。 */
const MAX_META = 1536 * 1024;
const MAX_PACKETS = 24;
const MAX_TOTAL_BYTES = 12 * MAX_PACKAGE_BYTES;
/** 一个来源帧最多切出的段数（256 样本 / 每段上限，向上取整）。 */
const MAX_PARTS_PER_FRAME = 3;
/** 与 TCB1 单个来件可声明的最大帧数一致。 */
const MAX_SOURCE_FRAMES = 768;
const MAX_SEGMENTS = MAX_SOURCE_FRAMES * MAX_PARTS_PER_FRAME;

/** raw 载荷为 2 位模式 + 每样本 17 位，向上取整到整字节。 */
function rawPayloadBytes(count: number): number {
  return Math.ceil((2 + count * 17) / 8);
}

/** 帧开销为 16 字节帧头加 32 字节帧摘要。 */
function frameBytes(count: number): number {
  return 16 + rawPayloadBytes(count) + 32;
}

/** 单段可容纳的最大样本数，保证整帧不超过旧机 256 字节上限。 */
export const SEGMENT_CAP = (() => {
  let cap = 0;
  for (let count = 1; count <= MAX_SAMPLES; count++) {
    if (frameBytes(count) <= LEGACY_FRAME_BYTES) cap = count;
    else break;
  }
  if (cap < 1) throw new RecordError('handoff-limit', 'legacy frame budget cannot hold one sample');
  return cap;
})();

export interface SegmentOrigin {
  /** 来源来件（整个 TCB1 包）的 SHA-256 摘要。 */
  sourcePacket: string;
  /** 来源来件的批次号。 */
  batch: number;
  /** 来源帧在来件目录中的下标。 */
  frameIndex: number;
  /** 来源帧自身的摘要。 */
  frameDigest: string;
  /** 来源帧声明的序号。 */
  sequence: number;
  /** 本段在来源帧样本序列中的起点下标（含）。 */
  sampleStart: number;
  /** 本段在来源帧样本序列中的终点下标（不含）。 */
  sampleEnd: number;
  /** 来源帧的采样起点分钟。 */
  frameMinute: number;
  /** 来源帧的样本总数。 */
  frameCount: number;
}

export interface SegmentBlock {
  /** 该分段 TCB1 包在卷载荷中的字节偏移。 */
  offset: number;
  /** 该分段 TCB1 包的字节数。 */
  bytes: number;
  /** 分段 TCB1 包（整个来件）的摘要。 */
  packetDigest: string;
  probe: Probe;
  /** 分段帧声明的序号，编码为 (来源序号 << 8) | 来源帧下标，全局唯一。 */
  sequence: number;
  /** 本段第一个样本对应的采样分钟。 */
  minute: number;
  calibration: number;
  /** 本段样本数。 */
  count: number;
  origin: SegmentOrigin;
}

export interface HandoffVolume {
  chamber: string;
  campaign: string;
  /** 卷内全部来件（按摘要排序去重后的身份）。 */
  sources: { packetDigest: string; batch: number }[];
  /** 全部来源帧的规范化内容指纹，顺序改变或分次送达仍辨认得出同一份。 */
  readings: string;
  segments: SegmentBlock[];
  /** 分段 TCB1 包的原始字节，顺序与 segments 一致。 */
  packets: Buffer[];
  digest: string;
}

interface VerifiedPacket {
  bytes: Buffer;
  digest: string;
  batch: number;
  chamber: string;
  campaign: string;
  frames: SampleFrame[];
}

interface SourceFrame {
  packet: VerifiedPacket;
  index: number;
  frame: SampleFrame;
}

function verify(input: Buffer): VerifiedPacket {
  const packet = decodePacket(input);
  if (packet.faults.length) {
    throw new RecordError('handoff-bad-frame', 'cannot hand off a packet with unverified records');
  }
  return {
    bytes: input,
    digest: packet.digest,
    batch: packet.batch,
    chamber: packet.chamber,
    campaign: packet.campaign,
    frames: packet.frames,
  };
}

/** 来源帧的规范化内容指纹：探头、序号、采样起点、校准归属与逐样本读数。 */
function frameContent(frame: SampleFrame): string {
  return sha(jsonText({
    probe: frame.probe,
    sequence: frame.sequence,
    minute: frame.minute,
    calibration: frame.calibration,
    samples: frame.samples,
  }));
}

function segmentSequence(frame: SampleFrame, index: number): number {
  const value = frame.sequence * 256 + index;
  return number(value, 'segment sequence', 1, 0xffffffff);
}

/** 把一个已验证来源帧按样本切成满足旧机字节上限的若干 raw 分段输入。 */
function splitFrame(source: SourceFrame): FrameInput[] {
  const { frame, index } = source;
  const total = frame.samples.length;
  const parts: FrameInput[] = [];
  for (let start = 0; start < total; start += SEGMENT_CAP) {
    const end = Math.min(start + SEGMENT_CAP, total);
    parts.push({
      probe: frame.probe,
      sequence: segmentSequence(frame, index),
      minute: number(frame.minute + start, 'segment minute', 0, 0xffffff),
      calibration: frame.calibration,
      mode: 'raw',
      samples: frame.samples.slice(start, end),
    });
  }
  return parts;
}

function buildSegment(source: SourceFrame, part: FrameInput, partIndex: number): { packet: Buffer; block: Omit<SegmentBlock, 'offset'> } {
  const { packet, frame, index } = source;
  const wire = encodePacket({
    chamber: packet.chamber,
    campaign: packet.campaign,
    batch: packet.batch,
    frames: [part],
  });
  if (wire.length > MAX_PACKAGE_BYTES) throw new RecordError('handoff-budget', 'segment packet exceeds packet budget');
  const decoded = decodePacket(wire);
  if (decoded.faults.length) throw new RecordError('handoff-loss', 'segment packet failed its own verification');
  const only = decoded.frames[0]!;
  if (only.mode !== 'raw' || only.size > LEGACY_FRAME_BYTES) {
    throw new RecordError('handoff-limit', 'segment frame exceeds the legacy single-frame budget');
  }
  const sampleStart = partIndex * SEGMENT_CAP;
  const sampleEnd = sampleStart + part.samples.length;
  return {
    packet: wire,
    block: {
      bytes: wire.length,
      packetDigest: sha(wire),
      probe: frame.probe,
      sequence: part.sequence!,
      minute: part.minute,
      calibration: frame.calibration,
      count: part.samples.length,
      origin: {
        sourcePacket: packet.digest,
        batch: packet.batch,
        frameIndex: index,
        frameDigest: frame.digest,
        sequence: frame.sequence,
        sampleStart,
        sampleEnd,
        frameMinute: frame.minute,
        frameCount: frame.samples.length,
      },
    },
  };
}

/**
 * 构造旧机交接卷。输入为一个或多个常规 TCB1 来件的原始字节；允许重复、乱序
 * 或分两次提供同一份来件，去重后结果完全由内容决定。
 */
export function makeHandoff(inputs: readonly Buffer[]): Buffer {
  number(inputs.length, 'handoff packet count', 1, MAX_PACKETS);
  const unique = new Map<string, VerifiedPacket>();
  let total = 0;
  for (const bytes of inputs) {
    total += bytes.length;
    if (total > MAX_TOTAL_BYTES) throw new RecordError('handoff-budget', 'combined packet bytes exceed budget');
    const hash = sha(bytes);
    if (unique.has(hash)) continue;
    unique.set(hash, verify(bytes));
  }
  const packets = [...unique.values()].sort((a, b) => compare(a.digest, b.digest));
  let scope: { chamber: string; campaign: string } | undefined;
  for (const packet of packets) {
    if (scope && (scope.chamber !== packet.chamber || scope.campaign !== packet.campaign)) {
      throw new RecordError('handoff-scope', 'trial identity must agree across all packets');
    }
    scope = { chamber: packet.chamber, campaign: packet.campaign };
  }
  const sources = packets.map(packet => ({ packetDigest: packet.digest, batch: packet.batch }));

  // 规范化来源帧顺序：来件摘要、帧下标，保证与输入送达顺序无关。
  const sourceFrames: SourceFrame[] = packets.flatMap(packet =>
    packet.frames.map((frame, index) => ({ packet, index, frame })),
  );
  if (!sourceFrames.length || sourceFrames.length > MAX_SOURCE_FRAMES) {
    throw new RecordError('handoff-budget', 'source frame count is outside the handoff budget');
  }
  const readings = sha(jsonText(sourceFrames.map(({ frame }) => ({
    source: frameContent(frame),
    probe: frame.probe,
  }))));

  const built: { packet: Buffer; block: Omit<SegmentBlock, 'offset'> }[] = [];
  for (const source of sourceFrames) {
    const parts = splitFrame(source);
    parts.forEach((part, partIndex) => built.push(buildSegment(source, part, partIndex)));
  }
  if (built.length > MAX_SEGMENTS) throw new RecordError('handoff-budget', 'too many legacy segments');

  let cursor = 0;
  const segments: SegmentBlock[] = built.map(({ block }) => {
    const withOffset: SegmentBlock = { ...block, offset: cursor };
    cursor += block.bytes;
    return withOffset;
  });
  const meta = Buffer.from(jsonText({
    chamber: scope!.chamber,
    campaign: scope!.campaign,
    limit: LEGACY_FRAME_BYTES,
    segmentCap: SEGMENT_CAP,
    sources,
    readings,
    segments,
  }));
  if (!meta.length || meta.length > MAX_META) throw new RecordError('handoff-budget', 'handoff directory exceeds size limit');
  const header = Buffer.alloc(HEADER);
  MAGIC.copy(header);
  header[4] = 1;
  header[5] = 0;
  header.writeUInt32LE(meta.length, 6);
  header.writeUInt16LE(segments.length, 10);
  const body = Buffer.concat([header, meta, ...built.map(item => item.packet)]);
  return Buffer.concat([body, Buffer.from(sha(body), 'hex')]);
}

function origin(value: unknown): SegmentOrigin {
  const row = object(value, 'segment origin', [
    'sourcePacket', 'batch', 'frameIndex', 'frameDigest', 'sequence',
    'sampleStart', 'sampleEnd', 'frameMinute', 'frameCount',
  ]);
  const frameCount = number(row.frameCount, 'source frame count', 1, MAX_SAMPLES);
  const sampleStart = number(row.sampleStart, 'segment sample start', 0, frameCount - 1);
  const sampleEnd = number(row.sampleEnd, 'segment sample end', sampleStart + 1, frameCount);
  return {
    sourcePacket: digest(row.sourcePacket, 'source packet digest'),
    batch: number(row.batch, 'source batch', 1, 0xffffff),
    frameIndex: number(row.frameIndex, 'source frame index', 0, MAX_SOURCE_FRAMES - 1),
    frameDigest: digest(row.frameDigest, 'source frame digest'),
    sequence: number(row.sequence, 'source sequence', 1, 0xffffffff),
    sampleStart,
    sampleEnd,
    frameMinute: number(row.frameMinute, 'source frame minute', 0, 0xffffff),
    frameCount,
  };
}

function block(value: unknown): Omit<SegmentBlock, 'offset'> & { offset: number } {
  const row = object(value, 'handoff segment', [
    'offset', 'bytes', 'packetDigest', 'probe', 'sequence', 'minute', 'calibration', 'count', 'origin',
  ]);
  if (row.probe !== 'upper' && row.probe !== 'lower') {
    throw new RecordError('handoff-directory', 'unknown segment probe');
  }
  const count = number(row.count, 'segment sample count', 1, SEGMENT_CAP);
  const info = origin(row.origin);
  if (info.sampleEnd - info.sampleStart !== count) {
    throw new RecordError('handoff-directory', 'segment sample range disagrees with its count');
  }
  return {
    offset: number(row.offset, 'segment offset', 0, MAX_VOLUME_PAYLOAD),
    bytes: number(row.bytes, 'segment packet bytes', 49, MAX_PACKAGE_BYTES),
    packetDigest: digest(row.packetDigest, 'segment packet digest'),
    probe: row.probe,
    sequence: number(row.sequence, 'segment sequence', 1, 0xffffffff),
    minute: number(row.minute, 'segment minute', 0, 0xffffff),
    calibration: number(row.calibration, 'segment calibration', 1, 255),
    count,
    origin: info,
  };
}

const MAX_VOLUME_PAYLOAD = MAX_TOTAL_BYTES + MAX_META + HEADER;
export const MAX_HANDOFF_BYTES = MAX_VOLUME_PAYLOAD + SEAL;

function directory(raw: unknown): {
  chamber: string;
  campaign: string;
  limit: number;
  segmentCap: number;
  sources: { packetDigest: string; batch: number }[];
  readings: string;
  segments: SegmentBlock[];
} {
  const row = object(raw, 'handoff directory', [
    'chamber', 'campaign', 'limit', 'segmentCap', 'sources', 'readings', 'segments',
  ]);
  if (number(row.limit, 'legacy frame limit', 1, LEGACY_FRAME_BYTES) !== LEGACY_FRAME_BYTES) {
    throw new RecordError('handoff-directory', 'legacy frame limit disagrees with this format');
  }
  if (number(row.segmentCap, 'segment capacity', 1, SEGMENT_CAP) !== SEGMENT_CAP) {
    throw new RecordError('handoff-directory', 'segment capacity disagrees with this format');
  }
  const sources = array(row.sources, 'handoff sources', 1, MAX_PACKETS).map(value => {
    const item = object(value, 'handoff source', ['packetDigest', 'batch']);
    return {
      packetDigest: digest(item.packetDigest, 'source packet digest'),
      batch: number(item.batch, 'source batch', 1, 0xffffff),
    };
  });
  distinct(sources.map(s => s.packetDigest), 'handoff source packet');
  const segments = array(row.segments, 'handoff segments', 1, MAX_SEGMENTS).map(block);
  return {
    chamber: token(row.chamber, 'chamber'),
    campaign: token(row.campaign, 'campaign'),
    limit: LEGACY_FRAME_BYTES,
    segmentCap: SEGMENT_CAP,
    sources,
    readings: digest(row.readings, 'handoff readings fingerprint'),
    segments,
  };
}

/** 独立读取并核对 TCH1 交接卷：目录、边界、逐包摘要与旧机字节上限。 */
export function readHandoff(bytes: Buffer): HandoffVolume {
  if (bytes.length > MAX_HANDOFF_BYTES || bytes.length <= HEADER + SEAL ||
      !bytes.subarray(0, 4).equals(MAGIC) || bytes[4] !== 1 || bytes[5] !== 0) {
    throw new RecordError('handoff-header', 'invalid handoff signature or byte budget', 0);
  }
  const size = bytes.readUInt32LE(6);
  const count = bytes.readUInt16LE(10);
  const body = bytes.subarray(0, -SEAL);
  if (sha(body) !== bytes.subarray(-SEAL).toString('hex')) {
    throw new RecordError('handoff-digest', 'handoff digest mismatch', body.length);
  }
  if (!size || size > MAX_META || HEADER + size >= body.length || count < 1 || count > MAX_SEGMENTS) {
    throw new RecordError('handoff-directory', 'handoff directory is outside its byte bounds', 6);
  }
  const raw = body.subarray(HEADER, HEADER + size);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw));
  } catch {
    throw new RecordError('handoff-directory', 'invalid UTF-8 handoff directory', HEADER);
  }
  const meta = directory(parsed);
  if (meta.segments.length !== count || jsonText(meta) !== raw.toString('utf8')) {
    throw new RecordError('handoff-directory', 'directory is noncanonical or has the wrong segment count', HEADER);
  }
  const payload = body.subarray(HEADER + size);
  const packets: Buffer[] = [];
  let cursor = 0;
  for (const item of meta.segments) {
    if (item.offset !== cursor || cursor + item.bytes > payload.length) {
      throw new RecordError('handoff-index', 'segments must follow their declared byte boundaries', HEADER + size + cursor);
    }
    const packet = payload.subarray(cursor, cursor + item.bytes);
    if (sha(packet) !== item.packetDigest) {
      throw new RecordError('handoff-index', 'segment packet bytes do not match their digest', HEADER + size + cursor);
    }
    const checked = decodePacket(packet);
    if (checked.faults.length || checked.frames.length !== 1) {
      throw new RecordError('handoff-index', 'segment packet must contain exactly one verified frame');
    }
    const frame = checked.frames[0]!;
    if (frame.size > LEGACY_FRAME_BYTES || frame.mode !== 'raw' ||
      frame.probe !== item.probe || frame.sequence !== item.sequence ||
      frame.minute !== item.minute || frame.calibration !== item.calibration ||
      frame.samples.length !== item.count) {
      throw new RecordError('handoff-index', 'segment frame disagrees with its directory entry');
    }
    if (frame.minute !== item.origin.frameMinute + item.origin.sampleStart ||
      item.origin.sampleEnd > item.origin.frameCount) {
      throw new RecordError('handoff-index', 'segment minute does not match its source sample range');
    }
    packets.push(packet);
    cursor += item.bytes;
  }
  if (cursor !== payload.length) {
    throw new RecordError('handoff-index', 'undeclared bytes after final segment', HEADER + size + cursor);
  }
  return { ...meta, packets, digest: sha(bytes) };
}

/**
 * 拿原始来件复算交接卷：逐段重切并逐字节比对，确认两路测量、采样分钟、校准
 * 归属与来源样本范围完全可由同一份来件重现。
 */
export function replayHandoff(volume: Buffer, sources: readonly Buffer[]): HandoffVolume {
  const observed = readHandoff(volume);
  const expected = makeHandoff(sources);
  if (!expected.equals(volume)) {
    throw new RecordError('handoff-replay', 'source packets do not reproduce the handoff volume');
  }
  return observed;
}

/** 供旧机侧核对：把段内 raw 样本与来源帧对应样本范围逐分钟比对。 */
export function confirmSegmentSamples(segment: SegmentBlock, source: SampleFrame, samples: readonly Sample[]): void {
  const origin = segment.origin;
  if (source.digest !== origin.frameDigest || source.samples.length !== origin.frameCount) {
    throw new RecordError('handoff-replay', 'segment does not originate from the supplied source frame');
  }
  const expected = source.samples.slice(origin.sampleStart, origin.sampleEnd);
  if (expected.length !== samples.length || expected.some((value, i) =>
    value.temp !== samples[i]!.temp || value.state !== samples[i]!.state)) {
    throw new RecordError('handoff-replay', 'segment readings differ from the source frame range');
  }
}

/** 计算一组样本的 raw 普通编码帧字节数，便于预算单帧上限。 */
export function rawFrameBytes(count: number): number {
  number(count, 'sample count', 1, MAX_SAMPLES);
  return frameBytes(count);
}
