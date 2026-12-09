import assert from 'node:assert/strict';
import test from 'node:test';
import { sha } from '../src/input.js';
import { RecordError } from '../src/input.js';
import { decodePacket, encodePacket } from '../src/protocol/envelope.js';
import {
  LEGACY_FRAME_BYTES,
  SEGMENT_CAP,
  confirmSegmentSamples,
  makeHandoff,
  rawFrameBytes,
  readHandoff,
  replayHandoff,
} from '../src/handoff/handoff.js';
import { campaign, chamber, flat, frame, outer, packet, sample } from '../examples/material.js';

const readings = (n: number, base = 350) =>
  Array.from({ length: n }, (_, i) => sample(base + (i % 7), i % 11 === 0 ? 'door' : 'reading'));

function bigPacket(batch = 10) {
  return encodePacket({
    chamber,
    campaign,
    batch,
    frames: [
      frame('upper', 1, 1000, readings(256), 1, 'runs'),
      frame('lower', 1, 1000, readings(256, 310), 2, 'delta'),
      frame('upper', 2, 1300, readings(50), 1, 'raw'),
    ],
  });
}

test('segment capacity is the largest sample count whose raw frame stays at or below 256 bytes', () => {
  assert.equal(LEGACY_FRAME_BYTES, 256);
  assert.ok(rawFrameBytes(SEGMENT_CAP) <= LEGACY_FRAME_BYTES);
  assert.ok(rawFrameBytes(SEGMENT_CAP + 1) > LEGACY_FRAME_BYTES);
  assert.equal(SEGMENT_CAP, 97);
});

test('oversized plain frames are split without dropping tail readings and every physical frame is handoff-sized', () => {
  const source = bigPacket();
  const volume = makeHandoff([source]);
  const read = readHandoff(volume);
  assert.equal(read.digest, sha(volume));
  assert.equal(read.segments.length, read.packets.length);
  // 256 -> 97+97+62 for each of the two full frames, plus one segment for the 50-sample frame.
  assert.equal(read.segments.length, 7);
  for (const wire of read.packets) {
    const decoded = decodePacket(wire);
    assert.equal(decoded.faults.length, 0);
    assert.equal(decoded.frames.length, 1);
    const only = decoded.frames[0]!;
    assert.equal(only.mode, 'raw');
    assert.ok(only.size <= LEGACY_FRAME_BYTES);
    assert.ok(only.samples.length <= SEGMENT_CAP);
  }
});

test('reassembled segments reproduce both probes, sample minutes and calibration attribution exactly', () => {
  const source = bigPacket();
  const original = decodePacket(source);
  const read = readHandoff(makeHandoff([source]));
  const ranges = new Map<string, { start: number; end: number; minute: number; calibration: number; probe: string; samples: unknown[] }[]>();
  read.segments.forEach((segment, i) => {
    const seg = decodePacket(read.packets[i]!).frames[0]!;
    const list = ranges.get(segment.origin.frameDigest) ?? [];
    list.push({
      start: segment.origin.sampleStart,
      end: segment.origin.sampleEnd,
      minute: seg.minute,
      calibration: seg.calibration,
      probe: seg.probe,
      samples: seg.samples,
    });
    ranges.set(segment.origin.frameDigest, list);
  });
  for (const origin of original.frames) {
    const parts = ranges.get(origin.digest)!;
    assert.ok(parts);
    const ordered = [...parts].sort((a, b) => a.start - b.start);
    let cursor = 0;
    const rebuilt: unknown[] = [];
    for (const part of ordered) {
      assert.equal(part.start, cursor);
      assert.equal(part.minute, origin.minute + cursor);
      assert.equal(part.calibration, origin.calibration);
      assert.equal(part.probe, origin.probe);
      rebuilt.push(...part.samples);
      cursor = part.end;
    }
    assert.equal(cursor, origin.samples.length);
    assert.deepEqual(rebuilt, origin.samples);
  }
});

test('directory locates the exact source frame sample range of every segment', () => {
  const source = bigPacket();
  const original = decodePacket(source);
  const read = readHandoff(makeHandoff([source]));
  const byDigest = new Map(original.frames.map(f => [f.digest, f]));
  for (const segment of read.segments) {
    const origin = byDigest.get(segment.origin.frameDigest)!;
    assert.equal(segment.origin.sourcePacket, sourceDigest(source));
    assert.equal(segment.origin.frameCount, origin.samples.length);
    assert.equal(segment.minute, origin.minute + segment.origin.sampleStart);
    assert.equal(segment.count, segment.origin.sampleEnd - segment.origin.sampleStart);
    const wire = read.packets[read.segments.indexOf(segment)]!;
    const samples = decodePacket(wire).frames[0]!.samples;
    assert.doesNotThrow(() => confirmSegmentSamples(segment, origin, samples));
    assert.throws(
      () => confirmSegmentSamples(segment, origin, [...samples].reverse()),
      (e: unknown) => e instanceof RecordError && e.code === 'handoff-replay',
    );
  }
});

function sourceDigest(wire: Buffer): string {
  return decodePacket(wire).digest;
}

test('delivery order, duplicate inputs and split submissions produce the same byte-identical volume', () => {
  const a = bigPacket();
  const b = packet([frame('lower', 2, 1300, flat(30, 330))], 11);
  const one = makeHandoff([a, b]);
  const two = makeHandoff([b, a]);
  const split = makeHandoff([a]);
  const splitJoined = makeHandoff([b, a, a]);
  assert.ok(one.equals(two));
  assert.ok(one.equals(splitJoined));
  assert.notDeepEqual(readHandoff(one).readings, readHandoff(split).readings);
  // The shared range already handed off is still the same identity under either grouping.
  assert.equal(readHandoff(one).sources.filter(s => s.packetDigest === sourceDigest(a)).length, 1);
});

test('a range already received in a separate delivery keeps the same segment identity', () => {
  const a = bigPacket();
  const b = packet([frame('lower', 2, 1300, flat(30, 330))], 11);
  const first = readHandoff(makeHandoff([a]));
  const joined = readHandoff(makeHandoff([a, b]));
  const key = (s: (typeof first.segments)[number]) =>
    `${s.origin.frameDigest}:${s.origin.sampleStart}-${s.origin.sampleEnd}`;
  const firstKeys = new Map(first.segments.map(s => [key(s), s.packetDigest]));
  for (const segment of joined.segments.filter(s => s.origin.sourcePacket === sourceDigest(a))) {
    assert.equal(firstKeys.get(key(segment)), segment.packetDigest);
  }
});

test('replay against the original packets reproduces the volume byte for byte', () => {
  const a = bigPacket();
  const b = packet([frame('lower', 2, 1300, flat(30, 330))], 11);
  const volume = makeHandoff([a, b]);
  const checked = replayHandoff(volume, [b, a]);
  assert.equal(checked.digest, sha(volume));
  const different = packet([frame('lower', 2, 1300, flat(30, 331))], 12);
  assert.throws(() => replayHandoff(volume, [a, different]), /do not reproduce/);
});

test('unverifiable or bad frames can never become a signable segment', () => {
  const source = bigPacket();
  const body = Buffer.from(source.subarray(0, -32));
  const dir = 9 + source[4]! + source[5]!;
  const first = dir + 2 + source.readUInt16LE(dir) * 2;
  body[first + 16] = body[first + 16]! ^ 1;
  const damaged = outer(body);
  assert.throws(() => makeHandoff([damaged]), /unverified records/);
  assert.throws(() => makeHandoff([source.subarray(0, -1)]), /digest/);
});

test('a handoff volume whose directory or bytes were altered fails independent verification', () => {
  const volume = makeHandoff([bigPacket()]);
  assert.throws(() => readHandoff(volume.subarray(0, 11)), /signature/);
  const tampered = Buffer.from(volume);
  tampered[20] = tampered[20]! ^ 1;
  assert.throws(() => readHandoff(tampered), /digest/);
  const metaLen = volume.readUInt32LE(6);
  const meta = JSON.parse(volume.subarray(12, 12 + metaLen).toString('utf8'));
  meta.limit = 200;
  const header = Buffer.from(volume.subarray(0, 12));
  const next = Buffer.from(JSON.stringify(meta));
  header.writeUInt32LE(next.length, 6);
  const forged = outer(Buffer.concat([header, next, volume.subarray(12 + metaLen, -32)]));
  assert.throws(() => readHandoff(forged), /legacy frame limit/);
});

test('legacy segment packets remain readable through the regular TCB1 path', () => {
  const source = packet();
  const read = readHandoff(makeHandoff([source]));
  assert.equal(read.packets.length, 2);
  for (const wire of read.packets) {
    const regular = decodePacket(wire);
    assert.equal(regular.chamber, chamber);
    assert.equal(regular.campaign, campaign);
    assert.equal(regular.faults.length, 0);
    assert.equal(regular.frames[0]!.mode, 'raw');
    assert.ok(regular.frames[0]!.size <= LEGACY_FRAME_BYTES);
  }
});
