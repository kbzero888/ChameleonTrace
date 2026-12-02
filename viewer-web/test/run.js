/*
 * Node test suite for the web viewer core.
 * Run with:  node viewer-web/test/run.js
 *
 * The expectations are the same ones `test/hf_sniff_test.dart` and
 * `test/trace_format_test.dart` assert, so the Dart app and the web app are
 * pinned to identical output.
 */
'use strict';

const assert = require('node:assert/strict');
const HfSniff = require('../src/hfsniff.js');
const Trace = require('../src/trace.js');
const Mfkey = require('../src/mfkey.js');

let passed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('  ok   ' + name);
  } catch (error) {
    failures.push({ name, error });
    console.log('  FAIL ' + name);
    console.log('       ' + (error && error.message ? error.message : error));
  }
}

function packFrame(data, isTx, rawBitLength) {
  const payload = Uint8Array.from(data);
  const bitLength = rawBitLength === undefined ? payload.length * 9 : rawBitLength;
  const bytes = rawBitLength === undefined ? packParityBytes(payload) : payload;
  const header = bitLength | (isTx ? 0x8000 : 0x0000);
  return [(header >> 8) & 0xff, header & 0xff, ...bytes];
}

function packParityBytes(data) {
  const bits = [];
  for (const byte of data) {
    for (let bit = 0; bit < 8; bit++) {
      bits.push((byte >> bit) & 1);
    }
    bits.push(0);
  }

  const output = [];
  for (let index = 0; index < bits.length; index += 8) {
    const end = Math.min(index + 8, bits.length);
    let value = 0;
    for (let bit = index; bit < end; bit++) {
      value |= bits[bit] << (bit - index);
    }
    output.push(value);
  }
  return output;
}

function frameOf(bytes, cardToReader, bitLength) {
  const data = Uint8Array.from(bytes);
  return HfSniff.makeFrame(
    bitLength === undefined ? data.length * 9 : bitLength,
    bitLength === undefined ? data.length * 8 : bitLength,
    data,
    new Uint8Array(0),
    cardToReader ? 'cardToReader' : 'readerToCard'
  );
}

function labelsOf(frames) {
  return HfSniff.annotateHf14aSniffFrames(frames).map((entry) => entry.label);
}

// ------------------------------------------------------------------ parsing --

test('parseChameleonHfSniffFrames strips parity bits and keeps direction', () => {
  const raw = Uint8Array.from([
    ...packFrame([0x26], false, 7),
    ...packFrame([0xde, 0xad, 0xbe, 0xef], true),
  ]);

  const frames = HfSniff.parseChameleonHfSniffFrames(raw);

  assert.equal(frames.length, 2);
  assert.equal(frames[0].rawBitLength, 7);
  assert.equal(frames[0].bitLength, 7);
  assert.equal(frames[0].isReaderToCard, true);
  assert.deepEqual(Array.from(frames[0].data), [0x26]);
  assert.equal(frames[1].bitLength, 32);
  assert.equal(frames[1].isCardToReader, true);
  assert.deepEqual(Array.from(frames[1].data), [0xde, 0xad, 0xbe, 0xef]);
});

test('summarize extracts uid, protocol, aid and auth requests', () => {
  const raw = Uint8Array.from([
    ...packFrame([0x93, 0x70, 0x11, 0x22, 0x33, 0x44], false),
    ...packFrame([0xe0, 0x80], false),
    ...packFrame(
      [0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10],
      false
    ),
    ...packFrame([0x60, 0x04], false),
  ]);

  const capture = Trace.captureFromChameleonBytes(raw);

  assert.equal(capture.summary.uid, '11 22 33 44');
  assert.equal(capture.summary.ratsSeen, true);
  assert.equal(capture.summary.aids.length, 1);
  assert.ok(capture.summary.aids[0].includes('Mastercard'));
  assert.equal(capture.summary.authRequests.length, 1);
  assert.equal(capture.summary.authRequests[0].keyType, 'KeyA');
  assert.equal(capture.summary.authRequests[0].block, 0x04);
});

test('nonce extraction groups paired exchanges and builds mfkey commands', () => {
  const raw = Uint8Array.from([
    ...packFrame([0x93, 0x70, 0x11, 0x22, 0x33, 0x44], false),
    ...packFrame([0x60, 0x04], false),
    ...packFrame([0x01, 0x02, 0x03, 0x04], true),
    ...packFrame([0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23], false),
    ...packFrame([0x60, 0x04], false),
    ...packFrame([0x05, 0x06, 0x07, 0x08], true),
    ...packFrame([0x30, 0x31, 0x32, 0x33, 0x40, 0x41, 0x42, 0x43], false),
  ]);

  const capture = Trace.captureFromChameleonBytes(raw);

  assert.equal(capture.nonces.length, 2);
  assert.equal(capture.nonceGroups.length, 1);
  const group = capture.nonceGroups[0];
  assert.equal(group.canRecover, true);
  assert.equal(group.uid, '11223344');
  assert.equal(group.block, 0x04);
  assert.equal(
    HfSniff.buildMfkey64Command(group),
    'mfkey64 11223344 01020304 10111213 20212223 05060708'
  );
  assert.equal(
    HfSniff.buildMfkey32Command(group),
    'mfkey32v2 11223344 01020304 10111213 20212223 05060708 30313233 40414243'
  );
});

test('a single exchange keeps the placeholder mfkey64 command', () => {
  const raw = Uint8Array.from([
    ...packFrame([0x93, 0x70, 0x11, 0x22, 0x33, 0x44], false),
    ...packFrame([0x60, 0x04], false),
    ...packFrame([0x01, 0x02, 0x03, 0x04], true),
    ...packFrame([0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23], false),
  ]);

  const group = Trace.captureFromChameleonBytes(raw).nonceGroups[0];

  assert.equal(group.canRecover, false);
  assert.equal(
    HfSniff.buildMfkey64Command(group),
    'mfkey64 11223344 01020304 10111213 20212223 <nt2>'
  );
  assert.equal(HfSniff.buildMfkey32Command(group), '');
});

test('proxmark round-trip preserves data, bit length and direction', () => {
  const raw = Uint8Array.from([
    ...packFrame([0x26], false, 7),
    ...packFrame([0x93, 0x70, 0x11, 0x22, 0x33, 0x44], false),
    ...packFrame([0x08], true),
    ...packFrame([0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23], false),
  ]);

  const fromChameleon = Trace.captureFromChameleonBytes(raw);
  const roundTripped = Trace.captureFromProxmarkTrace(fromChameleon.rawBytes);

  assert.equal(roundTripped.frames.length, fromChameleon.frames.length);
  for (let i = 0; i < fromChameleon.frames.length; i++) {
    assert.deepEqual(
      Array.from(roundTripped.frames[i].data),
      Array.from(fromChameleon.frames[i].data)
    );
    assert.equal(
      roundTripped.frames[i].bitLength,
      fromChameleon.frames[i].bitLength
    );
    assert.equal(
      roundTripped.frames[i].direction,
      fromChameleon.frames[i].direction
    );
  }
  assert.equal(roundTripped.frames[0].isShortFrame, true);
  assert.equal(roundTripped.frames[0].bitLength, 7);
});

// ----------------------------------------------------------------- decoding --

test('decodes ISO14443-A commands and responses', () => {
  const labels = labelsOf([
    frameOf([0x26], false, 7),
    frameOf([0x04, 0x00], true),
    frameOf([0x93, 0x20]),
    frameOf([0x04, 0xa2, 0xb3, 0xc4, 0xd1], true),
    frameOf([0x93, 0x70, 0x04, 0xa2, 0xb3, 0xc4, 0xd1]),
    frameOf([0x08], true),
    frameOf([0x60, 0x04]),
    frameOf([0xe0, 0x80]),
    frameOf([0x50, 0x00]),
  ]);

  assert.equal(labels[0], 'REQA');
  assert.ok(labels[1].includes('ATQA'));
  assert.ok(labels[1].includes('0x0004'));
  assert.ok(labels[2].includes('ANTICOLL CL1'));
  assert.ok(labels[3].includes('BCC=0xD1 (OK)'));
  assert.equal(labels[4], 'SELECT CL1  UID=04 a2 b3 c4');
  assert.ok(labels[5].includes('MIFARE Classic 1K'));
  assert.ok(labels[6].includes('AUTH KeyA'));
  assert.equal(labels[7], 'RATS  FSDI=8 CID=0');
  assert.equal(labels[8], 'HALT');
});

test('decodes APDU commands, known AIDs and status words', () => {
  const labels = labelsOf([
    frameOf([
      0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
    ]),
    frameOf([0x80, 0xa8, 0x00, 0x00, 0x05, 0x83, 0x03, 0x00, 0x00, 0x00]),
    frameOf([0x80, 0xae, 0x80, 0x00, 0x01, 0x00]),
    frameOf([0x80, 0xca, 0x9f, 0x36]),
    frameOf([0x9f, 0x36, 0x02, 0x00, 0x05, 0x90, 0x00], true),
    frameOf(
      [
        0x6f, 0x09, 0x84, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10, 0x90,
        0x00,
      ],
      true
    ),
    frameOf([0x00, 0x05, 0x90, 0x00], true),
  ]);

  assert.ok(labels[0].includes('SELECT AID'));
  assert.ok(labels[0].includes('(Mastercard)'));
  assert.equal(labels[1], 'GPO  (Get Processing Options)');
  assert.equal(labels[2], 'GENERATE AC  requesting ARQC');
  assert.ok(labels[3].includes('GET DATA'));
  assert.ok(labels[3].includes('(ATC)'));
  assert.equal(labels[4], 'SW 90 00  OK');
  assert.equal(labels[5], 'SW 90 00  OK');
  assert.equal(labels[6], 'APDU  CLA=00 INS=05 P1=90 P2=00');
});

// --------------------------------------------------------------- detection --

test('auto detection prefers Proxmark3 for a saved trace', () => {
  const bytes = Trace.buildSampleTrace('mifare');
  const result = Trace.loadTrace(bytes);

  assert.equal(result.format, 'proxmark');
  assert.equal(result.capture.frames.length, 15);
  assert.equal(result.trailingBytes, 0);
});

test('auto detection recognises a Chameleon sniff buffer', () => {
  const bytes = Uint8Array.from([
    ...packFrame([0x26], false, 7),
    ...packFrame([0xde, 0xad, 0xbe, 0xef], true),
  ]);
  const result = Trace.loadTrace(bytes);

  assert.equal(result.format, 'chameleon');
  assert.equal(result.capture.frames.length, 2);
  assert.deepEqual(Array.from(result.capture.frames[0].data), [0x26]);
  assert.equal(result.capture.frames[1].isCardToReader, true);
});

test('trailing bytes are reported without changing the detected format', () => {
  const clean = Trace.buildSampleTrace('emv');
  const withTrailer = Uint8Array.from([...clean, 0xff, 0xff, 0xff]);
  const result = Trace.loadTrace(withTrailer);

  assert.equal(result.format, 'proxmark');
  assert.equal(result.capture.frames.length, 18);
  assert.equal(result.trailingBytes, 3);
});

test('empty input is rejected with a readable message', () => {
  assert.throws(() => Trace.loadTrace(new Uint8Array(0)), /文件是空的/);
});

test('forcing a format overrides detection', () => {
  const bytes = Trace.buildSampleTrace('mifare');
  assert.equal(Trace.loadTrace(bytes, 'proxmark').format, 'proxmark');
  // The same bytes are not a valid Chameleon buffer, and saying so is correct.
  assert.throws(() => Trace.loadTrace(bytes, 'chameleon'), /没有解析出任何帧/);
});

// -------------------------------------------------------------------- text --

test('parseHexInput accepts common separators and prefixes', () => {
  assert.deepEqual(Array.from(Trace.parseHexInput('93 70 A1')), [0x93, 0x70, 0xa1]);
  assert.deepEqual(Array.from(Trace.parseHexInput('9370a1')), [0x93, 0x70, 0xa1]);
  assert.deepEqual(Array.from(Trace.parseHexInput('0x93, 0x70')), [0x93, 0x70]);
  assert.deepEqual(
    Array.from(Trace.parseHexInput('0000  93 70 A1  B2\n0004  C3')),
    [0x00, 0x00, 0x93, 0x70, 0xa1, 0xb2, 0x00, 0x04, 0xc3]
  );
});

test('parseHexInput rejects empty and odd length input', () => {
  assert.throws(() => Trace.parseHexInput('   ,, '), /没有找到/);
  assert.throws(() => Trace.parseHexInput('93 7'), /奇数/);
});

test('hex dump keeps offsets, hex and ascii aligned', () => {
  const dump = Trace.buildHexDumpText(Uint8Array.from([0x41, 0x00, 0xff]));
  const lines = dump.split('\n');

  assert.equal(lines.length, 1);
  assert.ok(dump.startsWith('0000  41 00 FF'));
  assert.ok(dump.endsWith('|A..|'));
});

test('transcript lists every frame', () => {
  const capture = Trace.buildSampleCapture('mifare');
  const text = Trace.buildTranscriptText(capture, 'sample.trace');

  assert.ok(text.includes('# source: sample.trace'));
  assert.ok(text.includes('# frames: 15'));
  assert.ok(text.includes('R>C'));
  assert.ok(text.includes('REQA'));
  assert.ok(text.split('\n').filter((line) => line.startsWith('#')).length > 15);
});

// ----------------------------------------------------------------- samples --

test('MIFARE demo produces UID, auth and a recoverable nonce group', () => {
  const capture = Trace.buildSampleCapture('mifare');
  const summary = capture.summary;

  assert.equal(summary.frameCount, 15);
  assert.equal(summary.uid, 'a1 b2 c3 d4');
  assert.equal(summary.ratsSeen, false);
  assert.equal(summary.halted, true);
  assert.equal(summary.authRequests.length, 1);
  assert.equal(summary.authRequests[0].keyType, 'KeyA');
  assert.equal(summary.authRequests[0].block, 0x04);

  assert.equal(capture.nonceGroups.length, 1);
  const group = capture.nonceGroups[0];
  assert.equal(group.canRecover, true);
  assert.equal(
    HfSniff.buildMfkey64Command(group),
    'mfkey64 A1B2C3D4 01020304 10111213 5FEDAAF5 05060708'
  );
  assert.equal(
    HfSniff.buildMfkey32Command(group),
    'mfkey32v2 A1B2C3D4 01020304 10111213 5FEDAAF5 05060708 30313233 C9F74DE3'
  );
});

test('MIFARE demo can be decrypted locally', () => {
  const group = Trace.buildSampleCapture('mifare').nonceGroups[0];
  const uid = parseInt(group.uid, 16);
  const first = group.exchanges[0];
  const second = group.exchanges[1];

  const key = Mfkey.recoverKey(
    uid,
    first.nt,
    first.nr,
    first.ar,
    second.nt,
    second.nr,
    second.ar
  );

  assert.notEqual(key, null);
  assert.equal(Mfkey.formatKey(key), 'FFFFFFFFFFFF');
});

test('EMV demo produces AIDs, ATC, ARQC and decoded APDUs', () => {
  const capture = Trace.buildSampleCapture('emv');
  const summary = capture.summary;
  const labels = capture.annotatedFrames.map((entry) => entry.label);

  assert.equal(summary.frameCount, 18);
  assert.equal(summary.uid, '04 a2 b3 c4');
  assert.equal(summary.ratsSeen, true);
  assert.equal(summary.arqcSeen, true);
  assert.equal(summary.halted, true);
  assert.equal(summary.atcLabel, 'ATC');
  assert.equal(summary.aids.length, 2);
  assert.ok(summary.aids[0].includes('PPSE'));
  assert.ok(summary.aids[1].includes('Mastercard'));
  assert.equal(capture.nonceGroups.length, 0);

  assert.equal(labels[0], 'REQA');
  assert.equal(labels[6], 'RATS  FSDI=8 CID=0');
  assert.ok(labels[9].includes('SELECT AID'));
  assert.equal(labels[11], 'GPO  (Get Processing Options)');
  assert.equal(labels[13], 'GENERATE AC  requesting ARQC');
  assert.ok(labels[15].includes('(ATC)'));
  assert.equal(labels[17], 'HALT');
});

test('extractHf14aSniffNonces picks up the encrypted tag response {at}', () => {
  const frames = [
    frameOf([0x93, 0x70, 0x04, 0xa2, 0xb3, 0xc4, 0xd1]),
    frameOf([0x60, 0x04]),
    frameOf([0x01, 0x02, 0x03, 0x04], true),
    frameOf([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]),
    frameOf([0xaa, 0xbb, 0xcc, 0xdd], true),
  ];
  const nonces = HfSniff.extractHf14aSniffNonces(frames);
  assert.equal(nonces.length, 1);
  assert.equal(nonces[0].at, 0xaabbccdd);
});
// ------------------------------------------------------------ key recovery --

test('prng_successor matches the reference vector', () => {
  assert.equal(Mfkey.prngSuccessor(0xce844261, 64), 0x76d4468d);
});

test('keystream of a known key matches the reference', () => {
  // Documented mfkey64 example: key 091E639CB715, uid 14579f69,
  // nt CE844261, {nr} F8049CCB -> ks2 73F18EC2.
  assert.equal(
    Mfkey.keystreamFor(0x091e639cb715n, 0x14579f69, 0xce844261, 0xf8049ccb),
    0x73f18ec2
  );
});

test('mfkey32v2 recovers the first documented vector', () => {
  const key = Mfkey.recoverKey(
    0x12345678,
    0x1ad8df2b,
    0x1d316024,
    0x620ef048,
    0x30d6cb07,
    0xc52077e2,
    0x837ac61a
  );
  assert.notEqual(key, null);
  assert.equal(Mfkey.formatKey(key), 'A0A1A2A3A4A5');
});

test('mfkey32v2 recovers the second documented vector', () => {
  const key = Mfkey.recoverKey(
    0x52b0f519,
    0x5417d1f8,
    0x4d545ea7,
    0xe15ac8c2,
    0xa1ba88c6,
    0xdac1a7f4,
    0x5ae5c37f
  );
  assert.notEqual(key, null);
  assert.equal(Mfkey.formatKey(key), 'FFFFFFFFFFFF');
});

test('a synthetic capture round trips any key', () => {
  const key = 0xa0b1c2d3e4f5n;
  const uid = 0xdeadbeef;
  const auth = (nt, nrEnc) => {
    const ks = Mfkey.keystreamFor(key, uid, nt, nrEnc);
    return { nt, nrEnc, arEnc: (ks ^ Mfkey.prngSuccessor(nt, 64)) >>> 0 };
  };
  const a = auth(0x11111111, 0x22222222);
  const b = auth(0x33333333, 0x44444444);

  const recovered = Mfkey.recoverKey(uid, a.nt, a.nrEnc, a.arEnc, b.nt, b.nrEnc, b.arEnc);

  assert.equal(recovered, key);
});

test('mfkey64 recovers the documented key from one authentication', () => {
  const key = Mfkey.recoverKey64(
    0x14579f69,
    0xce844261,
    0xf8049ccb,
    0x0525c84f,
    0x9431cc40
  );
  assert.notEqual(key, null);
  assert.equal(Mfkey.formatKey(key), '091E639CB715');
});

test('mfkey32 recovers a documented key from one nonce', () => {
  const key = Mfkey.recoverKey32(
    0x57da41da,
    0x01200145,
    0x7b70c62c,
    0x909121f2,
    0xf9206a8b,
    0x908b8981
  );
  assert.notEqual(key, null);
  assert.equal(Mfkey.formatKey(key), 'FFFFFFFFFFFF');
});

test('recoverAny reports which attack succeeded', () => {
  const v2 = Mfkey.recoverAny(0x12345678, [
    { nt: 0x1ad8df2b, nr: 0x1d316024, ar: 0x620ef048, at: null },
    { nt: 0x30d6cb07, nr: 0xc52077e2, ar: 0x837ac61a, at: null },
  ]);
  assert.equal(v2.algorithm, 'mfkey32v2');
  assert.equal(Mfkey.formatKey(v2.key), 'A0A1A2A3A4A5');

  const m32 = Mfkey.recoverAny(0x57da41da, [
    { nt: 0x01200145, nr: 0x7b70c62c, ar: 0x909121f2, at: null },
    { nt: 0x01200145, nr: 0xf9206a8b, ar: 0x908b8981, at: null },
  ]);
  assert.equal(m32.algorithm, 'mfkey32');
  assert.equal(Mfkey.formatKey(m32.key), 'FFFFFFFFFFFF');

  const m64 = Mfkey.recoverAny(0x14579f69, [
    { nt: 0xce844261, nr: 0xf8049ccb, ar: 0x0525c84f, at: 0x9431cc40 },
  ]);
  assert.equal(m64.algorithm, 'mfkey64');
  assert.equal(Mfkey.formatKey(m64.key), '091E639CB715');
});
test('identical tag nonces are rejected', () => {
  assert.equal(
    Mfkey.recoverKey(1, 0x11223344, 1, 1, 0x11223344, 2, 2),
    null
  );
});

test('real capture: only the complete authentication can be solved', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const bytes = new Uint8Array(
    fs.readFileSync(
      path.join(__dirname, '..', '..', 'samples', 'real-key-attempts.trace')
    )
  );

  const capture = Trace.loadTrace(bytes).capture;
  assert.equal(capture.frames.length, 32);

  const block0 = capture.nonceGroups.find((group) => group.block === 0);
  const block4 = capture.nonceGroups.find((group) => group.block === 4);

  // Two attempts with two different keys: nothing to recover.
  assert.equal(Mfkey.recoverAny(0x4a82c13f, block0.exchanges), null);

  // One complete authentication (with {at}): mfkey64 works.
  const result = Mfkey.recoverAny(0x4a82c13f, block4.exchanges);
  assert.notEqual(result, null);
  assert.equal(result.algorithm, 'mfkey64');
  assert.equal(Mfkey.formatKey(result.key), 'D482A43FC626');
});

test('an incomplete keystream never yields the zero-state key', () => {
  // ChameleonUltraGUI's native mfkey64 returns E54F543817DB for this input:
  // lfsr_recovery64 finds no candidate, its empty result is not NULL, and the
  // key is derived from the all-zero state. We verify, so we return null.
  assert.equal(
    Mfkey.recoverKey64(0x4a82c13f, 0x69decd7c, 0xe9148437, 0xdccba8d0, 0x8107ad8e),
    null
  );
});
// ------------------------------------------------------------------ report --

console.log('');
if (failures.length === 0) {
  console.log('All ' + passed + ' tests passed.');
  process.exit(0);
}

console.log(passed + ' passed, ' + failures.length + ' failed:');
for (const failure of failures) {
  console.log('  - ' + failure.name);
  if (failure.error && failure.error.stack) {
    console.log(failure.error.stack.split('\n').slice(1, 4).join('\n'));
  }
}
process.exit(1);
