/*
 * Regenerates the demo files in `samples/`:
 *
 *   node viewer-web/tools/make-samples.js
 *
 * Every file is parsed back through the normal loader, so a broken generator
 * fails loudly instead of shipping a file the app cannot open.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const Trace = require('../src/trace.js');

const root = path.resolve(__dirname, '..', '..');
const samplesDir = path.join(root, 'samples');

/** Re-packs parsed frames into a Chameleon Ultra raw sniff buffer. */
function packChameleonFrames(frames) {
  const out = [];

  for (const frame of frames) {
    const header0 = frame.isCardToReader ? 0x8000 : 0x0000;

    if (frame.isShortFrame) {
      const header = header0 | (frame.bitLength & 0x7fff);
      out.push((header >> 8) & 0xff, header & 0xff, frame.data[0]);
      continue;
    }

    const bits = [];
    for (const byte of frame.data) {
      for (let bit = 0; bit < 8; bit++) {
        bits.push((byte >> bit) & 1);
      }
      bits.push(0);
    }

    const header = header0 | (bits.length & 0x7fff);
    out.push((header >> 8) & 0xff, header & 0xff);

    for (let index = 0; index < bits.length; index += 8) {
      let value = 0;
      for (let bit = index; bit < Math.min(index + 8, bits.length); bit++) {
        value |= bits[bit] << (bit - index);
      }
      out.push(value);
    }
  }

  return Uint8Array.from(out);
}

function write(name, bytes) {
  const file = path.join(samplesDir, name);
  fs.writeFileSync(file, Buffer.from(bytes));
  return file;
}

fs.mkdirSync(samplesDir, { recursive: true });

for (const id of ['mifare', 'emv']) {
  const trace = Trace.buildSampleTrace(id);
  const name = id === 'mifare' ? 'mifare-classic-auth.trace' : 'emv-select.trace';
  const file = write(name, trace);

  const parsed = Trace.loadTrace(trace);
  if (parsed.format !== 'proxmark' || parsed.capture.frames.length === 0) {
    throw new Error('generated trace does not round-trip: ' + name);
  }
  console.log(
    'wrote ' +
      path.relative(root, file) +
      ' (' +
      trace.length +
      ' bytes, ' +
      parsed.capture.frames.length +
      ' frames)'
  );
}

// A raw Chameleon buffer, to exercise the auto-detected second container.
const capture = Trace.buildSampleCapture('mifare');
const raw = packChameleonFrames(capture.frames);
const rawFile = write('chameleon-sniff-raw.bin', raw);
const rawParsed = Trace.loadTrace(raw);
if (rawParsed.format !== 'chameleon') {
  throw new Error('raw buffer was detected as ' + rawParsed.format);
}
if (rawParsed.capture.frames.length !== capture.frames.length) {
  throw new Error(
    'raw buffer frame count changed: ' +
      rawParsed.capture.frames.length +
      ' vs ' +
      capture.frames.length
  );
}
console.log(
  'wrote ' +
    path.relative(root, rawFile) +
    ' (' +
    raw.length +
    ' bytes, ' +
    rawParsed.capture.frames.length +
    ' frames, detected as chameleon)'
);
