/*
 * Chameleon Trace — ISO14443-A (HF 14A) trace parsing core, browser build.
 *
 * A line by line port of ChameleonUltraGUI's `lib/helpers/hf_sniff.dart`
 * (GPL-3.0). The Dart original was extracted verbatim for the Flutter app in
 * `../lib/core/hf_sniff.dart`; this file must stay behaviourally identical so
 * both apps show the same decode for the same bytes.
 *
 * Works both as a browser global (`window.HfSniff`) and as a CommonJS module,
 * which is how the Node test suite exercises it.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  root.HfSniff = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var READER_TO_CARD = 'readerToCard';
  var CARD_TO_READER = 'cardToReader';

  // ------------------------------------------------------------------ model --

  class HfSniffFrame {
    constructor(options) {
      this.rawBitLength = options.rawBitLength;
      this.bitLength = options.bitLength;
      this.data = options.data;
      this.parityBits = options.parityBits;
      this.direction = options.direction;
    }

    get isReaderToCard() {
      return this.direction === READER_TO_CARD;
    }

    get isCardToReader() {
      return this.direction === CARD_TO_READER;
    }

    get hexString() {
      return hex(this.data);
    }

    get isShortFrame() {
      return this.data.length === 1 && this.bitLength > 0 && this.bitLength < 8;
    }
  }

  function makeFrame(rawBitLength, bitLength, data, parityBits, direction) {
    return new HfSniffFrame({
      rawBitLength: rawBitLength,
      bitLength: bitLength,
      data: data,
      parityBits: parityBits,
      direction: direction,
    });
  }

  // ---------------------------------------------------------------- helpers --

  function hex(data, spaced) {
    var separator = spaced === false ? '' : ' ';
    var parts = [];
    for (var i = 0; i < data.length; i++) {
      parts.push(data[i].toString(16).padStart(2, '0'));
    }
    return parts.join(separator);
  }

  function u32Hex(value) {
    return value.toString(16).padStart(8, '0').toUpperCase();
  }

  function bytesToInt(bytes) {
    var value = 0;
    for (var i = 0; i < bytes.length; i++) {
      value = value * 256 + bytes[i];
    }
    return value;
  }

  function byteHex(value) {
    return value.toString(16).padStart(2, '0');
  }

  function byteHexUpper(value) {
    return value.toString(16).padStart(2, '0').toUpperCase();
  }

  function oddParity8(byte) {
    var x = byte & 0xff;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return (x & 1) ^ 1;
  }

  // ---------------------------------------------------------------- parsers --

  /** Strips the 9th (parity) bit of every byte inside a Chameleon buffer. */
  function stripParityBits(rawBytes, rawBitLength) {
    if (rawBitLength < 8 || rawBitLength % 9 !== 0) {
      return {
        bitLength: rawBitLength,
        data: rawBytes,
        parityBits: new Uint8Array(0),
      };
    }

    var byteCount = rawBitLength / 9;
    var bits = [];
    for (var b = 0; b < rawBytes.length; b++) {
      for (var bit = 0; bit < 8; bit++) {
        bits.push((rawBytes[b] >> bit) & 1);
      }
    }

    var stripped = new Uint8Array(byteCount);
    var parityPacked = new Uint8Array((byteCount + 7) >> 3);

    for (var index = 0; index < byteCount; index++) {
      var value = 0;
      for (var k = 0; k < 8; k++) {
        value |= bits[index * 9 + k] << k;
      }
      stripped[index] = value & 0xff;

      if (bits[index * 9 + 8] !== 0) {
        parityPacked[index >> 3] |= 1 << (7 - (index & 7));
      }
    }

    return {
      bitLength: byteCount * 8,
      data: stripped,
      parityBits: parityPacked,
    };
  }

  /**
   * Chameleon Ultra raw sniff buffer: big endian 16 bit header per frame,
   * 0x8000 marks card -> reader, the low 15 bits are the raw bit length
   * (parity bits included).
   */
  function parseChameleonHfSniffFrames(buffer, includesParity) {
    var withParity = includesParity !== false;
    var frames = [];
    var offset = 0;

    while (offset + 2 <= buffer.length) {
      var header = (buffer[offset] << 8) | buffer[offset + 1];
      offset += 2;

      var isTx = (header & 0x8000) !== 0;
      var rawBitLength = header & 0x7fff;
      if (rawBitLength === 0) {
        break;
      }

      var rawByteLength = Math.ceil(rawBitLength / 8);
      if (offset + rawByteLength > buffer.length) {
        break;
      }

      var rawBytes = buffer.slice(offset, offset + rawByteLength);
      offset += rawByteLength;

      var stripped = withParity
        ? stripParityBits(rawBytes, rawBitLength)
        : {
            bitLength: rawBitLength,
            data: rawBytes,
            parityBits: new Uint8Array(0),
          };

      frames.push(
        makeFrame(
          rawBitLength,
          stripped.bitLength,
          stripped.data,
          stripped.parityBits,
          isTx ? CARD_TO_READER : READER_TO_CARD
        )
      );
    }

    return frames;
  }

  /** Serialises frames as a Proxmark3 `.trace` file. */
  function buildProxmarkTrace(frames) {
    var out = [];
    var timestamp = 0;

    for (var i = 0; i < frames.length; i++) {
      var frame = frames[i];
      var isResponse = frame.isCardToReader;
      var dataLen = frame.data.length;
      var dataLenField = (dataLen & 0x7fff) | (isResponse ? 0x8000 : 0);
      var duration = Math.min((frame.rawBitLength + 1) * 128, 0xffff);

      var header = new Uint8Array(8);
      var view = new DataView(header.buffer);
      view.setUint32(0, timestamp & 0xffffffff, true);
      view.setUint16(4, duration, true);
      view.setUint16(6, dataLenField, true);

      pushAll(out, header);
      pushAll(out, frame.data);

      var parityLen = dataLen === 0 ? 1 : Math.floor((dataLen - 1) / 8) + 1;
      var parity = new Uint8Array(parityLen);

      if (frame.isShortFrame) {
        parity[0] = frame.bitLength & 0xff;
      } else if (frame.parityBits.length === parityLen) {
        parity.set(frame.parityBits, 0);
      } else {
        for (var j = 0; j < dataLen; j++) {
          if (oddParity8(frame.data[j]) !== 0) {
            parity[j >> 3] |= 1 << (7 - (j & 7));
          }
        }
      }

      pushAll(out, parity);
      timestamp += duration;
    }

    return Uint8Array.from(out);
  }

  function pushAll(target, bytes) {
    for (var i = 0; i < bytes.length; i++) {
      target.push(bytes[i]);
    }
  }

  /** Parses a Proxmark3 `.trace` file (little endian records). */
  function parseProxmarkTrace(trace) {
    var frames = [];
    var offset = 0;
    var view = new DataView(trace.buffer, trace.byteOffset, trace.byteLength);

    while (offset + 8 <= trace.length) {
      var dataLenField = view.getUint16(offset + 6, true);
      var isResponse = (dataLenField & 0x8000) !== 0;
      var dataLen = dataLenField & 0x7fff;
      var parityLen = dataLen === 0 ? 1 : Math.floor((dataLen - 1) / 8) + 1;

      if (offset + 8 + dataLen + parityLen > trace.length) {
        break;
      }

      var data = trace.slice(offset + 8, offset + 8 + dataLen);
      var parity = trace.slice(
        offset + 8 + dataLen,
        offset + 8 + dataLen + parityLen
      );
      offset += 8 + dataLen + parityLen;

      var bitLength;
      var rawBitLength;
      var parityBits;

      if (dataLen === 1 && parity.length > 0 && parity[0] >= 1 && parity[0] <= 7) {
        bitLength = parity[0];
        rawBitLength = bitLength;
        parityBits = new Uint8Array(0);
      } else {
        bitLength = dataLen * 8;
        rawBitLength = dataLen * 9;
        parityBits = parity;
      }

      frames.push(
        makeFrame(
          rawBitLength,
          bitLength,
          data,
          parityBits,
          isResponse ? CARD_TO_READER : READER_TO_CARD
        )
      );
    }

    return frames;
  }

  // ------------------------------------------------------------- annotation --

  /** Adds a human readable label to every frame, tracking auth state. */
  function annotateHf14aSniffFrames(frames) {
    var annotated = [];
    var expectNt = false;
    var expectNrAr = false;
    var lastAuthKeyType = null;
    var lastAuthBlock = null;

    for (var i = 0; i < frames.length; i++) {
      var frame = frames[i];
      var data = frame.data;
      var label;

      if (
        frame.isReaderToCard &&
        frame.bitLength === 32 &&
        data.length === 4 &&
        (data[0] === 0x60 || data[0] === 0x61)
      ) {
        lastAuthKeyType = data[0] === 0x60 ? 'A' : 'B';
        lastAuthBlock = data[1];
        expectNt = true;
        expectNrAr = false;
        label =
          'MIFARE Classic AUTH Key' +
          lastAuthKeyType +
          ' block=0x' +
          byteHexUpper(lastAuthBlock) +
          ' (' +
          lastAuthBlock +
          ')';
      } else if (
        frame.isCardToReader &&
        expectNt &&
        frame.bitLength === 32 &&
        data.length === 4
      ) {
        label = 'AUTH: NT (card nonce) = ' + hex(data, false);
        expectNt = false;
        expectNrAr = true;
      } else if (
        frame.isReaderToCard &&
        expectNrAr &&
        frame.bitLength === 64 &&
        data.length === 8
      ) {
        label =
          'AUTH continuation: NR||AR (enc)  NR=' +
          hex(data.slice(0, 4), false) +
          '  AR=' +
          hex(data.slice(4, 8), false);
        expectNrAr = false;
      } else {
        expectNt = false;
        expectNrAr = false;
        label = decodeHf14aFrame(frame);
      }

      annotated.push({ frame: frame, label: label });
    }

    return annotated;
  }

  /** Summarises what happened in the capture. */
  function summarizeHf14aSniff(frames) {
    var uidCl1 = null;
    var uidCl2 = null;
    var uidCl3 = null;
    var aids = [];
    var authRequests = [];
    var authSeen = false;
    var arqcSeen = false;
    var tcSeen = false;
    var halted = false;
    var ratsSeen = false;
    var atcTag = null;
    var amountMinorUnits = null;
    var readerCount = 0;
    var cardCount = 0;

    for (var i = 0; i < frames.length; i++) {
      var frame = frames[i];
      var data = frame.data;
      if (frame.isReaderToCard) {
        readerCount++;
      } else {
        cardCount++;
      }
      if (data.length === 0 || frame.isCardToReader) {
        continue;
      }

      var b0 = data[0];

      if (
        (b0 === 0x93 || b0 === 0x95 || b0 === 0x97) &&
        data.length >= 6 &&
        data[1] === 0x70
      ) {
        var chunk = data.slice(2, 6);
        var uidPart = chunk[0] === 0x88 ? chunk.slice(1) : chunk;
        if (b0 === 0x93) {
          uidCl1 = uidPart;
        } else if (b0 === 0x95) {
          uidCl2 = uidPart;
        } else {
          uidCl3 = uidPart;
        }
      }

      if (b0 === 0xe0) {
        ratsSeen = true;
      }

      if (b0 === 0x00 && data.length > 5 && data[1] === 0xa4 && data.length >= 5 + data[4]) {
        var aid = data.slice(5, 5 + data[4]);
        var rawAid = hex(aid, false).toUpperCase();
        var knownName = knownAidName(aid);
        var entry = knownName.length === 0 ? rawAid : rawAid + '  (' + knownName + ')';
        if (aids.indexOf(entry) === -1) {
          aids.push(entry);
        }
      }

      if ((b0 === 0x60 || b0 === 0x61) && data.length > 1) {
        authSeen = true;
        var keyType = b0 === 0x60 ? 'KeyA' : 'KeyB';
        var block = data[1];
        var exists = false;
        for (var a = 0; a < authRequests.length; a++) {
          if (authRequests[a].keyType === keyType && authRequests[a].block === block) {
            exists = true;
            break;
          }
        }
        if (!exists) {
          authRequests.push({ keyType: keyType, block: block });
        }
      }

      if (b0 === 0x80 && data.length > 2 && data[1] === 0xae) {
        var mode = data[2] & 0xc0;
        if (mode === 0x80) {
          arqcSeen = true;
        }
        if (mode === 0x40) {
          tcSeen = true;
        }
      }

      if (b0 === 0x80 && data.length > 3 && data[1] === 0xca) {
        var tag = (data[2] << 8) | data[3];
        var knownTag = knownBerTag(tag);
        atcTag = knownTag === null ? tag.toString(16).padStart(4, '0') : knownTag;
      }

      if (b0 === 0x80 && data.length >= 11 && data[1] === 0xa8) {
        var amount = bytesToInt(data.slice(5, 11));
        if (amount > 0) {
          amountMinorUnits = amount;
        }
      }

      if (b0 === 0x50 || b0 === 0xc2) {
        halted = true;
      }
    }

    var uidBytes = [];
    if (uidCl1) {
      for (var u1 = 0; u1 < uidCl1.length; u1++) uidBytes.push(uidCl1[u1]);
    }
    if (uidCl2) {
      for (var u2 = 0; u2 < uidCl2.length; u2++) uidBytes.push(uidCl2[u2]);
    }
    if (uidCl3) {
      for (var u3 = 0; u3 < uidCl3.length; u3++) uidBytes.push(uidCl3[u3]);
    }

    var uid = uidBytes.length === 0 ? null : hex(Uint8Array.from(uidBytes));

    return {
      frameCount: frames.length,
      readerFrameCount: readerCount,
      cardFrameCount: cardCount,
      uid: uid,
      ratsSeen: ratsSeen,
      aids: aids,
      authRequests:
        authRequests.length === 0 && authSeen
          ? [{ keyType: 'unknown', block: -1 }]
          : authRequests,
      arqcSeen: arqcSeen,
      tcSeen: tcSeen,
      halted: halted,
      atcLabel: atcTag,
      amountMinorUnits: amountMinorUnits,
    };
  }

  /** Pulls MIFARE Classic NT / NR / AR triples out of the frame stream. */
  function extractHf14aSniffNonces(frames) {
    var nonces = [];
    var uidHex = '00000000';

    for (var index = 0; index < frames.length; index++) {
      var frame = frames[index];
      var data = frame.data;
      if (data.length === 0) {
        continue;
      }

      if (
        frame.isReaderToCard &&
        (data[0] === 0x93 || data[0] === 0x95 || data[0] === 0x97) &&
        data.length >= 6 &&
        data[1] === 0x70
      ) {
        var uidPart = data.slice(2, 6);
        if (!(data[0] === 0x93 && uidPart[0] === 0x88)) {
          uidHex = hex(uidPart, false).toUpperCase();
        }
      }

      if (!frame.isReaderToCard || data.length < 2 || (data[0] !== 0x60 && data[0] !== 0x61)) {
        continue;
      }

      if (index + 2 >= frames.length) {
        continue;
      }

      var ntFrame = frames[index + 1];
      var nrArFrame = frames[index + 2];
      if (
        !ntFrame.isCardToReader ||
        ntFrame.data.length !== 4 ||
        !nrArFrame.isReaderToCard ||
        nrArFrame.data.length !== 8
      ) {
        continue;
      }

      // The tag answers a complete authentication with {at} (4 bytes), which
      // is what mfkey64 needs.
      var atFrame = index + 3 < frames.length ? frames[index + 3] : null;
      var at =
        atFrame && atFrame.isCardToReader && atFrame.data.length === 4
          ? bytesToInt(atFrame.data)
          : null;

      nonces.push({
        uid: uidHex,
        block: data[1],
        keyType: data[0] === 0x60 ? 'A' : 'B',
        nt: bytesToInt(ntFrame.data),
        nr: bytesToInt(nrArFrame.data.slice(0, 4)),
        ar: bytesToInt(nrArFrame.data.slice(4, 8)),
        at: at,
      });
    }

    return nonces;
  }

  function groupHf14aSniffNonces(nonces) {
    var grouped = new Map();
    for (var i = 0; i < nonces.length; i++) {
      var nonce = nonces[i];
      var key = nonce.uid + '-' + nonce.block + '-' + nonce.keyType;
      if (!grouped.has(key)) {
        grouped.set(key, []);
      }
      grouped.get(key).push(nonce);
    }

    var groups = [];
    grouped.forEach(function (exchanges) {
      var first = exchanges[0];
      groups.push({
        uid: first.uid,
        block: first.block,
        keyType: first.keyType,
        exchanges: exchanges,
        canRecover: exchanges.length >= 2,
        id: first.uid + '-' + first.block + '-' + first.keyType,
      });
    });
    return groups;
  }

  function buildMfkey64Command(group) {
    var head = group.exchanges[0];
    if (head.at !== null && head.at !== undefined) {
      // Classic mfkey64: uid nt {nr} {ar} {at}
      return (
        'mfkey64 ' +
        group.uid +
        ' ' +
        u32Hex(head.nt) +
        ' ' +
        u32Hex(head.nr) +
        ' ' +
        u32Hex(head.ar) +
        ' ' +
        u32Hex(head.at)
      );
    }
    if (!group.canRecover) {
      var single = group.exchanges[0];
      return (
        'mfkey64 ' +
        group.uid +
        ' ' +
        u32Hex(single.nt) +
        ' ' +
        u32Hex(single.nr) +
        ' ' +
        u32Hex(single.ar) +
        ' <nt2>'
      );
    }

    var first = group.exchanges[0];
    var second = group.exchanges[1];
    return (
      'mfkey64 ' +
      group.uid +
      ' ' +
      u32Hex(first.nt) +
      ' ' +
      u32Hex(first.nr) +
      ' ' +
      u32Hex(first.ar) +
      ' ' +
      u32Hex(second.nt)
    );
  }

  function buildMfkey32Command(group) {
    if (!group.canRecover) {
      return '';
    }

    var first = group.exchanges[0];
    var second = group.exchanges[1];
    return (
      'mfkey32v2 ' +
      group.uid +
      ' ' +
      u32Hex(first.nt) +
      ' ' +
      u32Hex(first.nr) +
      ' ' +
      u32Hex(first.ar) +
      ' ' +
      u32Hex(second.nt) +
      ' ' +
      u32Hex(second.nr) +
      ' ' +
      u32Hex(second.ar)
    );
  }

  function buildHfSniffRawHexPreview(data, maxBytes) {
    var limit = Math.min(data.length, maxBytes === undefined ? 1024 : maxBytes);
    var rows = [];

    for (var offset = 0; offset < limit; offset += 16) {
      var end = Math.min(offset + 16, limit);
      var row = data.slice(offset, end);
      rows.push(
        offset.toString(16).padStart(4, '0') + '  ' + hex(row).padEnd(47)
      );
    }

    return rows.join('\n');
  }

  // ---------------------------------------------------------------- decoding --

  function decodeHf14aFrame(frame) {
    var data = frame.data;
    if (data.length === 0) {
      return '';
    }

    var b0 = data[0];
    var bitLength = frame.bitLength;

    if (bitLength === 16 && data.length === 2) {
      var blocked = [0x93, 0x95, 0x97, 0x50, 0x60, 0x61, 0x30, 0xa0, 0xa2, 0xe0];
      if (blocked.indexOf(data[0]) === -1) {
        var atqa = data[0] | (data[1] << 8);
        return (
          'ATQA (Answer To Request, Type A) = 0x' +
          atqa.toString(16).padStart(4, '0').toUpperCase()
        );
      }
    }

    if (bitLength === 8 && data.length === 1) {
      var sakType = sakTypeName(data[0]);
      var sakHex = byteHexUpper(data[0]);
      if (sakType !== null) {
        return 'SAK (Select Acknowledge) = 0x' + sakHex + '  [' + sakType + ']';
      }
      return 'SAK (Select Acknowledge) = 0x' + sakHex;
    }

    if (bitLength === 40 && data.length === 5) {
      var calc = data[0] ^ data[1] ^ data[2] ^ data[3];
      var uid = hex(data.slice(0, 4), false);
      var bcc = byteHexUpper(data[4]);
      if (calc === data[4]) {
        return (
          'ANTICOLL CL1 response: UID=' + uid + '  BCC=0x' + bcc + ' (OK)'
        );
      }
      return 'ANTICOLL-like: UID=' + uid + '  BCC=0x' + bcc;
    }

    if (frame.rawBitLength === 7) {
      if (b0 === 0x26) {
        return 'REQA';
      }
      if (b0 === 0x52) {
        return 'WUPA';
      }
      return 'short(0x' + byteHex(b0) + ')';
    }

    if (b0 === 0x93 || b0 === 0x95 || b0 === 0x97) {
      var level = b0 === 0x93 ? 'CL1' : b0 === 0x95 ? 'CL2' : 'CL3';
      if (data.length > 1 && data[1] === 0x70) {
        var selectUid = data.length >= 6 ? hex(data.slice(2, 6)) : '';
        return 'SELECT ' + level + '  UID=' + selectUid;
      }
      var nvb = data.length > 1 ? byteHex(data[1]) : '';
      return 'ANTICOLL ' + level + '  NVB=' + nvb;
    }

    if (b0 === 0x50) {
      return 'HALT';
    }
    if (b0 === 0xc2) {
      return 'S-DESELECT';
    }
    if (b0 === 0xd0) {
      return data.length > 1 ? 'PPS  PPS1=' + byteHex(data[1]) : 'PPS';
    }
    if (b0 === 0xe0) {
      var fsdi = data.length > 1 ? data[1] >> 4 : 0;
      var cid = data.length > 1 ? data[1] & 0x0f : 0;
      return 'RATS  FSDI=' + fsdi + ' CID=' + cid;
    }

    if (b0 === 0x60) {
      return data.length > 1 ? 'AUTH KeyA  block=' + data[1] : 'AUTH KeyA';
    }
    if (b0 === 0x61) {
      return data.length > 1 ? 'AUTH KeyB  block=' + data[1] : 'AUTH KeyB';
    }
    if (bitLength === 72) {
      return '(encrypted nonce - auth challenge/response)';
    }
    if (b0 === 0x30) {
      return data.length > 1 ? 'READ  block=' + data[1] : 'READ';
    }
    if (b0 === 0xa0) {
      return data.length > 1 ? 'WRITE block=' + data[1] : 'WRITE';
    }
    if (b0 === 0x40) {
      return 'MAGIC WUPC1';
    }
    if (b0 === 0x43) {
      return 'MAGIC WUPC2';
    }
    if (b0 === 0x41) {
      return 'MAGIC WIPE';
    }

    if (
      data.length >= 2 &&
      (b0 === 0x00 || b0 === 0x80 || b0 === 0x90 || b0 === 0xa0)
    ) {
      var cla = data[0];
      var ins = data[1];
      var p1 = data.length > 2 ? data[2] : 0;
      var p2 = data.length > 3 ? data[3] : 0;
      var p1Hex = byteHex(p1);
      var p2Hex = byteHex(p2);

      if (cla === 0x00 && ins === 0xa4) {
        if (data.length > 5 && data.length >= 5 + data[4]) {
          var aid = data.slice(5, 5 + data[4]);
          var knownName = knownAidName(aid);
          var rawAid = hex(aid).toUpperCase();
          return knownName.length === 0
            ? 'SELECT AID  ' + rawAid
            : 'SELECT AID  ' + rawAid + '  (' + knownName + ')';
        }
        return 'SELECT';
      }
      if (cla === 0x00 && ins === 0xb0) {
        var readOffset = (p1 << 8) | p2;
        var readLength = data.length > 4 ? data[4] : 0;
        return 'READ BINARY  off=' + readOffset + ' len=' + readLength;
      }
      if (cla === 0x00 && ins === 0xb2) {
        return 'READ RECORD  SFI=' + (p2 >> 3) + ' rec=' + p1;
      }
      if (cla === 0x80 && ins === 0xca) {
        var tag = (p1 << 8) | p2;
        var name = knownBerTag(tag);
        return name === null
          ? 'GET DATA  ' + p1Hex + p2Hex
          : 'GET DATA  ' + p1Hex + p2Hex + '  (' + name + ')';
      }
      if (cla === 0x80 && ins === 0xa8) {
        return 'GPO  (Get Processing Options)';
      }
      if (cla === 0x80 && ins === 0xae) {
        var request;
        switch (p1 & 0xc0) {
          case 0x00:
            request = 'AAC';
            break;
          case 0x40:
            request = 'TC';
            break;
          case 0x80:
            request = 'ARQC';
            break;
          default:
            request = 'AC/' + p1Hex;
            break;
        }
        return 'GENERATE AC  requesting ' + request;
      }
      if (cla === 0x00 && ins === 0x20) {
        return 'VERIFY PIN';
      }
      if (cla === 0x00 && ins === 0x88) {
        return 'INTERNAL AUTH';
      }
      if (cla === 0x00 && ins === 0x82) {
        return 'EXTERNAL AUTH';
      }
      if (cla === 0x00 && ins === 0x70) {
        return 'MANAGE CHANNEL';
      }
      return (
        'APDU  CLA=' +
        byteHex(cla) +
        ' INS=' +
        byteHex(ins) +
        ' P1=' +
        p1Hex +
        ' P2=' +
        p2Hex
      );
    }

    var offsets = [-2, -4];
    for (var o = 0; o < offsets.length; o++) {
      var swOffset = offsets[o];
      if (data.length >= Math.abs(swOffset)) {
        var sw1 = data[data.length + swOffset];
        var sw2 = data[data.length + swOffset + 1];
        var label = decodeSw(sw1, sw2);
        if (label !== null) {
          return 'SW ' + byteHexUpper(sw1) + ' ' + byteHexUpper(sw2) + '  ' + label;
        }
      }
    }

    return 'unknown (0x' + byteHex(b0) + ')';
  }

  function knownAidName(aid) {
    switch (hex(aid, false).toUpperCase()) {
      case 'A0000000031010':
        return 'Visa Credit/Debit';
      case 'A0000000032010':
        return 'Visa Electron';
      case 'A0000000033010':
        return 'Visa Classic';
      case 'A0000000038010':
        return 'Visa Plus';
      case 'A0000000041010':
        return 'Mastercard';
      case 'A0000000043060':
        return 'Maestro';
      case 'A000000025010801':
        return 'AmEx';
      case 'A0000000181002':
        return 'Mastercard Debit';
      case 'D2760000850101':
        return 'NDEF (NFC Forum)';
      case 'D27600002545':
        return 'NDEF Type 4';
      case '325041592E5359532E4444463031':
        return 'PPSE (2PAY.SYS.DDF01)';
      default:
        return '';
    }
  }

  function knownBerTag(tag) {
    switch (tag) {
      case 0x9f36:
        return 'ATC';
      case 0x9f13:
        return 'Last Online ATC';
      case 0x9f17:
        return 'PIN Try Counter';
      case 0x9f4f:
        return 'Log Format';
      case 0x9f4e:
        return 'Merchant Name';
      default:
        return null;
    }
  }

  function sakTypeName(sak) {
    switch (sak) {
      case 0x00:
        return 'MIFARE Ultralight Classic/C/EV1/Nano | NTAG 2xx';
      case 0x08:
        return 'MIFARE Classic 1K | Plus SE 1K | Plug S 2K | Plus X 2K';
      case 0x09:
        return 'MIFARE Mini 0.3k';
      case 0x10:
        return 'MIFARE Plus 2K';
      case 0x11:
        return 'MIFARE Plus 4K';
      case 0x18:
        return 'MIFARE Classic 4K | Plus S 4K | Plus X 4K';
      case 0x19:
        return 'MIFARE Classic 2K';
      case 0x20:
        return 'MIFARE Plus EV1/EV2 | DESFire EV1/EV2/EV3 | DESFire Light | NTAG 4xx';
      case 0x28:
        return 'SmartMX with MIFARE Classic 1K';
      case 0x38:
        return 'SmartMX with MIFARE Classic 4K';
      default:
        return null;
    }
  }

  var SW_EXACT = {
    0x9000: 'OK',
    0x6100: 'Response bytes available',
    0x6283: 'File deactivated',
    0x6300: 'Auth failed',
    0x6400: 'No changes',
    0x6581: 'Memory failure',
    0x6700: 'Wrong length',
    0x6881: 'Logical channel not supported',
    0x6882: 'Secure messaging not supported',
    0x6900: 'Command not allowed',
    0x6981: 'Command incompatible with file structure',
    0x6982: 'Security status not satisfied',
    0x6983: 'Auth method blocked',
    0x6984: 'Referenced data invalidated',
    0x6985: 'Conditions of use not satisfied',
    0x6986: 'Command not allowed - no EF selected',
    0x6a00: 'Wrong parameters P1-P2',
    0x6a80: 'Incorrect data in command',
    0x6a81: 'Function not supported',
    0x6a82: 'File not found',
    0x6a83: 'Record not found',
    0x6a84: 'Not enough memory',
    0x6a85: 'Lc inconsistent with TLV',
    0x6a86: 'Incorrect parameters P1-P2',
    0x6a87: 'Lc inconsistent with P1-P2',
    0x6a88: 'Referenced data not found',
    0x6b00: 'Wrong parameters P1-P2',
    0x6d00: 'Instruction not supported',
    0x6e00: 'Class not supported',
    0x6f00: 'Unknown error',
  };

  function decodeSw(sw1, sw2) {
    var key = (sw1 << 8) | sw2;
    if (Object.prototype.hasOwnProperty.call(SW_EXACT, key)) {
      return SW_EXACT[key];
    }
    if (sw1 === 0x61) {
      return 'Response bytes available: ' + sw2;
    }
    if (sw1 === 0x62) {
      return 'Warning - no info change: ' + byteHexUpper(sw2);
    }
    if (sw1 === 0x63) {
      return 'Warning - state changed: ' + byteHexUpper(sw2);
    }
    if (sw1 === 0x6c) {
      return 'Wrong Le - use ' + sw2;
    }
    if (sw1 === 0x90) {
      return 'OK';
    }
    if (sw1 === 0x91) {
      return 'Proprietary OK';
    }
    return null;
  }

  return {
    HfSniffDirection: {
      readerToCard: READER_TO_CARD,
      cardToReader: CARD_TO_READER,
    },
    HfSniffFrame: HfSniffFrame,
    makeFrame: makeFrame,
    parseChameleonHfSniffFrames: parseChameleonHfSniffFrames,
    buildProxmarkTrace: buildProxmarkTrace,
    parseProxmarkTrace: parseProxmarkTrace,
    annotateHf14aSniffFrames: annotateHf14aSniffFrames,
    summarizeHf14aSniff: summarizeHf14aSniff,
    extractHf14aSniffNonces: extractHf14aSniffNonces,
    groupHf14aSniffNonces: groupHf14aSniffNonces,
    buildMfkey64Command: buildMfkey64Command,
    buildMfkey32Command: buildMfkey32Command,
    buildHfSniffRawHexPreview: buildHfSniffRawHexPreview,
    decodeHf14aFrame: decodeHf14aFrame,
    decodeSw: decodeSw,
    knownAidName: knownAidName,
    knownBerTag: knownBerTag,
    stripParityBits: stripParityBits,
    helpers: {
      hex: hex,
      u32Hex: u32Hex,
      bytesToInt: bytesToInt,
      oddParity8: oddParity8,
    },
  };
});
