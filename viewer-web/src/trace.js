/*
 * Chameleon Trace — container detection, demo captures and text helpers.
 * Mirror of `../lib/core/trace_format.dart` and `../lib/core/samples.dart`.
 */
(function (root, factory) {
  'use strict';
  var hf =
    typeof module === 'object' && module.exports
      ? require('./hfsniff.js')
      : root.HfSniff;
  var api = factory(hf);
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  root.ChameleonTrace = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (HfSniff) {
  'use strict';

  var FORMATS = {
    auto: '自动识别',
    proxmark: 'Proxmark3 .trace',
    chameleon: 'Chameleon 原始抓包',
  };

  class TraceFormatError extends Error {
    constructor(message) {
      super(message);
      this.name = 'TraceFormatError';
    }
  }

  // ------------------------------------------------------------- detection --

  function walkProxmark(bytes) {
    var offset = 0;
    var frames = 0;
    var emptyRecords = 0;
    var view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    while (offset + 8 <= bytes.length) {
      var dataLenField = view.getUint16(offset + 6, true);
      var dataLen = dataLenField & 0x7fff;
      var parityLen = dataLen === 0 ? 1 : Math.floor((dataLen - 1) / 8) + 1;
      var recordLength = 8 + dataLen + parityLen;
      if (offset + recordLength > bytes.length) {
        break;
      }
      if (dataLen === 0) {
        emptyRecords++;
      }
      offset += recordLength;
      frames++;
    }

    return { frames: frames, consumed: offset, emptyRecords: emptyRecords };
  }

  function walkChameleon(bytes) {
    var offset = 0;
    var frames = 0;

    while (offset + 2 <= bytes.length) {
      var header = (bytes[offset] << 8) | bytes[offset + 1];
      var rawBitLength = header & 0x7fff;
      if (rawBitLength === 0) {
        break;
      }
      var rawByteLength = Math.ceil(rawBitLength / 8);
      if (offset + 2 + rawByteLength > bytes.length) {
        break;
      }
      offset += 2 + rawByteLength;
      frames++;
    }

    return { frames: frames, consumed: offset };
  }

  function isPlausibleProxmarkTrace(bytes) {
    var walk = walkProxmark(bytes);
    return (
      walk.frames > 0 &&
      walk.emptyRecords === 0 &&
      walk.consumed === bytes.length
    );
  }

  function preferProxmark(bytes) {
    var walk = walkProxmark(bytes);
    if (walk.frames === 0 || walk.emptyRecords > 0) {
      return false;
    }
    if (walk.consumed === bytes.length) {
      return true;
    }
    return walk.frames >= 3 && walk.consumed * 10 >= bytes.length * 9;
  }

  // --------------------------------------------------------------- capture --

  function buildCapture(rawBytes, frames) {
    var nonces = HfSniff.extractHf14aSniffNonces(frames);
    return {
      rawBytes: rawBytes,
      frames: frames,
      annotatedFrames: HfSniff.annotateHf14aSniffFrames(frames),
      summary: HfSniff.summarizeHf14aSniff(frames),
      nonces: nonces,
      nonceGroups: HfSniff.groupHf14aSniffNonces(nonces),
    };
  }

  function captureFromProxmarkTrace(bytes) {
    return buildCapture(bytes, HfSniff.parseProxmarkTrace(bytes));
  }

  function captureFromChameleonBytes(bytes) {
    var frames = HfSniff.parseChameleonHfSniffFrames(bytes, true);
    return buildCapture(HfSniff.buildProxmarkTrace(frames), frames);
  }

  function loadProxmark(bytes) {
    var capture = captureFromProxmarkTrace(bytes);
    if (capture.frames.length === 0) {
      throw new TraceFormatError(
        '没有解析出任何帧。请确认这是 Proxmark3 的 .trace 文件，或在“格式”菜单里选择正确格式。'
      );
    }
    var consumed = walkProxmark(bytes).consumed;
    return {
      capture: capture,
      format: 'proxmark',
      trailingBytes: bytes.length - consumed,
    };
  }

  function loadChameleon(bytes) {
    var capture = captureFromChameleonBytes(bytes);
    if (capture.frames.length === 0) {
      throw new TraceFormatError(
        '没有解析出任何帧。Chameleon 原始抓包应以 2 字节头开始，头部低 15 位是含校验位的比特长度。'
      );
    }
    var consumed = walkChameleon(bytes).consumed;
    return {
      capture: capture,
      format: 'chameleon',
      trailingBytes: bytes.length - consumed,
    };
  }

  /**
   * Parses a blob and reports which container was used.
   * @param {Uint8Array} bytes
   * @param {string} [format] 'auto' | 'proxmark' | 'chameleon'
   */
  function loadTrace(bytes, format) {
    var requested = format || 'auto';
    if (!bytes || bytes.length === 0) {
      throw new TraceFormatError('文件是空的，没有可解析的字节。');
    }

    if (requested === 'auto') {
      if (preferProxmark(bytes)) {
        return loadProxmark(bytes);
      }
      try {
        var chameleon = loadChameleon(bytes);
        return chameleon;
      } catch (error) {
        // Fall through to the Proxmark parser for a clearer error message.
        return loadProxmark(bytes);
      }
    }

    return requested === 'proxmark' ? loadProxmark(bytes) : loadChameleon(bytes);
  }

  // ------------------------------------------------------------------ text --

  function parseHexInput(input) {
    var withoutPrefixes = String(input).replace(/0[xX]/g, '');
    var digits = withoutPrefixes.replace(/[^0-9a-fA-F]/g, '');
    if (digits.length === 0) {
      throw new TraceFormatError('没有找到十六进制数据。');
    }
    if (digits.length % 2 !== 0) {
      throw new TraceFormatError('十六进制字符个数是奇数，无法按字节对齐。');
    }

    var bytes = new Uint8Array(digits.length / 2);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(digits.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  function formatHexBytes(bytes) {
    var parts = [];
    for (var i = 0; i < bytes.length; i++) {
      parts.push(bytes[i].toString(16).padStart(2, '0').toUpperCase());
    }
    return parts.join(' ');
  }

  function buildHexDumpText(bytes, maxBytes) {
    var limit = Math.min(bytes.length, maxBytes === undefined ? 65536 : maxBytes);
    var lines = [];

    for (var offset = 0; offset < limit; offset += 16) {
      var end = Math.min(offset + 16, limit);
      var chunk = bytes.slice(offset, end);
      var hexPart = formatHexBytes(chunk).padEnd(47);
      var ascii = '';
      for (var i = 0; i < chunk.length; i++) {
        ascii += chunk[i] >= 0x20 && chunk[i] < 0x7f
          ? String.fromCharCode(chunk[i])
          : '.';
      }
      lines.push(
        offset.toString(16).padStart(4, '0') +
          '  ' +
          hexPart +
          '  |' +
          ascii +
          '|'
      );
    }

    return lines.join('\n');
  }

  function buildTranscriptText(capture, sourceName) {
    var summary = capture.summary;
    var lines = [];

    lines.push('# Chameleon Trace');
    if (sourceName) {
      lines.push('# source: ' + sourceName);
    }
    lines.push(
      '# frames: ' +
        summary.frameCount +
        ' (reader->card ' +
        summary.readerFrameCount +
        ', card->reader ' +
        summary.cardFrameCount +
        ')'
    );
    lines.push('# uid: ' + (summary.uid === null ? 'unknown' : summary.uid));
    lines.push(
      '# protocol: ' + (summary.ratsSeen ? 'ISO14443-4' : 'ISO14443-A')
    );
    if (summary.aids.length > 0) {
      lines.push('# aids: ' + summary.aids.join(', '));
    }
    lines.push('');

    for (var i = 0; i < capture.annotatedFrames.length; i++) {
      var annotated = capture.annotatedFrames[i];
      var frame = annotated.frame;
      var route = frame.isReaderToCard ? 'R>C' : 'C>R';
      lines.push(
        '#' +
          String(i + 1).padStart(3, '0') +
          ' ' +
          route +
          ' ' +
          String(frame.bitLength).padStart(3, '0') +
          'b  ' +
          formatHexBytes(frame.data) +
          '  ' +
          annotated.label
      );
    }

    return lines.join('\n');
  }

  function formatAmount(summary) {
    var minor = summary.amountMinorUnits;
    if (minor === null || minor === undefined) {
      return null;
    }
    var fraction = String(minor % 100).padStart(2, '0');
    return Math.floor(minor / 100) + '.' + fraction;
  }

  // --------------------------------------------------------------- samples --

  var SAMPLES = [
    {
      id: 'mifare',
      title: 'MIFARE Classic 认证',
      description: '寻卡、两次 KeyA 认证、读块：可看到 UID、认证请求和 mfkey 命令',
    },
    {
      id: 'emv',
      title: 'EMV 银行卡选卡',
      description: 'RATS、SELECT AID、GPO、GENERATE AC、GET DATA：可看到 APDU 与状态字解码',
    },
  ];

  var MIFARE_FRAMES = [
    { toCard: true, bytes: [0x26], bits: 7 },
    { toCard: false, bytes: [0x04, 0x00] },
    { toCard: true, bytes: [0x93, 0x20] },
    { toCard: false, bytes: [0xa1, 0xb2, 0xc3, 0xd4, 0x04] },
    { toCard: true, bytes: [0x93, 0x70, 0xa1, 0xb2, 0xc3, 0xd4, 0x04] },
    { toCard: false, bytes: [0x08] },
    { toCard: true, bytes: [0x60, 0x04] },
    { toCard: false, bytes: [0x01, 0x02, 0x03, 0x04] },
    { toCard: true, bytes: [0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23] },
    { toCard: true, bytes: [0x60, 0x04] },
    { toCard: false, bytes: [0x05, 0x06, 0x07, 0x08] },
    { toCard: true, bytes: [0x30, 0x31, 0x32, 0x33, 0x40, 0x41, 0x42, 0x43] },
    { toCard: true, bytes: [0x30, 0x04] },
    {
      toCard: false,
      bytes: [
        0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb,
      ],
    },
    { toCard: true, bytes: [0x50, 0x00] },
  ];

  var EMV_FRAMES = [
    { toCard: true, bytes: [0x26], bits: 7 },
    { toCard: false, bytes: [0x44, 0x03] },
    { toCard: true, bytes: [0x93, 0x20] },
    { toCard: false, bytes: [0x04, 0xa2, 0xb3, 0xc4, 0xd1] },
    { toCard: true, bytes: [0x93, 0x70, 0x04, 0xa2, 0xb3, 0xc4, 0xd1] },
    { toCard: false, bytes: [0x20] },
    { toCard: true, bytes: [0xe0, 0x80] },
    {
      toCard: true,
      bytes: [
        0x00, 0xa4, 0x04, 0x00, 0x0e, 0x32, 0x50, 0x41, 0x59, 0x2e, 0x53, 0x59,
        0x53, 0x2e, 0x44, 0x44, 0x46, 0x30, 0x31,
      ],
    },
    {
      toCard: false,
      bytes: [
        0x6f, 0x09, 0x84, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0x90,
        0x00,
      ],
    },
    {
      toCard: true,
      bytes: [
        0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
      ],
    },
    {
      toCard: false,
      bytes: [
        0x6f, 0x09, 0x84, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10, 0x90,
        0x00,
      ],
    },
    {
      toCard: true,
      bytes: [0x80, 0xa8, 0x00, 0x00, 0x05, 0x83, 0x03, 0x00, 0x00, 0x00],
    },
    {
      toCard: false,
      bytes: [
        0x77, 0x0a, 0x82, 0x02, 0x19, 0x80, 0x94, 0x04, 0x08, 0x01, 0x01, 0x00,
        0x90, 0x00,
      ],
    },
    { toCard: true, bytes: [0x80, 0xae, 0x80, 0x00, 0x01, 0x00] },
    {
      toCard: false,
      bytes: [
        0x9f, 0x27, 0x01, 0x80, 0x9f, 0x36, 0x02, 0x00, 0x05, 0x90, 0x00,
      ],
    },
    { toCard: true, bytes: [0x80, 0xca, 0x9f, 0x36] },
    {
      toCard: false,
      bytes: [0x9f, 0x36, 0x02, 0x00, 0x05, 0x90, 0x00],
    },
    { toCard: true, bytes: [0x50, 0x00] },
  ];

  function buildSampleTrace(id) {
    var spec = id === 'emv' ? EMV_FRAMES : MIFARE_FRAMES;
    var frames = spec.map(function (item) {
      var data = Uint8Array.from(item.bytes);
      var bits = item.bits;
      return HfSniff.makeFrame(
        bits === undefined ? data.length * 9 : bits,
        bits === undefined ? data.length * 8 : bits,
        data,
        new Uint8Array(0),
        item.toCard ? 'readerToCard' : 'cardToReader'
      );
    });
    return HfSniff.buildProxmarkTrace(frames);
  }

  function buildSampleCapture(id) {
    return captureFromProxmarkTrace(buildSampleTrace(id));
  }

  return {
    FORMATS: FORMATS,
    SAMPLES: SAMPLES,
    TraceFormatError: TraceFormatError,
    loadTrace: loadTrace,
    walkProxmark: walkProxmark,
    walkChameleon: walkChameleon,
    isPlausibleProxmarkTrace: isPlausibleProxmarkTrace,
    preferProxmark: preferProxmark,
    buildCapture: buildCapture,
    captureFromProxmarkTrace: captureFromProxmarkTrace,
    captureFromChameleonBytes: captureFromChameleonBytes,
    parseHexInput: parseHexInput,
    formatHexBytes: formatHexBytes,
    buildHexDumpText: buildHexDumpText,
    buildTranscriptText: buildTranscriptText,
    formatAmount: formatAmount,
    buildSampleTrace: buildSampleTrace,
    buildSampleCapture: buildSampleCapture,
  };
});
