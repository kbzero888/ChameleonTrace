// Built-in demo captures.
//
// They are assembled from ISO14443-A frames and serialised with the same
// `buildProxmarkTrace` used for export, so loading a sample exercises the whole
// pipeline (parse -> annotate -> summarise -> nonce extraction) exactly like a
// real file does.

import 'dart:typed_data';

import 'hf_sniff.dart';

enum SampleTrace {
  mifareClassic(
    'MIFARE Classic 认证',
    '寻卡、两次 KeyA 认证、读块：可看到 UID、认证请求和 mfkey 命令',
  ),
  emvApdu(
    'EMV 银行卡选卡',
    'RATS、SELECT AID、GPO、GENERATE AC、GET DATA：可看到 APDU 与状态字解码',
  );

  const SampleTrace(this.title, this.description);

  final String title;
  final String description;
}

class _SampleFrame {
  const _SampleFrame(this.readerToCard, this.bytes, [this.bitLength]);

  final bool readerToCard;
  final List<int> bytes;

  /// Only set for short frames (REQA / WUPA), where the byte count lies.
  final int? bitLength;
}

/// A MIFARE Classic 1K selection followed by two KeyA authentication exchanges.
const List<_SampleFrame> _mifareClassicFrames = <_SampleFrame>[
  _SampleFrame(true, <int>[0x26], 7), // REQA
  _SampleFrame(false, <int>[0x04, 0x00]), // ATQA
  _SampleFrame(true, <int>[0x93, 0x20]), // ANTICOLL CL1
  _SampleFrame(false, <int>[0xA1, 0xB2, 0xC3, 0xD4, 0x04]), // UID + BCC
  _SampleFrame(true, <int>[0x93, 0x70, 0xA1, 0xB2, 0xC3, 0xD4, 0x04]), // SELECT
  _SampleFrame(false, <int>[0x08]), // SAK: Classic 1K
  _SampleFrame(true, <int>[0x60, 0x04]), // AUTH KeyA block 4
  _SampleFrame(false, <int>[0x01, 0x02, 0x03, 0x04]), // NT
  _SampleFrame(true, <int>[0x10, 0x11, 0x12, 0x13, 0x5F, 0xED, 0xAA, 0xF5]),
  _SampleFrame(true, <int>[0x60, 0x04]), // second AUTH, same block/key
  _SampleFrame(false, <int>[0x05, 0x06, 0x07, 0x08]), // NT2
  _SampleFrame(true, <int>[0x30, 0x31, 0x32, 0x33, 0xC9, 0xF7, 0x4D, 0xE3]),
  _SampleFrame(true, <int>[0x30, 0x04]), // READ block 4
  _SampleFrame(false, <int>[
    0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
  ]),
  _SampleFrame(true, <int>[0x50, 0x00]), // HALT
];

/// An EMV contactless transaction excerpt.
const List<_SampleFrame> _emvApduFrames = <_SampleFrame>[
  _SampleFrame(true, <int>[0x26], 7), // REQA
  _SampleFrame(false, <int>[0x44, 0x03]), // ATQA 0x0344
  _SampleFrame(true, <int>[0x93, 0x20]), // ANTICOLL CL1
  _SampleFrame(false, <int>[0x04, 0xA2, 0xB3, 0xC4, 0xD1]), // UID + BCC
  _SampleFrame(true, <int>[0x93, 0x70, 0x04, 0xA2, 0xB3, 0xC4, 0xD1]), // SELECT
  _SampleFrame(false, <int>[0x20]), // SAK: ISO14443-4 capable
  _SampleFrame(true, <int>[0xE0, 0x80]), // RATS
  _SampleFrame(true, <int>[
    0x00, 0xA4, 0x04, 0x00, 0x0E, //
    0x32, 0x50, 0x41, 0x59, 0x2E, 0x53, 0x59, 0x53, 0x2E, 0x44, 0x44, 0x46,
    0x30, 0x31, // "2PAY.SYS.DDF01"
  ]),
  _SampleFrame(false, <int>[
    0x6F, 0x09, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, //
    0x90, 0x00,
  ]),
  _SampleFrame(true, <int>[
    0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
  ]),
  _SampleFrame(false, <int>[
    0x6F, 0x09, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10, //
    0x90, 0x00,
  ]),
  // 10 byte GPO: keeps the frame away from the decoder's 9 byte (72 bit)
  // "encrypted nonce" rule, and under the 11 byte amount heuristic.
  _SampleFrame(true, <int>[0x80, 0xA8, 0x00, 0x00, 0x05, 0x83, 0x03, 0x00, 0x00, 0x00]),
  _SampleFrame(false, <int>[
    0x77, 0x0A, 0x82, 0x02, 0x19, 0x80, 0x94, 0x04, 0x08, 0x01, 0x01, 0x00, //
    0x90, 0x00,
  ]),
  _SampleFrame(true, <int>[0x80, 0xAE, 0x80, 0x00, 0x01, 0x00]), // GENERATE AC (ARQC)
  _SampleFrame(false, <int>[
    0x9F, 0x27, 0x01, 0x80, 0x9F, 0x36, 0x02, 0x00, 0x05, 0x90, 0x00,
  ]),
  _SampleFrame(true, <int>[0x80, 0xCA, 0x9F, 0x36]), // GET DATA ATC
  _SampleFrame(false, <int>[0x9F, 0x36, 0x02, 0x00, 0x05, 0x90, 0x00]),
  _SampleFrame(true, <int>[0x50, 0x00]), // HALT
];

List<_SampleFrame> _framesFor(SampleTrace kind) {
  return kind == SampleTrace.mifareClassic
      ? _mifareClassicFrames
      : _emvApduFrames;
}

/// Builds a Proxmark3 trace for one of the built-in demos.
Uint8List buildSampleTrace(SampleTrace kind) {
  final frames = <HfSniffFrame>[];
  for (final source in _framesFor(kind)) {
    final data = Uint8List.fromList(source.bytes);
    final shortBitLength = source.bitLength;
    frames.add(
      HfSniffFrame(
        rawBitLength: shortBitLength ?? data.length * 9,
        bitLength: shortBitLength ?? data.length * 8,
        data: data,
        parityBits: Uint8List(0),
        direction: source.readerToCard
            ? HfSniffDirection.readerToCard
            : HfSniffDirection.cardToReader,
      ),
    );
  }
  return buildProxmarkTrace(frames);
}

/// Builds the demo and parses it back through the normal Proxmark path.
HfSniffCapture buildSampleCapture(SampleTrace kind) {
  return HfSniffCapture.fromProxmarkTrace(buildSampleTrace(kind));
}
