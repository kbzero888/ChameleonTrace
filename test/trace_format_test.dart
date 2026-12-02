import 'dart:io';
import 'dart:typed_data';

import 'package:chameleon_trace/core/hf_sniff.dart';
import 'package:chameleon_trace/core/mfkey.dart';
import 'package:chameleon_trace/core/samples.dart';
import 'package:chameleon_trace/core/trace_format.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('auto detection prefers Proxmark3 for a saved trace', () {
    final bytes = buildSampleTrace(SampleTrace.mifareClassic);

    final result = loadTrace(bytes);

    expect(result.format, TraceFormat.proxmark);
    expect(result.capture.frames, hasLength(15));
    expect(result.trailingBytes, 0);
    expect(result.hasTrailingBytes, isFalse);
  });

  test('auto detection recognises a Chameleon sniff buffer', () {
    final bytes = Uint8List.fromList([
      ..._packFrame(<int>[0x26], isTx: false, rawBitLength: 7),
      ..._packFrame(<int>[0xDE, 0xAD, 0xBE, 0xEF], isTx: true),
    ]);

    final result = loadTrace(bytes);

    expect(result.format, TraceFormat.chameleon);
    expect(result.capture.frames, hasLength(2));
    expect(result.capture.frames.first.data, <int>[0x26]);
    expect(result.capture.frames.last.isCardToReader, isTrue);
  });

  test('trailing bytes are reported but do not change the format', () {
    final clean = buildSampleTrace(SampleTrace.emvApdu);
    final withTrailer = Uint8List.fromList(<int>[...clean, 0xFF, 0xFF, 0xFF]);

    final result = loadTrace(withTrailer);

    expect(result.format, TraceFormat.proxmark);
    expect(result.capture.frames, hasLength(18));
    expect(result.trailingBytes, 3);
  });

  test('forcing a format overrides auto detection', () {
    final bytes = buildSampleTrace(SampleTrace.mifareClassic);

    final asProxmark = loadTrace(bytes, format: TraceFormat.proxmark);
    expect(asProxmark.format, TraceFormat.proxmark);
    expect(asProxmark.capture.frames, hasLength(15));

    // The same bytes are not a valid Chameleon buffer, and saying so is correct.
    expect(
      () => loadTrace(bytes, format: TraceFormat.chameleon),
      throwsA(isA<TraceFormatException>()),
    );
  });

  test('empty input is rejected with a readable message', () {
    expect(
      () => loadTrace(Uint8List(0)),
      throwsA(isA<TraceFormatException>()),
    );
  });

  test('parseHexInput accepts common separators and prefixes', () {
    expect(parseHexInput('93 70 A1'), <int>[0x93, 0x70, 0xA1]);
    expect(parseHexInput('9370a1'), <int>[0x93, 0x70, 0xA1]);
    expect(parseHexInput('0x93, 0x70'), <int>[0x93, 0x70]);
    expect(
      parseHexInput('0000  93 70 A1  B2\n0004  C3'),
      <int>[0x00, 0x00, 0x93, 0x70, 0xA1, 0xB2, 0x00, 0x04, 0xC3],
    );
  });

  test('parseHexInput rejects empty and odd length input', () {
    expect(
      () => parseHexInput('   ,, '),
      throwsA(isA<TraceFormatException>()),
    );
    expect(
      () => parseHexInput('93 7'),
      throwsA(isA<TraceFormatException>()),
    );
  });

  test('hex dump keeps offsets, hex and ascii aligned', () {
    final dump = buildHexDumpText(Uint8List.fromList(<int>[0x41, 0x00, 0xFF]));

    expect(dump.split('\n'), hasLength(1));
    expect(dump.startsWith('0000  41 00 FF'), isTrue);
    expect(dump.endsWith('|A..|'), isTrue);
  });

  test('transcript lists every frame', () {
    final capture = buildSampleCapture(SampleTrace.mifareClassic);
    final text = buildTranscriptText(capture, sourceName: 'sample.trace');

    expect(text, contains('# source: sample.trace'));
    expect(text, contains('# frames: 15'));
    expect(text, contains('R>C'));
    expect(text, contains('REQA'));
    expect(text.split('\n').where((line) => line.startsWith('#')).length,
        greaterThan(15));
  });

  test('MIFARE demo capture produces UID, auth and a recoverable nonce group',
      () {
    final capture = buildSampleCapture(SampleTrace.mifareClassic);
    final summary = capture.summary;

    expect(summary.frameCount, 15);
    expect(summary.uid, 'a1 b2 c3 d4');
    expect(summary.ratsSeen, isFalse);
    expect(summary.halted, isTrue);
    expect(summary.authRequests.single.keyType, 'KeyA');
    expect(summary.authRequests.single.block, 0x04);

    expect(capture.nonceGroups, hasLength(1));
    final group = capture.nonceGroups.single;
    expect(group.canRecover, isTrue);
    expect(buildMfkey64Command(group),
        'mfkey64 A1B2C3D4 01020304 10111213 5FEDAAF5 05060708');
    expect(
      buildMfkey32Command(group),
      'mfkey32v2 A1B2C3D4 01020304 10111213 5FEDAAF5 05060708 '
      '30313233 C9F74DE3',
    );
  });

  test('real capture: only the complete authentication can be solved', () {
    final bytes = File('samples/real-key-attempts.trace').readAsBytesSync();
    final capture = loadTrace(bytes).capture;
    expect(capture.frames, hasLength(32));

    final block0 = capture.nonceGroups.firstWhere((group) => group.block == 0);
    final block4 = capture.nonceGroups.firstWhere((group) => group.block == 4);

    // Two attempts with different keys: nothing to recover.
    expect(recoverFromFlat(0x4A82C13F, _flatExchanges(block0)), isNull);

    // One complete authentication (with {at}): mfkey64 works.
    final result = recoverFromFlat(0x4A82C13F, _flatExchanges(block4));
    expect(result, isNotNull);
    expect(result!.algorithm, 'mfkey64');
    expect(formatKey(result.key), 'D482A43FC626');
  });
  test('MIFARE demo can be decrypted with mfkey32v2', () {
    final group = buildSampleCapture(SampleTrace.mifareClassic).nonceGroups.single;
    final flat = <int>[];
    for (final exchange in group.exchanges) {
      flat.addAll(<int>[
        exchange.nt,
        exchange.nr,
        exchange.ar,
        exchange.at ?? -1,
      ]);
    }

    final result = recoverFromFlat(int.parse(group.uid, radix: 16), flat);

    expect(result, isNotNull);
    expect(result!.algorithm, 'mfkey32v2');
    expect(formatKey(result.key), 'FFFFFFFFFFFF');
  });

  test('EMV demo capture produces AIDs, ATC, ARQC and decoded APDUs', () {
    final capture = buildSampleCapture(SampleTrace.emvApdu);
    final summary = capture.summary;
    final labels = capture.annotatedFrames.map((frame) => frame.label).toList();

    expect(summary.frameCount, 18);
    expect(summary.uid, '04 a2 b3 c4');
    expect(summary.ratsSeen, isTrue);
    expect(summary.arqcSeen, isTrue);
    expect(summary.halted, isTrue);
    expect(summary.atcLabel, 'ATC');
    expect(summary.aids, hasLength(2));
    expect(summary.aids[0], contains('PPSE'));
    expect(summary.aids[1], contains('Mastercard'));
    expect(capture.nonceGroups, isEmpty);

    expect(labels[0], 'REQA');
    expect(labels[6], 'RATS  FSDI=8 CID=0');
    expect(labels[9], contains('SELECT AID'));
    expect(labels[11], 'GPO  (Get Processing Options)');
    expect(labels[13], 'GENERATE AC  requesting ARQC');
    expect(labels[15], contains('(ATC)'));
    expect(labels[17], 'HALT');
  });
}

List<int> _packFrame(List<int> data, {required bool isTx, int? rawBitLength}) {
  final payload = Uint8List.fromList(data);
  final bitLength = rawBitLength ?? (payload.length * 9);
  final bytes = rawBitLength == null ? _packParityBytes(payload) : data;
  final header = bitLength | (isTx ? 0x8000 : 0x0000);

  return <int>[
    (header >> 8) & 0xFF,
    header & 0xFF,
    ...bytes,
  ];
}

List<int> _packParityBytes(Uint8List data) {
  final bits = <int>[];
  for (final byte in data) {
    for (int bit = 0; bit < 8; bit++) {
      bits.add((byte >> bit) & 1);
    }
    bits.add(0);
  }

  final output = <int>[];
  for (int index = 0; index < bits.length; index += 8) {
    final end = (index + 8) < bits.length ? index + 8 : bits.length;
    int value = 0;
    for (int bit = index; bit < end; bit++) {
      value |= bits[bit] << (bit - index);
    }
    output.add(value);
  }
  return output;
}

List<int> _flatExchanges(HfSniffNonceGroup group) {
  final out = <int>[];
  for (final exchange in group.exchanges) {
    out.addAll(<int>[exchange.nt, exchange.nr, exchange.ar, exchange.at ?? -1]);
  }
  return out;
}