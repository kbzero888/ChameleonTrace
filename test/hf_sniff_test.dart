// Ports of the upstream ChameleonUltraGUI tests for `helpers/hf_sniff.dart`,
// plus a few decoding checks. Expected values are the upstream ones, so a
// regression in the extracted core is caught immediately.

import 'dart:typed_data';

import 'package:chameleon_trace/core/hf_sniff.dart';
import 'package:flutter_test/flutter_test.dart';

HfSniffFrame _frame(
  List<int> bytes, {
  bool cardToReader = false,
  int? bitLength,
}) {
  final data = Uint8List.fromList(bytes);
  return HfSniffFrame(
    rawBitLength: bitLength ?? data.length * 9,
    bitLength: bitLength ?? data.length * 8,
    data: data,
    parityBits: Uint8List(0),
    direction: cardToReader
        ? HfSniffDirection.cardToReader
        : HfSniffDirection.readerToCard,
  );
}

List<String> _labels(List<HfSniffFrame> frames) {
  return annotateHf14aSniffFrames(frames)
      .map((annotated) => annotated.label)
      .toList();
}

void main() {
  test('parseHf14aSniffFrames strips parity bits and preserves direction', () {
    final raw = Uint8List.fromList([
      ..._packFrame(Uint8List.fromList([0x26]), isTx: false, rawBitLength: 7),
      ..._packFrame(Uint8List.fromList([0xDE, 0xAD, 0xBE, 0xEF]), isTx: true),
    ]);

    final frames = parseChameleonHfSniffFrames(raw);

    expect(frames, hasLength(2));
    expect(frames.first.rawBitLength, 7);
    expect(frames.first.bitLength, 7);
    expect(frames.first.isReaderToCard, isTrue);
    expect(frames.first.data, [0x26]);
    expect(frames.last.bitLength, 32);
    expect(frames.last.isCardToReader, isTrue);
    expect(frames.last.data, [0xDE, 0xAD, 0xBE, 0xEF]);
  });

  test('summarizeHf14aSniff extracts uid, protocol, aid, and auth requests', () {
    final raw = Uint8List.fromList([
      ..._packFrame(Uint8List.fromList([0x93, 0x70, 0x11, 0x22, 0x33, 0x44]),
          isTx: false),
      ..._packFrame(Uint8List.fromList([0xE0, 0x80]), isTx: false),
      ..._packFrame(
          Uint8List.fromList([
            0x00,
            0xA4,
            0x04,
            0x00,
            0x07,
            0xA0,
            0x00,
            0x00,
            0x00,
            0x04,
            0x10,
            0x10,
          ]),
          isTx: false),
      ..._packFrame(Uint8List.fromList([0x60, 0x04]), isTx: false),
    ]);

    final capture = HfSniffCapture.fromChameleonBytes(raw);

    expect(capture.summary.uid, '11 22 33 44');
    expect(capture.summary.ratsSeen, isTrue);
    expect(capture.summary.aids.single, contains('Mastercard'));
    expect(capture.summary.authRequests, hasLength(1));
    expect(capture.summary.authRequests.single.keyType, 'KeyA');
    expect(capture.summary.authRequests.single.block, 0x04);
  });

  test('extractHf14aSniffNonces groups paired exchanges for recovery', () {
    final raw = Uint8List.fromList([
      ..._packFrame(Uint8List.fromList([0x93, 0x70, 0x11, 0x22, 0x33, 0x44]),
          isTx: false),
      ..._packFrame(Uint8List.fromList([0x60, 0x04]), isTx: false),
      ..._packFrame(Uint8List.fromList([0x01, 0x02, 0x03, 0x04]), isTx: true),
      ..._packFrame(
          Uint8List.fromList([0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23]),
          isTx: false),
      ..._packFrame(Uint8List.fromList([0x60, 0x04]), isTx: false),
      ..._packFrame(Uint8List.fromList([0x05, 0x06, 0x07, 0x08]), isTx: true),
      ..._packFrame(
          Uint8List.fromList([0x30, 0x31, 0x32, 0x33, 0x40, 0x41, 0x42, 0x43]),
          isTx: false),
    ]);

    final capture = HfSniffCapture.fromChameleonBytes(raw);

    expect(capture.nonces, hasLength(2));
    expect(capture.nonceGroups, hasLength(1));
    expect(capture.nonceGroups.single.canRecover, isTrue);
    expect(capture.nonceGroups.single.uid, '11223344');
    expect(capture.nonceGroups.single.block, 0x04);
    expect(buildMfkey64Command(capture.nonceGroups.single),
        'mfkey64 11223344 01020304 10111213 20212223 05060708');
    expect(
        buildMfkey32Command(capture.nonceGroups.single),
        'mfkey32v2 11223344 01020304 10111213 20212223 05060708 '
        '30313233 40414243');
  });

  test('proxmark trace round-trip preserves frames, direction and short bits',
      () {
    final raw = Uint8List.fromList([
      ..._packFrame(Uint8List.fromList([0x26]), isTx: false, rawBitLength: 7),
      ..._packFrame(Uint8List.fromList([0x93, 0x70, 0x11, 0x22, 0x33, 0x44]),
          isTx: false),
      ..._packFrame(Uint8List.fromList([0x08]), isTx: true),
      ..._packFrame(
          Uint8List.fromList([0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23]),
          isTx: false),
    ]);

    final fromChameleon = HfSniffCapture.fromChameleonBytes(raw);
    final roundTripped =
        HfSniffCapture.fromProxmarkTrace(fromChameleon.rawBytes);

    expect(roundTripped.frames, hasLength(fromChameleon.frames.length));
    for (int i = 0; i < fromChameleon.frames.length; i++) {
      expect(roundTripped.frames[i].data, fromChameleon.frames[i].data);
      expect(
          roundTripped.frames[i].bitLength, fromChameleon.frames[i].bitLength);
      expect(
          roundTripped.frames[i].direction, fromChameleon.frames[i].direction);
    }
    expect(roundTripped.frames.first.isShortFrame, isTrue);
    expect(roundTripped.frames.first.bitLength, 7);
  });

  test('decodes ISO14443-A commands and responses', () {
    final labels = _labels([
      _frame([0x26], bitLength: 7),
      _frame([0x04, 0x00], cardToReader: true),
      _frame([0x93, 0x20]),
      _frame([0x04, 0xA2, 0xB3, 0xC4, 0xD1], cardToReader: true),
      _frame([0x93, 0x70, 0x04, 0xA2, 0xB3, 0xC4, 0xD1]),
      _frame([0x08], cardToReader: true),
      _frame([0x60, 0x04]),
      _frame([0xE0, 0x80]),
      _frame([0x50, 0x00]),
    ]);

    expect(labels[0], 'REQA');
    expect(labels[1], contains('ATQA'));
    expect(labels[1], contains('0x0004'));
    expect(labels[2], contains('ANTICOLL CL1'));
    expect(labels[3], contains('BCC=0xD1 (OK)'));
    expect(labels[4], 'SELECT CL1  UID=04 a2 b3 c4');
    expect(labels[5], contains('MIFARE Classic 1K'));
    expect(labels[6], contains('AUTH KeyA'));
    expect(labels[7], 'RATS  FSDI=8 CID=0');
    expect(labels[8], 'HALT');
  });

  test('decodes APDU commands, known AIDs and status words', () {
    final labels = _labels([
      _frame([0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10,
        0x10]),
      _frame([0x80, 0xA8, 0x00, 0x00, 0x05, 0x83, 0x03, 0x00, 0x00, 0x00]),
      _frame([0x80, 0xAE, 0x80, 0x00, 0x01, 0x00]),
      _frame([0x80, 0xCA, 0x9F, 0x36]),
      _frame([0x9F, 0x36, 0x02, 0x00, 0x05, 0x90, 0x00], cardToReader: true),
      _frame([0x6F, 0x09, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10,
        0x90, 0x00], cardToReader: true),
      _frame([0x00, 0x05, 0x90, 0x00], cardToReader: true),
    ]);

    expect(labels[0], contains('SELECT AID'));
    expect(labels[0], contains('(Mastercard)'));
    expect(labels[1], 'GPO  (Get Processing Options)');
    expect(labels[2], 'GENERATE AC  requesting ARQC');
    expect(labels[3], contains('GET DATA'));
    expect(labels[3], contains('(ATC)'));
    expect(labels[4], 'SW 90 00  OK');
    expect(labels[5], 'SW 90 00  OK');
    // Upstream quirk kept on purpose: a response whose first byte is a CLA
    // (0x00/0x80/0x90/0xA0) is decoded as a command.
    expect(labels[6], 'APDU  CLA=00 INS=05 P1=90 P2=00');
  });

  test('a single nonce exchange keeps the placeholder mfkey64 command', () {
    final raw = Uint8List.fromList([
      ..._packFrame(Uint8List.fromList([0x93, 0x70, 0x11, 0x22, 0x33, 0x44]),
          isTx: false),
      ..._packFrame(Uint8List.fromList([0x60, 0x04]), isTx: false),
      ..._packFrame(Uint8List.fromList([0x01, 0x02, 0x03, 0x04]), isTx: true),
      ..._packFrame(
          Uint8List.fromList([0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23]),
          isTx: false),
    ]);

    final capture = HfSniffCapture.fromChameleonBytes(raw);
    final group = capture.nonceGroups.single;

    expect(group.canRecover, isFalse);
    expect(buildMfkey64Command(group),
        'mfkey64 11223344 01020304 10111213 20212223 <nt2>');
    expect(buildMfkey32Command(group), '');
  });
}

List<int> _packFrame(Uint8List data, {required bool isTx, int? rawBitLength}) {
  final bitLength = rawBitLength ?? (data.length * 9);
  final bytes = rawBitLength == null ? _packParityBytes(data) : data;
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
