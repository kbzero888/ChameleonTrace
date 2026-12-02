import 'package:chameleon_trace/core/mfkey.dart';
import 'package:flutter_test/flutter_test.dart';

/// Vectors from proxmark3's tools/mfc/card_reader/mfkey_examples.md and the
/// mfkey32v2 usage examples. The recovered keys are checked by re-running both
/// authentications forward, so they do not rely on a hard coded expectation
/// alone.
void main() {
  test('prng_successor matches the reference vector', () {
    expect(prngSuccessor(0xCE844261, 64), 0x76D4468D);
  });

  test('keystream of a known key matches the reference', () {
    // Documented mfkey64 example: key 091E639CB715, uid 14579f69,
    // nt CE844261, {ar} 0525C84F, plaintext ar 76D4468D -> ks2 73F18EC2.
    expect(keystreamFor(0x091E639CB715, 0x14579F69, 0xCE844261, 0xF8049CCB),
        0x73F18EC2);
  });

  test('mfkey32v2 recovers the first documented vector', () {
    final key = recoverKey(
      uid: 0x12345678,
      nt0: 0x1AD8DF2B,
      nr0Enc: 0x1D316024,
      ar0Enc: 0x620EF048,
      nt1: 0x30D6CB07,
      nr1Enc: 0xC52077E2,
      ar1Enc: 0x837AC61A,
    );

    expect(key, isNotNull);
    final recovered = key!;
    expect(formatKey(recovered), 'A0A1A2A3A4A5');
    expect(_tagResponse(recovered, 0x12345678, 0x1AD8DF2B, 0x1D316024),
        0x620EF048);
    expect(_tagResponse(recovered, 0x12345678, 0x30D6CB07, 0xC52077E2),
        0x837AC61A);
  });

  test('mfkey32v2 recovers the second documented vector', () {
    final key = recoverKey(
      uid: 0x52B0F519,
      nt0: 0x5417D1F8,
      nr0Enc: 0x4D545EA7,
      ar0Enc: 0xE15AC8C2,
      nt1: 0xA1BA88C6,
      nr1Enc: 0xDAC1A7F4,
      ar1Enc: 0x5AE5C37F,
    );

    expect(key, isNotNull);
    expect(formatKey(key!), 'FFFFFFFFFFFF');
  });

  test('mfkey64 recovers the documented key from one authentication', () {
    final key = recoverKey64(
      uid: 0x14579F69,
      nt: 0xCE844261,
      nrEnc: 0xF8049CCB,
      arEnc: 0x0525C84F,
      atEnc: 0x9431CC40,
    );

    expect(key, isNotNull);
    expect(formatKey(key!), '091E639CB715');
  });

  test('mfkey32 recovers a documented key from one nonce', () {
    final key = recoverKey32(
      uid: 0x57DA41DA,
      nt: 0x01200145,
      nr0Enc: 0x7B70C62C,
      ar0Enc: 0x909121F2,
      nr1Enc: 0xF9206A8B,
      ar1Enc: 0x908B8981,
    );

    expect(key, isNotNull);
    expect(formatKey(key!), 'FFFFFFFFFFFF');
  });

  test('recoverFromFlat reports which attack succeeded', () {
    final v2 = recoverFromFlat(0x12345678, <int>[
      0x1AD8DF2B, 0x1D316024, 0x620EF048, -1, //
      0x30D6CB07, 0xC52077E2, 0x837AC61A, -1,
    ]);
    expect(v2, isNotNull);
    expect(v2!.algorithm, 'mfkey32v2');
    expect(formatKey(v2.key), 'A0A1A2A3A4A5');

    final m32 = recoverFromFlat(0x57DA41DA, <int>[
      0x01200145, 0x7B70C62C, 0x909121F2, -1, //
      0x01200145, 0xF9206A8B, 0x908B8981, -1,
    ]);
    expect(m32, isNotNull);
    expect(m32!.algorithm, 'mfkey32');

    final m64 = recoverFromFlat(0x14579F69, <int>[
      0xCE844261, 0xF8049CCB, 0x0525C84F, 0x9431CC40,
    ]);
    expect(m64, isNotNull);
    expect(m64!.algorithm, 'mfkey64');
    expect(formatKey(m64.key), '091E639CB715');
  });
  test('a synthetic capture round trips any key', () {
    const key = 0xA0B1C2D3E4F5;
    const uid = 0xDEADBEEF;

    final first = _syntheticAuth(key, uid, 0x11111111, 0x22222222);
    final second = _syntheticAuth(key, uid, 0x33333333, 0x44444444);

    final recovered = recoverKey(
      uid: uid,
      nt0: first.nt,
      nr0Enc: first.nrEnc,
      ar0Enc: first.arEnc,
      nt1: second.nt,
      nr1Enc: second.nrEnc,
      ar1Enc: second.arEnc,
    );

    expect(recovered, key);
  });

  test('built-in self test passes on the host platform', () {
    final lines = runSelfTest();
    final failures =
        lines.where((line) => line.startsWith('FAIL')).toList(growable: false);
    expect(failures, isEmpty, reason: lines.join('\n'));
  });
  test('an incomplete keystream never yields the zero-state key', () {
    // ChameleonUltraGUI's native mfkey64 returns E54F543817DB for this input
    // (lfsr_recovery64 finds no candidate, so the key is derived from the
    // all-zero state). We verify, so we must return null.
    expect(
      recoverKey64(
        uid: 0x4A82C13F,
        nt: 0x69DECD7C,
        nrEnc: 0xE9148437,
        arEnc: 0xDCCBA8D0,
        atEnc: 0x8107AD8E,
      ),
      isNull,
    );
  });
  test('identical tag nonces are rejected instead of looping', () {
    expect(
      recoverKey(
        uid: 1,
        nt0: 0x11223344,
        nr0Enc: 1,
        ar0Enc: 1,
        nt1: 0x11223344,
        nr1Enc: 2,
        ar1Enc: 2,
      ),
      isNull,
    );
  });
}

int _tagResponse(int key, int uid, int nt, int nrEnc) {
  final ks = keystreamFor(key, uid, nt, nrEnc);
  return (ks ^ prngSuccessor(nt, 64)) & 0xFFFFFFFF;
}

class _Auth {
  const _Auth(this.nt, this.nrEnc, this.arEnc);

  final int nt;
  final int nrEnc;
  final int arEnc;
}

_Auth _syntheticAuth(int key, int uid, int nt, int nrEnc) {
  final ks = keystreamFor(key, uid, nt, nrEnc);
  return _Auth(nt, nrEnc, (ks ^ prngSuccessor(nt, 64)) & 0xFFFFFFFF);
}
