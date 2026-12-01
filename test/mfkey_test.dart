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
