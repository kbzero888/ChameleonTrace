/*
 * Chameleon Trace — MIFARE Classic (Crypto-1) key recovery.
 *
 * Port of the reference implementation used by the Proxmark3 project:
 *    common/crapto1/crapto1.c, common/crapto1/crypto1.c  (GPL-3.0,
 *    Copyright (C) 2008-2014 bla <blapost@gmail.com>,
 *    Copyright (C) Proxmark3 contributors)
 *
 * Only the "mfkey32v2" attack is implemented: it needs two authentication
 * exchanges with the same card/key but different tag nonces, which is exactly
 * what an HF 14A sniff capture provides:
 *
 *   uid, nt0, {nr0}, {ar0}, nt1, {nr1}, {ar1}  ->  48 bit key
 *
 * Algorithm notes (same steps as tools/mfkey/mfkey32v2.c):
 *   1. ar_n = prng_successor(nt_n, 64)  (the plaintext tag response)
 *   2. ks2_n = {ar_n} ^ ar_n            (32 bits of keystream)
 *   3. lfsr_recovery32(ks2_0, 0)        (all LFSR states matching auth #0)
 *      for each state: roll back {nr0}, uid^nt0 -> candidate key
 *      verify by re-running auth #1 and comparing its keystream
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option)
 * any later version.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  root.Mfkey = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var LF_POLY_ODD = 0x29ce5c;
  var LF_POLY_EVEN = 0x870804;

  // Tables are 2^21 entries in the reference implementation; keep the same
  // capacity (plus a little slack) so the search cannot overrun.
  var TABLE_SIZE = (1 << 21) + 1024;

  function bit(x, n) {
    return (x >>> n) & 1;
  }

  // crapto1's BEBIT: bit n with the two middle bits of the index flipped.
  function bebit(x, n) {
    return (x >>> (n ^ 24)) & 1;
  }

  /** 1 when the number of set bits is odd (crapto1 calls it evenparity32). */
  function parity32(x) {
    x = x >>> 0;
    x ^= x >>> 16;
    x ^= x >>> 8;
    x ^= x >>> 4;
    x &= 0xf;
    return (0x6996 >>> x) & 1;
  }

  /** Crypto-1 filter function (20 input bits -> 1 keystream bit). */
  function filter(x) {
    var f = (0xf22c0 >>> (x & 0xf)) & 16;
    f |= (0x6c9c0 >>> ((x >>> 4) & 0xf)) & 8;
    f |= (0x3c8b0 >>> ((x >>> 8) & 0xf)) & 4;
    f |= (0x1e458 >>> ((x >>> 12) & 0xf)) & 2;
    f |= (0x0d938 >>> ((x >>> 16) & 0xf)) & 1;
    return (0xec57e80a >>> f) & 1;
  }

  function swapEndian(x) {
    x = ((x >>> 8) & 0x00ff00ff) | ((x & 0x00ff00ff) << 8);
    x = (x >>> 16) | (x << 16);
    return x >>> 0;
  }

  /** Tag nonce generator: advance the 32 bit PRNG n steps. */
  function prngSuccessor(x, n) {
    x = swapEndian(x >>> 0);
    while (n-- > 0) {
      x =
        ((x >>> 1) |
          (((x >>> 16) ^ (x >>> 18) ^ (x >>> 19) ^ (x >>> 21)) << 31)) >>>
        0;
    }
    return swapEndian(x);
  }

  function crypto1Init(key) {
    // key: BigInt (48 bit)
    var odd = 0;
    var even = 0;
    for (var i = 47; i > 0; i -= 2) {
      var a = Number((key >> BigInt((i - 1) ^ 7)) & 1n);
      var b = Number((key >> BigInt(i ^ 7)) & 1n);
      odd = ((odd << 1) | a) >>> 0;
      even = ((even << 1) | b) >>> 0;
    }
    return { odd: odd, even: even };
  }

  function crypto1GetLfsr(s) {
    var lfsr = 0n;
    for (var i = 23; i >= 0; --i) {
      lfsr = (lfsr << 1n) | BigInt(bit(s.odd, i ^ 3));
      lfsr = (lfsr << 1n) | BigInt(bit(s.even, i ^ 3));
    }
    return lfsr;
  }

  function crypto1Bit(s, inBit, isEncrypted) {
    var ret = filter(s.odd);
    var feedin = ret & (isEncrypted ? 1 : 0);
    feedin ^= inBit ? 1 : 0;
    feedin ^= LF_POLY_ODD & s.odd;
    feedin ^= LF_POLY_EVEN & s.even;
    s.even = (((s.even << 1) | parity32(feedin)) >>> 0);
    var t = s.odd;
    s.odd = s.even;
    s.even = t;
    return ret;
  }

  function crypto1Word(s, input, isEncrypted) {
    var ret = 0;
    input = input >>> 0;
    for (var i = 0; i < 32; i++) {
      ret |= crypto1Bit(s, bebit(input, i), isEncrypted) << (24 ^ i);
    }
    return ret >>> 0;
  }

  function lfsrRollbackBit(s, inBit, fb) {
    s.odd &= 0xffffff;

    var t = s.odd;
    s.odd = s.even;
    s.even = t;

    var out = s.even & 1;
    out ^= LF_POLY_EVEN & (s.even >>>= 1);
    out ^= LF_POLY_ODD & s.odd;
    out ^= inBit ? 1 : 0;
    var ret = filter(s.odd);
    out ^= ret & (fb ? 1 : 0);

    s.even = (s.even | (parity32(out) << 23)) >>> 0;
    return ret;
  }

  function lfsrRollbackWord(s, input, fb) {
    var ret = 0;
    input = input >>> 0;
    for (var i = 31; i >= 0; i--) {
      ret |= lfsrRollbackBit(s, bebit(input, i), fb) << (24 ^ i);
    }
    return ret >>> 0;
  }

  // ------------------------------------------------------------- recovery --

  function updateContribution(t, index, m1, m2) {
    var v = t[index];
    var p = v >>> 25;
    p = ((p << 1) | parity32(v & m1)) >>> 0;
    p = ((p << 1) | parity32(v & m2)) >>> 0;
    t[index] = ((p << 24) | (v & 0xffffff)) >>> 0;
  }

  /**
   * Extends a table of candidate LFSR states by one keystream bit.
   * Direct port of the pointer based `extend_table` (with contribution) or
   * `extend_table_simple` (without) from crapto1.
   *
   * `t[head..tail]` are the live entries. Returns the new last index.
   *
   * The range starts at `head` (the reference walks pointers from `e_head`),
   * and insertions may write past `tail`. Callers must therefore process
   * bucket ranges from the highest index down, exactly like the C version
   * walks its buckets backwards.
   */
  function extendTable(t, head, tail, keystreamBit, m1, m2, inWord, contribution) {
    var inShifted = contribution ? (inWord << 24) >>> 0 : 0;
    var e = tail;
    var i = head;

    t[head] = (t[head] << 1) >>> 0;

    while (i <= e) {
      var cur = t[i];
      var f0 = filter(cur);
      var f1 = filter(cur | 1);

      if (f0 ^ f1) {
        t[i] = (cur | (f0 ^ keystreamBit)) >>> 0;
        if (contribution) {
          updateContribution(t, i, m1, m2);
          t[i] = (t[i] ^ inShifted) >>> 0;
        }
        i += 1;
      } else if (f0 === keystreamBit) {
        e += 1;
        t[e] = t[i + 1];
        t[i + 1] = (cur | 1) >>> 0;
        if (contribution) {
          updateContribution(t, i, m1, m2);
          t[i] = (t[i] ^ inShifted) >>> 0;
        }
        i += 1;
        if (contribution) {
          updateContribution(t, i, m1, m2);
          t[i] = (t[i] ^ inShifted) >>> 0;
        }
        i += 1;
      } else {
        if (e >= head) {
          t[i] = t[e];
        }
        e -= 1;
        // stay on the same index: the moved element is processed next
      }

      if (i <= e) {
        t[i] = (t[i] << 1) >>> 0;
      }
    }

    return e;
  }

  /** Stable counting sort of `arr[head..tail]` by the top byte of each entry. */
  function sortByTopByte(arr, head, tail, scratch) {

    var counts = new Uint32Array(256);
    var offsets = new Uint32Array(256);
    var i;
    var n = tail - head + 1;

    for (i = head; i <= tail; i++) {
      counts[arr[i] >>> 24]++;
    }
    var acc = 0;
    for (i = 0; i < 256; i++) {
      offsets[i] = acc;
      acc += counts[i];
    }
    for (i = head; i <= tail; i++) {
      scratch[offsets[arr[i] >>> 24]++] = arr[i];
    }
    arr.set(scratch.subarray(0, n), head);
  }

  /**
   * Pairs the even and odd candidate ranges that share the same contribution
   * byte. Equivalent to crapto1's `bucket_sort_intersect` (both sides are
   * grouped by the top byte and matching groups are recursed into).
   */
  function pairByTopByte(even, eHead, eTail, odd, oHead, oTail, scratch) {
    sortByTopByte(even, eHead, eTail, scratch);
    sortByTopByte(odd, oHead, oTail, scratch);

    var pairs = [];
    var i = eHead;
    var j = oHead;

    while (i <= eTail && j <= oTail) {
      var be = even[i] >>> 24;
      var bo = odd[j] >>> 24;
      if (be < bo) {
        while (i <= eTail && even[i] >>> 24 === be) i++;
        continue;
      }
      if (bo < be) {
        while (j <= oTail && odd[j] >>> 24 === bo) j++;
        continue;
      }
      var i0 = i;
      var j0 = j;
      while (i <= eTail && even[i] >>> 24 === be) i++;
      while (j <= oTail && odd[j] >>> 24 === bo) j++;
      pairs.push([i0, i - 1, j0, j - 1]);
    }

    return pairs;
  }

  function recover(odd, oHead, oTail, oks, even, eHead, eTail, eks, rem, inWord, scratch, out) {
    if (rem === -1) {
      for (var e = eHead; e <= eTail; e++) {
        var ev = ((even[e] << 1) ^
          parity32(even[e] & LF_POLY_EVEN) ^
          ((inWord & 4) !== 0 ? 1 : 0)) >>> 0;
        for (var o = oHead; o <= oTail; o++) {
          var ov = odd[o];
          out.push((ev ^ parity32(ov & LF_POLY_ODD)) >>> 0, ov >>> 0);
        }
      }
      return;
    }

    var r = rem;
    for (var i = 0; i < 4; i++) {
      var before = r;
      r -= 1;
      if (before === 0) {
        break;
      }

      oks >>>= 1;
      eks >>>= 1;
      inWord >>>= 2;

      oTail = extendTable(
        odd,
        oHead,
        oTail,
        oks & 1,
        ((LF_POLY_EVEN << 1) | 1) >>> 0,
        (LF_POLY_ODD << 1) >>> 0,
        0,
        true
      );
      if (oTail < oHead) {
        return;
      }

      eTail = extendTable(
        even,
        eHead,
        eTail,
        eks & 1,
        LF_POLY_ODD,
        ((LF_POLY_EVEN << 1) | 1) >>> 0,
        inWord & 3,
        true
      );
      if (eTail < eHead) {
        return;
      }
    }

    var pairs = pairByTopByte(even, eHead, eTail, odd, oHead, oTail, scratch);
    // Backwards like the reference: extending a bucket writes past its tail,
    // so higher buckets must already be finished.
    for (var p = pairs.length - 1; p >= 0; p--) {
      var pair = pairs[p];
      // recurse with the odd range as "o" and the even range as "e"
      recover(odd, pair[2], pair[3], oks, even, pair[0], pair[1], eks, r, inWord, scratch, out);
    }
  }

  /**
   * All LFSR states that produce the given 32 bit keystream after feeding
   * `inWord`. Returns a flat array [odd0, even0, odd1, even1, ...].
   */
  function lfsrRecovery32(ks2, inWord) {
    var odd = new Uint32Array(TABLE_SIZE);
    var even = new Uint32Array(TABLE_SIZE);
    var oks = 0;
    var eks = 0;
    var i;

    for (i = 31; i >= 0; i -= 2) {
      oks = ((oks << 1) | bebit(ks2, i)) >>> 0;
    }
    for (i = 30; i >= 0; i -= 2) {
      eks = ((eks << 1) | bebit(ks2, i)) >>> 0;
    }

    // All 21 bit values whose filter output matches the two rightmost
    // keystream bits. The reference walks 2^20..0 inclusive.
    var oTail = -1;
    var eTail = -1;
    var rightOdd = oks & 1;
    var rightEven = eks & 1;
    for (i = 1 << 20; i >= 0; --i) {
      var f = filter(i);
      if (f === rightOdd) {
        odd[++oTail] = i;
      }
      if (f === rightEven) {
        even[++eTail] = i;
      }
    }

    // Eight more keystream bits (no contribution yet).
    for (i = 0; i < 4; i++) {
      oks >>>= 1;
      eks >>>= 1;
      oTail = extendTable(odd, 0, oTail, oks & 1, 0, 0, 0, false);
      eTail = extendTable(even, 0, eTail, eks & 1, 0, 0, 0, false);
      if (oTail < 0 || eTail < 0) {
        return [];
      }
    }

    var swapped = ((inWord >>> 16) & 0xff) | ((inWord << 16) >>> 0) | (inWord & 0xff00);
    swapped = swapped >>> 0;

    var out = [];
    var scratch = new Uint32Array(TABLE_SIZE);
    recover(odd, 0, oTail, oks, even, 0, eTail, eks, 11, (swapped << 1) >>> 0, scratch, out);
    return out;
  }

  // ---------------------------------------------------------------- attack --

  function toHex32(value) {
    return (value >>> 0).toString(16).padStart(8, '0').toUpperCase();
  }

  /**
   * mfkey32v2: recover the 48 bit key from two authentications.
   * Returns a BigInt key or null.
   */
  function recoverKey(uid, nt0, nr0Enc, ar0Enc, nt1, nr1Enc, ar1Enc) {
    uid = uid >>> 0;
    nt0 = nt0 >>> 0;
    nr0Enc = nr0Enc >>> 0;
    ar0Enc = ar0Enc >>> 0;
    nt1 = nt1 >>> 0;
    nr1Enc = nr1Enc >>> 0;
    ar1Enc = ar1Enc >>> 0;

    if (nt0 === nt1) {
      // The attack needs two different tag challenges.
      return null;
    }

    var ar0 = prngSuccessor(nt0, 64);
    var ar1 = prngSuccessor(nt1, 64);
    var ks2_0 = (ar0Enc ^ ar0) >>> 0;
    var ks2_1 = (ar1Enc ^ ar1) >>> 0;

    var states = lfsrRecovery32(ks2_0, 0);

    for (var i = 0; i < states.length; i += 2) {
      var s = { odd: states[i], even: states[i + 1] };

      lfsrRollbackWord(s, 0, 0);
      lfsrRollbackWord(s, nr0Enc, 1);
      lfsrRollbackWord(s, (uid ^ nt0) >>> 0, 0);

      var key = crypto1GetLfsr(s);

      crypto1Word(s, (uid ^ nt1) >>> 0, 0);
      crypto1Word(s, nr1Enc, 1);
      if (ks2_1 === crypto1Word(s, 0, 0)) {
        return key;
      }
    }

    return null;
  }

  /**
   * Re-runs one authentication forward to check a recovered key.
   * Returns the keystream that encrypts the tag response (ks2).
   */
  function keystreamFor(key, uid, nt, nrEnc) {
    var s = crypto1Init(key);
    crypto1Word(s, ((uid >>> 0) ^ (nt >>> 0)) >>> 0, 0);
    crypto1Word(s, nrEnc >>> 0, 1);
    return crypto1Word(s, 0, 0);
  }

  function formatKey(key) {
    return key.toString(16).padStart(12, '0').toUpperCase();
  }

  return {
    recoverKey: recoverKey,
    keystreamFor: keystreamFor,
    formatKey: formatKey,
    prngSuccessor: prngSuccessor,
    crypto1Init: crypto1Init,
    crypto1Word: crypto1Word,
    crypto1GetLfsr: crypto1GetLfsr,
    lfsrRecovery32: lfsrRecovery32,
    filter: filter,
    parity32: parity32,
    toHex32: toHex32,
  };
});
