// Chameleon Trace — container format detection and small text helpers.
//
// `hf_sniff.dart` knows how to decode two containers:
//   * Proxmark3 `.trace` files (what the GUI saves and what Proxmark users share)
//   * the raw buffer the Chameleon Ultra firmware returns for HF14A sniffing
// This file decides which one a byte blob is, reports leftovers, and provides
// the text formatting the UI needs.

import 'dart:typed_data';

import 'hf_sniff.dart';

/// How the bytes should be interpreted.
enum TraceFormat {
  auto('自动识别', 'auto'),
  proxmark('Proxmark3 .trace', 'proxmark'),
  chameleon('Chameleon 原始抓包', 'chameleon');

  const TraceFormat(this.label, this.id);

  final String label;
  final String id;

  static TraceFormat byId(String id) {
    for (final value in TraceFormat.values) {
      if (value.id == id) {
        return value;
      }
    }
    return TraceFormat.auto;
  }
}

/// Thrown when a blob cannot be parsed as either container.
class TraceFormatException implements Exception {
  const TraceFormatException(this.message);

  final String message;

  @override
  String toString() => message;
}

/// A parsed capture plus the details the UI wants to show about the parse.
class TraceLoadResult {
  const TraceLoadResult({
    required this.capture,
    required this.format,
    required this.trailingBytes,
  });

  final HfSniffCapture capture;

  /// The concrete format that was used (never [TraceFormat.auto]).
  final TraceFormat format;

  /// Bytes at the end of the blob that did not belong to any frame.
  final int trailingBytes;

  bool get hasTrailingBytes => trailingBytes > 0;
}

class _WalkResult {
  const _WalkResult(this.frames, this.consumed, this.emptyRecords);

  final int frames;
  final int consumed;

  /// Proxmark3 records never store a zero byte payload, so one is a strong sign
  /// that the blob is not a trace at all.
  final int emptyRecords;
}

/// Walks the Proxmark3 record structure without decoding payloads.
_WalkResult _walkProxmark(Uint8List bytes) {
  int offset = 0;
  int frames = 0;
  int emptyRecords = 0;

  while (offset + 8 <= bytes.length) {
    final header = ByteData.sublistView(bytes, offset, offset + 8);
    final dataLenField = header.getUint16(6, Endian.little);
    final dataLen = dataLenField & 0x7FFF;
    final parityLen = dataLen == 0 ? 1 : ((dataLen - 1) ~/ 8 + 1);
    final recordLength = 8 + dataLen + parityLen;
    if (offset + recordLength > bytes.length) {
      break;
    }
    if (dataLen == 0) {
      emptyRecords++;
    }
    offset += recordLength;
    frames++;
  }

  return _WalkResult(frames, offset, emptyRecords);
}

/// Walks the Chameleon sniff buffer structure without decoding payloads.
_WalkResult _walkChameleon(Uint8List bytes) {
  int offset = 0;
  int frames = 0;

  while (offset + 2 <= bytes.length) {
    final header = (bytes[offset] << 8) | bytes[offset + 1];
    final rawBitLength = header & 0x7FFF;
    if (rawBitLength == 0) {
      break;
    }
    final rawByteLength = (rawBitLength + 7) ~/ 8;
    if (offset + 2 + rawByteLength > bytes.length) {
      break;
    }
    offset += 2 + rawByteLength;
    frames++;
  }

  return _WalkResult(frames, offset, 0);
}

/// True when [bytes] is a clean Proxmark3 trace (every byte belongs to a frame).
bool isPlausibleProxmarkTrace(Uint8List bytes) {
  final walk = _walkProxmark(bytes);
  return walk.frames > 0 &&
      walk.emptyRecords == 0 &&
      walk.consumed == bytes.length;
}

/// Auto detection: a Proxmark3 structure that explains the blob wins.
///
/// Full coverage is the normal case. Traces with a few trailing bytes are still
/// recognised, but only with at least three well formed records covering 90% of
/// the data: that keeps short Chameleon buffers from being misread, because
/// their 2 byte header makes the walk read a bogus (usually zero) length.
bool _preferProxmark(Uint8List bytes) {
  final walk = _walkProxmark(bytes);
  if (walk.frames == 0 || walk.emptyRecords > 0) {
    return false;
  }
  if (walk.consumed == bytes.length) {
    return true;
  }
  return walk.frames >= 3 && walk.consumed * 10 >= bytes.length * 9;
}

/// Parses [bytes] and reports which container was used.
///
/// [format] defaults to [TraceFormat.auto]: a clean Proxmark3 structure wins,
/// otherwise the Chameleon buffer layout is tried (the Chameleon layout can not
/// consume arbitrary data cleanly, so a mistaken match is very unlikely).
TraceLoadResult loadTrace(Uint8List bytes,
    {TraceFormat format = TraceFormat.auto}) {
  if (bytes.isEmpty) {
    throw const TraceFormatException('文件是空的，没有可解析的字节。');
  }

  if (format == TraceFormat.auto) {
    if (_preferProxmark(bytes)) {
      return _loadProxmark(bytes);
    }
    final chameleon = HfSniffCapture.fromChameleonBytes(bytes);
    if (chameleon.frames.isNotEmpty) {
      final trailing = bytes.length - _walkChameleon(bytes).consumed;
      return TraceLoadResult(
        capture: chameleon,
        format: TraceFormat.chameleon,
        trailingBytes: trailing < 0 ? 0 : trailing,
      );
    }
    // Neither layout produced frames; parsing as Proxmark gives the clearer
    // error message because that is the documented interchange format.
    return _loadProxmark(bytes);
  }

  if (format == TraceFormat.proxmark) {
    return _loadProxmark(bytes);
  }
  return _loadChameleon(bytes);
}

TraceLoadResult _loadProxmark(Uint8List bytes) {
  final capture = HfSniffCapture.fromProxmarkTrace(bytes);
  if (capture.frames.isEmpty) {
    throw const TraceFormatException(
      '没有解析出任何帧。请确认这是 Proxmark3 的 .trace 文件，'
      '或在“格式”菜单里选择正确格式。',
    );
  }
  final consumed = _walkProxmark(bytes).consumed;
  return TraceLoadResult(
    capture: capture,
    format: TraceFormat.proxmark,
    trailingBytes: bytes.length - consumed,
  );
}

TraceLoadResult _loadChameleon(Uint8List bytes) {
  final capture = HfSniffCapture.fromChameleonBytes(bytes);
  if (capture.frames.isEmpty) {
    throw const TraceFormatException(
      '没有解析出任何帧。Chameleon 原始抓包应以 2 字节头开始，'
      '头部低 15 位是含校验位的比特长度。',
    );
  }
  final consumed = _walkChameleon(bytes).consumed;
  return TraceLoadResult(
    capture: capture,
    format: TraceFormat.chameleon,
    trailingBytes: bytes.length - consumed,
  );
}

/// Accepts pasted hex such as `26 04 00`, `260400`, `0x26,0x04` or a full dump.
Uint8List parseHexInput(String input) {
  final withoutPrefixes = input.replaceAll(RegExp('0[xX]'), '');
  final digits = withoutPrefixes.replaceAll(RegExp('[^0-9a-fA-F]'), '');
  if (digits.isEmpty) {
    throw const TraceFormatException('没有找到十六进制数据。');
  }
  if (digits.length.isOdd) {
    throw const TraceFormatException('十六进制字符个数是奇数，无法按字节对齐。');
  }

  final bytes = Uint8List(digits.length ~/ 2);
  for (int i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(digits.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return bytes;
}

/// Space separated uppercase hex, e.g. `93 70 A1 B2`.
String formatHexBytes(Uint8List data) {
  final parts = <String>[];
  for (final byte in data) {
    parts.add(byte.toRadixString(16).padLeft(2, '0').toUpperCase());
  }
  return parts.join(' ');
}

/// Classic offset / hex / ASCII dump, one row per 16 bytes.
String buildHexDumpText(Uint8List data, {int maxBytes = 65536}) {
  final limit = data.length < maxBytes ? data.length : maxBytes;
  final lines = <String>[];

  for (int offset = 0; offset < limit; offset += 16) {
    final end = offset + 16 <= limit ? offset + 16 : limit;
    final chunk = data.sublist(offset, end);
    final hex = formatHexBytes(chunk).padRight(47);
    final ascii = chunk
        .map((byte) => byte >= 0x20 && byte < 0x7F
            ? String.fromCharCode(byte)
            : '.')
        .join();
    lines.add('${offset.toRadixString(16).padLeft(4, '0')}  $hex  |$ascii|');
  }

  return lines.join('\n');
}

/// Human readable transcript, one line per frame, for copying into a report.
String buildTranscriptText(HfSniffCapture capture, {String? sourceName}) {
  final buffer = StringBuffer();
  final summary = capture.summary;

  buffer.writeln('# Chameleon Trace');
  if (sourceName != null && sourceName.isNotEmpty) {
    buffer.writeln('# source: $sourceName');
  }
  buffer.writeln('# frames: ${summary.frameCount} '
      '(reader->card ${summary.readerFrameCount}, card->reader ${summary.cardFrameCount})');
  buffer.writeln('# uid: ${summary.uid ?? 'unknown'}');
  buffer.writeln('# protocol: ${summary.ratsSeen ? 'ISO14443-4' : 'ISO14443-A'}');
  if (summary.aids.isNotEmpty) {
    buffer.writeln('# aids: ${summary.aids.join(', ')}');
  }
  buffer.writeln();

  final frames = capture.annotatedFrames;
  for (int i = 0; i < frames.length; i++) {
    final annotated = frames[i];
    final frame = annotated.frame;
    final route = frame.isReaderToCard ? 'R>C' : 'C>R';
    buffer.writeln('#${(i + 1).toString().padLeft(3)} $route '
        '${frame.bitLength.toString().padLeft(3)}b  '
        '${formatHexBytes(frame.data)}  ${annotated.label}');
  }

  return buffer.toString();
}
