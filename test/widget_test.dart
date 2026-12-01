import 'package:chameleon_trace/core/samples.dart';
import 'package:chameleon_trace/core/settings.dart';
import 'package:chameleon_trace/ui/trace_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('empty state offers file, paste and demo actions',
      (tester) async {
    await tester.pumpWidget(MaterialApp(home: TracePage(settings: AppSettings())));
    await tester.pumpAndSettle();

    expect(find.text('Chameleon Trace 解析器'), findsOneWidget);
    expect(find.text('打开 .trace 文件'), findsOneWidget);
    expect(find.text('粘贴十六进制'), findsOneWidget);
    expect(find.text('载入示例'), findsOneWidget);
  });

  testWidgets('a loaded capture renders summary, frames and nonces',
      (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: TracePage(
          settings: AppSettings(),
          initialBytes: buildSampleTrace(SampleTrace.mifareClassic),
          initialName: 'sample.trace',
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('摘要'), findsOneWidget);
    expect(find.textContaining('a1 b2 c3 d4'), findsWidgets);

    await tester.tap(find.text('帧'));
    await tester.pumpAndSettle();
    expect(find.textContaining('REQA'), findsWidgets);

    await tester.tap(find.text('随机数'));
    await tester.pumpAndSettle();
    expect(find.textContaining('mfkey64'), findsWidgets);

    await tester.tap(find.text('原始数据'));
    await tester.pumpAndSettle();
    expect(find.textContaining('0000'), findsWidgets);
  });
}
