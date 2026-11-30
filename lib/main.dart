import 'package:flutter/material.dart';

import 'ui/trace_page.dart';

void main() {
  runApp(const ChameleonTraceApp());
}

class ChameleonTraceApp extends StatelessWidget {
  const ChameleonTraceApp({super.key});

  @override
  Widget build(BuildContext context) {
    final scheme = ColorScheme.fromSeed(
      seedColor: const Color(0xFF23B5D3),
      brightness: Brightness.dark,
    );

    return MaterialApp(
      title: 'Chameleon Trace',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: scheme,
        scaffoldBackgroundColor: const Color(0xFF0D1417),
        appBarTheme: const AppBarTheme(
          backgroundColor: Color(0xFF0D1417),
          surfaceTintColor: Colors.transparent,
          elevation: 0,
        ),
        snackBarTheme: const SnackBarThemeData(
          behavior: SnackBarBehavior.floating,
        ),
      ),
      home: const TracePage(),
    );
  }
}
