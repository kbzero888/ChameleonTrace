import 'package:flutter/material.dart';

import 'core/settings.dart';
import 'ui/trace_page.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final settings = AppSettings();
  await settings.load();
  runApp(ChameleonTraceApp(settings: settings));
}

class ChameleonTraceApp extends StatelessWidget {
  const ChameleonTraceApp({super.key, required this.settings});

  final AppSettings settings;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: settings,
      builder: (context, _) {
        return MaterialApp(
          title: 'Chameleon Trace',
          debugShowCheckedModeBanner: false,
          themeMode: settings.themeMode,
          theme: _theme(Brightness.light),
          darkTheme: _theme(Brightness.dark),
          home: TracePage(settings: settings),
        );
      },
    );
  }
}

ThemeData _theme(Brightness brightness) {
  final scheme = ColorScheme.fromSeed(
    seedColor: const Color(0xFF23B5D3),
    brightness: brightness,
  );
  final isDark = brightness == Brightness.dark;
  final background = isDark ? const Color(0xFF0D1417) : const Color(0xFFF2F7F8);

  return ThemeData(
    useMaterial3: true,
    colorScheme: scheme,
    scaffoldBackgroundColor: background,
    appBarTheme: AppBarTheme(
      backgroundColor: background,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
    ),
    snackBarTheme: const SnackBarThemeData(
      behavior: SnackBarBehavior.floating,
    ),
  );
}
