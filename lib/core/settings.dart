import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:wakelock_plus/wakelock_plus.dart';

/// User preferences that survive restarts: theme mode and screen-awake.
///
/// The values are written through `shared_preferences` (DataStore on Android,
/// the registry-backed store on Windows) and read once during startup.
class AppSettings extends ChangeNotifier {
  static const String _themeKey = 'chameleon_trace.theme';
  static const String _awakeKey = 'chameleon_trace.keep_awake';

  ThemeMode _themeMode = ThemeMode.dark;
  bool _keepAwake = false;

  ThemeMode get themeMode => _themeMode;

  bool get keepAwake => _keepAwake;

  bool get isDark => _themeMode == ThemeMode.dark;

  /// Loads the saved values and re-applies the wake lock. Safe to call before
  /// `runApp`; any storage failure just keeps the defaults.
  Future<void> load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final theme = prefs.getString(_themeKey);
      if (theme == 'light') {
        _themeMode = ThemeMode.light;
      } else if (theme == 'dark') {
        _themeMode = ThemeMode.dark;
      }
      _keepAwake = prefs.getBool(_awakeKey) ?? false;
    } catch (_) {
      // No storage available (e.g. a test host): keep the defaults.
    }
    await _applyWakeLock();
    notifyListeners();
  }

  Future<void> toggleTheme() async {
    _themeMode = isDark ? ThemeMode.light : ThemeMode.dark;
    notifyListeners();
    await _persist(_themeKey, isDark ? 'dark' : 'light');
  }

  Future<void> setKeepAwake(bool value) async {
    _keepAwake = value;
    notifyListeners();
    await _applyWakeLock();
    await _persistBool(_awakeKey, value);
  }

  Future<void> _applyWakeLock() async {
    try {
      if (_keepAwake) {
        await WakelockPlus.enable();
      } else {
        await WakelockPlus.disable();
      }
    } catch (_) {
      // Unsupported platform or permission problem: the switch stays usable.
    }
  }

  Future<void> _persist(String key, String value) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(key, value);
    } catch (_) {
      // Ignore: the session keeps working with the in-memory value.
    }
  }

  Future<void> _persistBool(String key, bool value) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setBool(key, value);
    } catch (_) {
      // Ignore.
    }
  }
}
