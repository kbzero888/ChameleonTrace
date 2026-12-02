import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../core/hf_sniff.dart';
import '../core/mfkey.dart';
import '../core/samples.dart';
import '../core/settings.dart';
import '../core/trace_format.dart';
import 'widgets.dart';

/// Direction filter for the frame transcript.
enum FrameFilter { all, reader, card }

class TracePage extends StatefulWidget {
  const TracePage({
    super.key,
    required this.settings,
    this.initialBytes,
    this.initialName,
  });

  /// Theme and keep-screen-awake preferences (owned by the app root).
  final AppSettings settings;

  /// Optional capture to open right away (used by tests and for file
  /// association style launches).
  final Uint8List? initialBytes;
  final String? initialName;

  @override
  State<TracePage> createState() => _TracePageState();
}

class _TracePageState extends State<TracePage>
    with SingleTickerProviderStateMixin {
  static const int _rawPreviewBytes = 8192;

  late final TabController _tabs;
  final TextEditingController _searchController = TextEditingController();

  HfSniffCapture? _capture;
  TraceLoadResult? _result;
  Uint8List? _sourceBytes;
  String _sourceName = '';
  TraceFormat _format = TraceFormat.auto;
  FrameFilter _filter = FrameFilter.all;
  String _query = '';
  String? _error;
  bool _busy = false;

  /// Key recovery results, keyed by `HfSniffNonceGroup.id`.
  final Map<String, _KeyState> _keyStates = <String, _KeyState>{};

  @override
  void initState() {
    super.initState();
    _tabs = TabController(length: 4, vsync: this);
    final bytes = widget.initialBytes;
    if (bytes != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _applyBytes(bytes, widget.initialName ?? '启动时载入');
        }
      });
    }
  }

  @override
  void dispose() {
    _tabs.dispose();
    _searchController.dispose();
    super.dispose();
  }

  // ---------------------------------------------------------------- loading --

  void _applyBytes(Uint8List bytes, String name) {
    try {
      final result = loadTrace(bytes, format: _format);
      setState(() {
        _sourceBytes = bytes;
        _sourceName = name;
        _result = result;
        _capture = result.capture;
        _error = null;
        _query = '';
        _filter = FrameFilter.all;
        _searchController.clear();
      });
      if (_tabs.index != 0) {
        _tabs.index = 0;
      }
    } on TraceFormatException catch (error) {
      setState(() => _error = error.message);
    } catch (error) {
      setState(() => _error = '解析失败：$error');
    }
  }

  void _changeFormat(TraceFormat format) {
    if (format == _format) {
      return;
    }
    setState(() => _format = format);
    final bytes = _sourceBytes;
    if (bytes != null) {
      _applyBytes(bytes, _sourceName);
    }
  }

  Future<void> _openFile() async {
    if (_busy) {
      return;
    }
    setState(() => _busy = true);
    try {
      final XFile? file = await openFile();
      if (file == null) {
        return;
      }
      final bytes = await file.readAsBytes();
      if (!mounted) {
        return;
      }
      _applyBytes(bytes, file.name.isEmpty ? '未命名文件' : file.name);
    } catch (error) {
      if (!mounted) {
        return;
      }
      setState(() => _error = '打开文件失败：$error');
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _pasteHex() async {
    final controller = TextEditingController();
    try {
      final text = await showDialog<String>(
        context: context,
        builder: (dialogContext) {
          return AlertDialog(
            title: const Text('粘贴十六进制'),
            content: SizedBox(
              width: 620,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('支持空格、逗号、换行分隔，可带 0x 前缀。'),
                  const SizedBox(height: 12),
                  TextField(
                    controller: controller,
                    minLines: 8,
                    maxLines: 14,
                    autofocus: true,
                    style: kMonoSmallStyle,
                    decoration: const InputDecoration(
                      border: OutlineInputBorder(),
                      hintText: '93 70 A1 B2 C3 D4 04 ...',
                    ),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(),
                child: const Text('取消'),
              ),
              FilledButton(
                onPressed: () =>
                    Navigator.of(dialogContext).pop(controller.text),
                child: const Text('解析'),
              ),
            ],
          );
        },
      );
      if (!mounted || text == null || text.trim().isEmpty) {
        return;
      }
      _applyBytes(parseHexInput(text), '粘贴的十六进制');
    } on TraceFormatException catch (error) {
      if (mounted) {
        setState(() => _error = error.message);
      }
    } finally {
      controller.dispose();
    }
  }

  void _loadSample(SampleTrace sample) {
    _applyBytes(buildSampleTrace(sample), '示例：${sample.title}');
  }

  Future<void> _exportTrace() async {
    final capture = _capture;
    if (capture == null) {
      return;
    }

    if (!(Platform.isWindows || Platform.isLinux || Platform.isMacOS)) {
      await _copyText(
        buildTranscriptText(capture, sourceName: _sourceName),
        '已复制文本报告，可粘贴到聊天或笔记里保存',
      );
      return;
    }

    final suggested =
        'chameleon-trace-${DateTime.now().toIso8601String().replaceAll(':', '-')}.trace';
    try {
      final FileSaveLocation? location =
          await getSaveLocation(suggestedName: suggested);
      if (location == null) {
        return;
      }
      await XFile.fromData(
        capture.rawBytes,
        name: suggested,
        mimeType: 'application/octet-stream',
      ).saveTo(location.path);
      if (!mounted) {
        return;
      }
      _toast('已保存到 ${location.path}');
    } catch (error) {
      if (!mounted) {
        return;
      }
      _toast('保存失败：$error');
    }
  }

  Future<void> _copyText(String text, String message) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (!mounted) {
      return;
    }
    _toast(message);
  }

  void _toast(String message) {
    final messenger = ScaffoldMessenger.maybeOf(context);
    if (messenger == null) {
      return;
    }
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(SnackBar(content: Text(message)));
  }

  // ------------------------------------------------------------------ build --

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final capture = _capture;

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.keyO, control: true): () =>
            _openFile(),
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            titleSpacing: 16,
            title: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                const Text(
                  'Chameleon Trace',
                  style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
                ),
                if (capture != null)
                  Text(
                    '${_result?.format.label ?? ''} · ${capture.frames.length} 帧',
                    style: theme.textTheme.labelSmall,
                  ),
              ],
            ),
            actions: [
              IconButton(
                tooltip: '打开文件 (Ctrl+O)',
                onPressed: _busy ? null : _openFile,
                icon: const Icon(Icons.folder_open_outlined),
              ),
              IconButton(
                tooltip: _themeTooltip(),
                onPressed: widget.settings.cycleTheme,
                icon: Icon(_themeIcon()),
              ),
              IconButton(
                tooltip: widget.settings.keepAwake ? '屏幕常亮：已开启' : '屏幕常亮：已关闭',
                onPressed: _toggleKeepAwake,
                icon: Icon(
                  widget.settings.keepAwake
                      ? Icons.flash_on
                      : Icons.flash_off,
                  color: widget.settings.keepAwake
                      ? Theme.of(context).colorScheme.primary
                      : null,
                ),
              ),
              PopupMenuButton<TraceFormat>(
                tooltip: '输入格式',
                icon: const Icon(Icons.tune),
                onSelected: _changeFormat,
                itemBuilder: (context) => [
                  for (final format in TraceFormat.values)
                    CheckedPopupMenuItem<TraceFormat>(
                      value: format,
                      checked: _format == format,
                      child: Text(format.label),
                    ),
                ],
              ),
              const SizedBox(width: 4),
            ],
          ),
          body: SafeArea(
            child: Column(
              children: [
                if (_error != null) _buildBanner(_error!, isError: true),
                Expanded(
                  child: capture == null
                      ? _buildEmpty()
                      : _buildLoaded(capture),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildBanner(String message, {required bool isError}) {
    final scheme = Theme.of(context).colorScheme;
    final background =
        isError ? scheme.errorContainer : scheme.secondaryContainer;
    final foreground =
        isError ? scheme.onErrorContainer : scheme.onSecondaryContainer;

    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
      child: Material(
        color: background,
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, 8, 6, 8),
          child: Row(
            children: [
              Icon(
                isError ? Icons.error_outline : Icons.info_outline,
                size: 18,
                color: foreground,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(message, style: TextStyle(color: foreground)),
              ),
              IconButton(
                tooltip: '关闭',
                onPressed: () => setState(() => _error = null),
                icon: const Icon(Icons.close, size: 16),
                visualDensity: VisualDensity.compact,
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildEmpty() {
    return EmptyState(
      onOpen: _openFile,
      onPaste: _pasteHex,
      onSample: _loadSample,
    );
  }

  Widget _buildLoaded(HfSniffCapture capture) {
    return Column(
      children: [
        _buildSourceBar(capture),
        Align(
          alignment: Alignment.centerLeft,
          child: TabBar(
            controller: _tabs,
            isScrollable: true,
            tabAlignment: TabAlignment.start,
            tabs: const [
              Tab(text: '摘要'),
              Tab(text: '帧'),
              Tab(text: '随机数'),
              Tab(text: '原始数据'),
            ],
          ),
        ),
        Expanded(
          child: TabBarView(
            controller: _tabs,
            children: [
              _buildSummaryTab(capture),
              _buildFramesTab(capture),
              _buildNoncesTab(capture),
              _buildRawTab(capture),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildSourceBar(HfSniffCapture capture) {
    final result = _result;
    final scheme = Theme.of(context).colorScheme;

    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
      child: Row(
        children: [
          _chip(Icons.insert_drive_file_outlined, _sourceName),
          _chip(Icons.memory, result?.format.label ?? ''),
          _chip(Icons.view_list_outlined, '${capture.frames.length} 帧'),
          if (result != null && result.hasTrailingBytes)
            _chip(
              Icons.warning_amber_rounded,
              '尾部 ${result.trailingBytes} 字节未使用',
              color: scheme.tertiary,
            ),
        ],
      ),
    );
  }

  Widget _chip(IconData icon, String label, {Color? color}) {
    final scheme = Theme.of(context).colorScheme;
    final tone = color ?? scheme.onSurfaceVariant;
    return Padding(
      padding: const EdgeInsets.only(right: 8),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        decoration: BoxDecoration(
          color: tone.withValues(alpha: 0.10),
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: tone.withValues(alpha: 0.22)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 14, color: tone),
            const SizedBox(width: 6),
            Text(label, style: TextStyle(fontSize: 12, color: tone)),
          ],
        ),
      ),
    );
  }

  // ---------------------------------------------------------------- summary --

  Widget _buildSummaryTab(HfSniffCapture capture) {
    final theme = Theme.of(context);
    final summary = capture.summary;
    final amount = _amountText(summary);
    final result = _result;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 24),
      children: [
        Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            StatCard(
              title: '帧数',
              value: '${summary.frameCount}',
              subtitle:
                  '读卡器 ${summary.readerFrameCount} / 卡 ${summary.cardFrameCount}',
            ),
            StatCard(
              title: 'UID',
              value: summary.uid ?? '未识别',
              subtitle: summary.uid == null ? '抓包里没有 SELECT 响应' : 'ISO14443-A UID',
            ),
            StatCard(
              title: '协议',
              value: summary.ratsSeen ? 'ISO14443-4' : 'ISO14443-A',
              subtitle: summary.ratsSeen ? '检测到 RATS' : '未检测到 RATS',
            ),
          ],
        ),
        const SizedBox(height: 16),
        Panel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('抓包摘要', style: theme.textTheme.titleMedium),
              const SizedBox(height: 12),
              InfoRow('读卡器 → 卡', '${summary.readerFrameCount} 帧'),
              InfoRow('卡 → 读卡器', '${summary.cardFrameCount} 帧'),
              InfoRow('UID', summary.uid ?? '未识别', mono: true),
              InfoRow(
                '协议',
                summary.ratsSeen ? 'ISO14443-4（RATS 之后走 APDU）' : 'ISO14443-A',
              ),
              InfoRow('认证请求', _authText(summary)),
              if (summary.aids.isNotEmpty)
                InfoRow('应用 (AID)', summary.aids.join('\n'), mono: true),
              if (summary.atcLabel != null)
                InfoRow('ATC 标签', summary.atcLabel!, mono: true),
              if (amount != null) InfoRow('金额', amount),
              if (summary.arqcSeen) InfoRow('AC 类型', 'ARQC（联机授权）'),
              if (summary.tcSeen) InfoRow('AC 类型', 'TC（脱机批准）'),
              if (summary.halted) InfoRow('结束状态', 'HALT / DESELECT'),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Panel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('文件信息', style: theme.textTheme.titleMedium),
              const SizedBox(height: 12),
              InfoRow('来源', _sourceName.isEmpty ? '未知' : _sourceName),
              InfoRow('格式', result?.format.label ?? '未知'),
              InfoRow('原始字节', '${capture.rawBytes.length} 字节'),
              InfoRow('解析帧数', '${capture.frames.length}'),
              InfoRow(
                '未使用字节',
                result == null || !result.hasTrailingBytes
                    ? '0'
                    : '${result.trailingBytes}（文件尾部多余数据）',
              ),
            ],
          ),
        ),
      ],
    );
  }

  String _authText(HfSniffSummary summary) {
    if (summary.authRequests.isEmpty) {
      return '无';
    }
    final parts = <String>[];
    for (final request in summary.authRequests) {
      parts.add(
        request.block >= 0
            ? '${request.keyType} · block ${request.block}'
            : request.keyType,
      );
    }
    return parts.join('\n');
  }

  String? _amountText(HfSniffSummary summary) {
    final minor = summary.amountMinorUnits;
    if (minor == null) {
      return null;
    }
    final fraction = (minor % 100).toString().padLeft(2, '0');
    return '${minor ~/ 100}.$fraction';
  }

  // ----------------------------------------------------------------- frames --

  List<MapEntry<int, HfSniffAnnotatedFrame>> _visibleFrames(
    HfSniffCapture capture,
  ) {
    final frames = capture.annotatedFrames;
    final query = _query.trim().toLowerCase();
    final entries = <MapEntry<int, HfSniffAnnotatedFrame>>[];

    for (int i = 0; i < frames.length; i++) {
      final annotated = frames[i];
      final frame = annotated.frame;
      if (_filter == FrameFilter.reader && !frame.isReaderToCard) {
        continue;
      }
      if (_filter == FrameFilter.card && !frame.isCardToReader) {
        continue;
      }
      if (query.isNotEmpty) {
        final haystack =
            '${formatHexBytes(frame.data)} ${annotated.label}'.toLowerCase();
        if (!haystack.contains(query)) {
          continue;
        }
      }
      entries.add(MapEntry<int, HfSniffAnnotatedFrame>(i, annotated));
    }

    return entries;
  }

  Widget _buildFramesTab(HfSniffCapture capture) {
    final entries = _visibleFrames(capture);

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
          child: _buildFilterRow(),
        ),
        Expanded(
          child: entries.isEmpty
              ? const Center(child: Text('没有匹配的帧'))
              : ListView.builder(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
                  itemCount: entries.length,
                  itemBuilder: (context, index) {
                    final entry = entries[index];
                    return FrameBubble(
                      index: entry.key,
                      annotated: entry.value,
                      onCopy: () => _copyText(
                        formatHexBytes(entry.value.frame.data),
                        '已复制 #${entry.key + 1} 的十六进制',
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  Widget _buildFilterRow() {
    final search = TextField(
      controller: _searchController,
      onChanged: (value) => setState(() => _query = value),
      decoration: const InputDecoration(
        isDense: true,
        border: OutlineInputBorder(),
        prefixIcon: Icon(Icons.search, size: 18),
        hintText: '搜索十六进制或协议名，例如 AUTH / 9F36',
      ),
    );

    final chips = Wrap(
      spacing: 8,
      children: [
        ChoiceChip(
          label: const Text('全部'),
          selected: _filter == FrameFilter.all,
          onSelected: (_) => setState(() => _filter = FrameFilter.all),
        ),
        ChoiceChip(
          label: const Text('读卡器 → 卡'),
          selected: _filter == FrameFilter.reader,
          onSelected: (_) => setState(() => _filter = FrameFilter.reader),
        ),
        ChoiceChip(
          label: const Text('卡 → 读卡器'),
          selected: _filter == FrameFilter.card,
          onSelected: (_) => setState(() => _filter = FrameFilter.card),
        ),
      ],
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 640) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [search, const SizedBox(height: 8), chips],
          );
        }
        return Row(
          children: [
            Expanded(child: search),
            const SizedBox(width: 12),
            chips,
          ],
        );
      },
    );
  }

  // ----------------------------------------------------------------- nonces --

  Widget _buildNoncesTab(HfSniffCapture capture) {
    final theme = Theme.of(context);
    final groups = capture.nonceGroups;

    if (groups.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(
            '抓包里没有 MIFARE Classic 认证交换。\n'
            '需要 0x60/0x61 → 4 字节 NT → 8 字节 NR||AR 这样的三步流程。',
            textAlign: TextAlign.center,
            style: theme.textTheme.bodyMedium,
          ),
        ),
      );
    }

    final recoverable = groups
        .where((group) =>
            group.canRecover ||
            group.exchanges.any((exchange) => exchange.at != null))
        .toList();
    final allCommands = StringBuffer();
    for (final group in groups) {
      allCommands.writeln('# UID ${group.uid} · block ${group.block} · Key${group.keyType}');
      allCommands.writeln(buildMfkey64Command(group));
      if (group.canRecover) {
        allCommands.writeln(buildMfkey32Command(group));
      }
      allCommands.writeln();
    }

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                '共 ${groups.length} 组随机数，其中 ${recoverable.length} 组可以离线解密钥'
                '（需要 2 次认证，或一次带 {at} 的完整认证）。',
                style: theme.textTheme.bodySmall,
              ),
            ),
            TextButton.icon(
              onPressed: () => _copyText(allCommands.toString(), '已复制全部 mfkey 命令'),
              icon: const Icon(Icons.copy_all, size: 18),
              label: const Text('复制全部命令'),
            ),
          ],
        ),
        const SizedBox(height: 4),
        for (final group in groups) ...[
          _buildNonceGroup(group),
          const SizedBox(height: 12),
        ],
      ],
    );
  }

  Widget _buildNonceGroup(HfSniffNonceGroup group) {
    final theme = Theme.of(context);
    final mfkey64 = buildMfkey64Command(group);
    final mfkey32 = group.canRecover ? buildMfkey32Command(group) : '';

    return Panel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.key_outlined, size: 18, color: theme.colorScheme.primary),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'UID ${group.uid} · block ${group.block} · Key${group.keyType}',
                  style: theme.textTheme.titleSmall,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          for (int i = 0; i < group.exchanges.length; i++)
            Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: MonoBlock(
                _exchangeLine(i, group.exchanges[i]),
                small: true,
              ),
            ),
          const SizedBox(height: 8),
          if (!group.canRecover)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                '只有 1 组随机数，还不能解出密钥；再抓一次同样的认证即可凑齐 2 组。',
                style: theme.textTheme.bodySmall,
              ),
            ),
          _commandRow('mfkey64', mfkey64),
          if (mfkey32.isNotEmpty) _commandRow('mfkey32v2', mfkey32),
          const Divider(height: 20),
          _buildKeySection(group),
        ],
      ),
    );
  }

  /// One line per authentication exchange, including `{at}` when captured.
  String _exchangeLine(int index, HfSniffNonceExchange exchange) {
    final at = exchange.atHex;
    return '#${index + 1}  NT=${exchange.ntHex}  '
        'NR=${exchange.nrHex}  AR=${exchange.arHex}'
        '${at == null ? '' : '  AT=$at'}';
  }

  /// "解出密钥": runs the recovery attacks locally and shows the key.
  Widget _buildKeySection(HfSniffNonceGroup group) {
    final theme = Theme.of(context);
    final state = _keyStates[group.id];

    final hasTagResponse =
        group.exchanges.any((exchange) => exchange.at != null);

    if (!group.canRecover && !hasTagResponse) {
      return Text(
        '需要同一把钥匙的两次认证（两组不同 NT），或一次带 {at} 应答的完整认证，才能解出密钥。',
        style: theme.textTheme.bodySmall,
      );
    }

    if (state == null) {
      return Wrap(
        spacing: 12,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          FilledButton.icon(
            onPressed: () => _recoverKey(group),
            icon: const Icon(Icons.lock_open, size: 18),
            label: const Text('解出密钥'),
          ),
          Text('在本机计算，约 1–3 秒', style: theme.textTheme.bodySmall),
        ],
      );
    }

    if (state.loading) {
      return Row(
        children: [
          const SizedBox(
            width: 16,
            height: 16,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
          const SizedBox(width: 10),
          Text('正在计算…', style: theme.textTheme.bodyMedium),
        ],
      );
    }

    if (state.key != null) {
      final key = formatKey(state.key!);
      final algorithm = state.algorithm;
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Text('密钥', style: theme.textTheme.labelLarge),
              const SizedBox(width: 10),
              SelectableText(
                key,
                style: kMonoStyle.copyWith(
                  fontSize: 18,
                  fontWeight: FontWeight.w700,
                  color: theme.colorScheme.primary,
                ),
              ),
              IconButton(
                tooltip: '复制密钥',
                onPressed: () => _copyText(key, '已复制密钥 $key'),
                icon: const Icon(Icons.copy, size: 16),
                visualDensity: VisualDensity.compact,
              ),
            ],
          ),
          Text(
            algorithm == null
                ? '已用抓包数据反算校验'
                : '使用 $algorithm 解出，并已用抓包数据反算校验',
            style: theme.textTheme.bodySmall,
          ),
        ],
      );
    }

    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(Icons.error_outline, size: 18, color: theme.colorScheme.error),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            state.error ?? '没能解出密钥。',
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.error,
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _recoverKey(HfSniffNonceGroup group) async {
    final uid = int.tryParse(group.uid, radix: 16);
    if (uid == null) {
      setState(
        () => _keyStates[group.id] =
            const _KeyState(error: 'UID 无法解析，不能计算。'),
      );
      return;
    }

    final flat = <int>[];
    for (final exchange in group.exchanges) {
      flat.addAll(<int>[
        exchange.nt,
        exchange.nr,
        exchange.ar,
        exchange.at ?? -1,
      ]);
    }

    setState(() => _keyStates[group.id] = const _KeyState(loading: true));

    MfkeyResult? result;
    String? failure;
    try {
      // Run off the UI thread: the search takes a moment.
      result = await _runOffThread(() => recoverFromFlat(uid, flat));
    } catch (error) {
      failure = error.toString();
    }

    if (!mounted) {
      return;
    }
    setState(() {
      if (result != null) {
        _keyStates[group.id] =
            _KeyState(key: result!.key, algorithm: result!.algorithm);
        return;
      }
      final where = 'block ${group.block} · Key${group.keyType}';
      _keyStates[group.id] = _KeyState(
        error: failure != null
            ? '$where 计算失败：$failure'
            : '$where：没能解出密钥。这组认证可能不是同一把钥匙'
                '（例如其中一次是错误密钥的尝试），或抓包缺少 {at}。',
      );
    });
  }

  /// Runs [work] on a helper isolate, falling back to the UI isolate when the
  /// platform does not allow spawning one.
  Future<T> _runOffThread<T>(T Function() work) async {
    try {
      return await Isolate.run(work);
    } catch (_) {
      return work();
    }
  }

  /// Runs the built-in known-answer tests and shows the result.
  Future<void> _showSelfTest() async {
    List<String> lines;
    try {
      lines = await _runOffThread(runSelfTest);
    } catch (error) {
      lines = <String>['FAIL  自检本身抛异常：$error'];
    }

    if (!mounted) {
      return;
    }
    final passed = lines.every((line) => line.startsWith('PASS'));
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(passed ? '自检通过' : '自检发现问题'),
        content: SizedBox(
          width: 620,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              for (final line in lines)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: SelectableText(
                    line,
                    style: kMonoSmallStyle.copyWith(
                      color: line.startsWith('PASS')
                          ? Theme.of(dialogContext).colorScheme.primary
                          : Theme.of(dialogContext).colorScheme.error,
                    ),
                  ),
                ),
              const SizedBox(height: 6),
              Text(
                '这些是 Proxmark3 官方示例里的已知向量。'
                '如果某项是 FAIL，说明解密钥的实现有问题，请把这几行发出来。',
                style: Theme.of(dialogContext).textTheme.bodySmall,
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: const Text('关闭'),
          ),
        ],
      ),
    );
  }

  Future<void> _toggleKeepAwake() async {
    final next = !widget.settings.keepAwake;
    await widget.settings.setKeepAwake(next);
    if (!mounted) {
      return;
    }
    _toast(next ? '已开启屏幕常亮' : '已关闭屏幕常亮');
  }

  Widget _commandRow(String label, String command) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: SizedBox(
              width: 82,
              child: Text(label, style: theme.textTheme.labelMedium),
            ),
          ),
          Expanded(child: MonoBlock(command, small: true)),
          IconButton(
            tooltip: '复制命令',
            onPressed: () => _copyText(command, '已复制 $label 命令'),
            icon: const Icon(Icons.copy, size: 16),
            visualDensity: VisualDensity.compact,
          ),
        ],
      ),
    );
  }

  // -------------------------------------------------------------------- raw --

  Widget _buildRawTab(HfSniffCapture capture) {
    final theme = Theme.of(context);
    final total = capture.rawBytes.length;
    final shown = total > _rawPreviewBytes ? _rawPreviewBytes : total;
    final dump = buildHexDumpText(capture.rawBytes, maxBytes: _rawPreviewBytes);

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                total > shown
                    ? '显示前 $shown / 共 $total 字节。导出的 .trace 与这里看到的完全一致。'
                    : '共 $total 字节，完整显示。',
                style: theme.textTheme.bodySmall,
              ),
            ),
            TextButton.icon(
              onPressed: () => _copyText(
                buildHexDumpText(capture.rawBytes, maxBytes: total),
                '已复制全部十六进制',
              ),
              icon: const Icon(Icons.copy_all, size: 18),
              label: const Text('复制全部'),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Panel(
          padding: const EdgeInsets.all(12),
          child: MonoBlock(dump, small: true),
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 12,
          runSpacing: 8,
          children: [
            OutlinedButton.icon(
              onPressed: _exportTrace,
              icon: const Icon(Icons.ios_share, size: 18),
              label: const Text('导出 .trace'),
            ),
            OutlinedButton.icon(
              onPressed: _showSelfTest,
              icon: const Icon(Icons.verified_outlined, size: 18),
              label: const Text('密钥算法自检'),
            ),
          ],
        ),
      ],
    );
  }

  IconData _themeIcon() => switch (widget.settings.themeMode) {
        ThemeMode.light => Icons.light_mode_outlined,
        ThemeMode.dark => Icons.dark_mode_outlined,
        ThemeMode.system => Icons.brightness_auto_outlined,
      };

  String _themeTooltip() => switch (widget.settings.themeMode) {
        ThemeMode.light => '主题：浅色（点击切换）',
        ThemeMode.dark => '主题：深色（点击切换）',
        ThemeMode.system => '主题：跟随系统（点击切换）',
      };
}

/// Result of one key-recovery attempt for a nonce group.
class _KeyState {
  const _KeyState({this.loading = false, this.key, this.algorithm, this.error});

  final bool loading;
  final int? key;
  final String? algorithm;
  final String? error;
}