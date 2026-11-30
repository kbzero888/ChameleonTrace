import 'package:flutter/material.dart';

import '../core/hf_sniff.dart';
import '../core/samples.dart';
import '../core/trace_format.dart';

/// Monospace styles for hex / commands. `RobotoMono` is bundled with the app.
const TextStyle kMonoStyle = TextStyle(
  fontFamily: 'RobotoMono',
  fontSize: 13,
  height: 1.5,
);

const TextStyle kMonoSmallStyle = TextStyle(
  fontFamily: 'RobotoMono',
  fontSize: 12,
  height: 1.5,
);

/// Rounded, slightly translucent surface used by every panel in the app.
class Panel extends StatelessWidget {
  const Panel({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
  });

  final Widget child;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return DecoratedBox(
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest.withValues(alpha: 0.35),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: scheme.outlineVariant.withValues(alpha: 0.5)),
      ),
      child: Padding(padding: padding, child: child),
    );
  }
}

/// One of the three headline numbers on the summary tab.
class StatCard extends StatelessWidget {
  const StatCard({
    super.key,
    required this.title,
    required this.value,
    required this.subtitle,
  });

  final String title;
  final String value;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SizedBox(
      width: 230,
      child: Panel(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: theme.textTheme.labelMedium),
            const SizedBox(height: 8),
            Text(
              value,
              style: theme.textTheme.headlineSmall?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 6),
            Text(subtitle, style: theme.textTheme.bodySmall),
          ],
        ),
      ),
    );
  }
}

/// `label: value` row used by the summary panel.
class InfoRow extends StatelessWidget {
  const InfoRow(this.label, this.value, {super.key, this.mono = false});

  final String label;
  final String value;
  final bool mono;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 132,
            child: Text(label, style: theme.textTheme.bodySmall),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: mono ? kMonoStyle : theme.textTheme.bodyMedium,
            ),
          ),
        ],
      ),
    );
  }
}

/// Chat style bubble for a single frame.
class FrameBubble extends StatelessWidget {
  const FrameBubble({
    super.key,
    required this.index,
    required this.annotated,
    required this.onCopy,
  });

  final int index;
  final HfSniffAnnotatedFrame annotated;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final frame = annotated.frame;
    final isReader = frame.isReaderToCard;
    final accent = isReader ? scheme.primary : scheme.tertiary;
    final surface = isReader ? scheme.primaryContainer : scheme.tertiaryContainer;
    final align = isReader ? CrossAxisAlignment.start : CrossAxisAlignment.end;
    final textAlign = isReader ? TextAlign.left : TextAlign.right;

    return Align(
      alignment: isReader ? Alignment.centerLeft : Alignment.centerRight,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 780),
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: Material(
            color: surface.withValues(alpha: 0.26),
            clipBehavior: Clip.antiAlias,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(14),
              side: BorderSide(color: accent.withValues(alpha: 0.32)),
            ),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 6, 6, 10),
              child: Column(
                crossAxisAlignment: align,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        '#${index + 1}',
                        style: theme.textTheme.labelLarge?.copyWith(
                          color: accent,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Text(
                        isReader ? '读卡器 → 卡' : '卡 → 读卡器',
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: accent,
                        ),
                      ),
                      const SizedBox(width: 8),
                      _BitChip(bits: frame.bitLength, color: accent),
                      IconButton(
                        onPressed: onCopy,
                        icon: const Icon(Icons.copy_rounded, size: 15),
                        tooltip: '复制这一帧的十六进制',
                        visualDensity: VisualDensity.compact,
                        padding: EdgeInsets.zero,
                        constraints: const BoxConstraints(
                          minWidth: 30,
                          minHeight: 30,
                        ),
                      ),
                    ],
                  ),
                  SelectableText(
                    formatHexBytes(frame.data),
                    textAlign: textAlign,
                    style: kMonoStyle.copyWith(
                      fontSize: 14,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    annotated.label,
                    textAlign: textAlign,
                    style: theme.textTheme.bodySmall,
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _BitChip extends StatelessWidget {
  const _BitChip({required this.bits, required this.color});

  final int bits;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 1),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(999),
      ),
      child: Text(
        '$bits bit',
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: color,
              fontWeight: FontWeight.w600,
            ),
      ),
    );
  }
}

/// Copyable monospace block (commands, dumps).
class MonoBlock extends StatelessWidget {
  const MonoBlock(this.text, {super.key, this.small = false});

  final String text;
  final bool small;

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: SelectableText(
        text,
        style: small ? kMonoSmallStyle : kMonoStyle,
      ),
    );
  }
}

/// First screen: pick a file, paste hex, or load a demo.
class EmptyState extends StatelessWidget {
  const EmptyState({
    super.key,
    required this.onOpen,
    required this.onPaste,
    required this.onSample,
  });

  final VoidCallback onOpen;
  final VoidCallback onPaste;
  final void Function(SampleTrace sample) onSample;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(24),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 760),
          child: Column(
            children: [
              const SizedBox(height: 24),
              Container(
                width: 84,
                height: 84,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: scheme.primaryContainer.withValues(alpha: 0.5),
                ),
                child: Icon(Icons.radar_rounded, size: 42, color: scheme.primary),
              ),
              const SizedBox(height: 20),
              Text(
                'Chameleon Trace 解析器',
                style: theme.textTheme.headlineSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 8),
              Text(
                '离线解析 HF 14A（ISO14443-A）抓包：摘要、逐帧协议解码、随机数与 mfkey 命令、原始十六进制。',
                style: theme.textTheme.bodyMedium,
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 24),
              Wrap(
                spacing: 12,
                runSpacing: 12,
                alignment: WrapAlignment.center,
                children: [
                  FilledButton.icon(
                    onPressed: onOpen,
                    icon: const Icon(Icons.folder_open),
                    label: const Text('打开 .trace 文件'),
                  ),
                  OutlinedButton.icon(
                    onPressed: onPaste,
                    icon: const Icon(Icons.content_paste),
                    label: const Text('粘贴十六进制'),
                  ),
                  _SampleMenuButton(onSample: onSample),
                ],
              ),
              const SizedBox(height: 28),
              Panel(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('支持的文件', style: theme.textTheme.titleSmall),
                    const SizedBox(height: 10),
                    const _Bullet('Proxmark3 .trace 文件（ChameleonUltraGUI 保存的也是这个格式）'),
                    const _Bullet('Chameleon Ultra 固件直接返回的原始 sniff 数据'),
                    const _Bullet('粘贴的十六进制（例如从串口日志里复制的数据）'),
                    const SizedBox(height: 6),
                    Text(
                      '原工程：ChameleonUltraGUI（GPL-3.0），本应用只保留 trace 解析相关代码，不需要连接任何设备。',
                      style: theme.textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
            ],
          ),
        ),
      ),
    );
  }
}

class _SampleMenuButton extends StatelessWidget {
  const _SampleMenuButton({required this.onSample});

  final void Function(SampleTrace sample) onSample;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return PopupMenuButton<SampleTrace>(
      tooltip: '载入内置示例',
      onSelected: onSample,
      itemBuilder: (context) => [
        for (final sample in SampleTrace.values)
          PopupMenuItem<SampleTrace>(
            value: sample,
            height: 64,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(sample.title),
                const SizedBox(height: 2),
                Text(sample.description, style: theme.textTheme.bodySmall),
              ],
            ),
          ),
      ],
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: theme.colorScheme.outline),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.science_outlined, size: 18),
            const SizedBox(width: 8),
            Text(
              '载入示例',
              style: theme.textTheme.labelLarge?.copyWith(
                color: theme.colorScheme.primary,
              ),
            ),
            const SizedBox(width: 4),
            const Icon(Icons.arrow_drop_down, size: 18),
          ],
        ),
      ),
    );
  }
}

class _Bullet extends StatelessWidget {
  const _Bullet(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Icon(
              Icons.circle,
              size: 6,
              color: theme.colorScheme.primary,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(child: Text(text, style: theme.textTheme.bodyMedium)),
        ],
      ),
    );
  }
}
