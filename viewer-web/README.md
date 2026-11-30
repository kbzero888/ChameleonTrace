# 单文件网页版（源码）

最终的成品是工作区根目录的 **`chameleon-trace-viewer.html`**：一个自包含 HTML，双击即可用，不联网、不依赖任何外部文件。

这个目录只放它的源码和构建脚本。

## 目录

| 文件 | 作用 |
| --- | --- |
| `src/hfsniff.js` | 解析内核，与 `../../lib/core/hf_sniff.dart` 一一对应 |
| `src/trace.js` | 格式识别、示例抓包、十六进制/文本工具 |
| `src/app.js` | 界面逻辑（标签页、搜索、复制、导出、拖放、粘贴） |
| `src/style.css` | 样式 |
| `src/index.html` | 页面骨架 |
| `tools/build.js` | 把上面 5 个文件内联成一个 HTML |
| `tools/make-samples.js` | 重新生成 `../../samples/` 里的示例文件 |
| `test/run.js` | 18 项 Node 测试（与 Dart 测试用同一组期望值） |

## 常用命令

```powershell
cd ChameleonTrace

# 跑测试（只需要 Node.js）
node viewer-web/test/run.js

# 重新打包单文件（输出到 ..\chameleon-trace-viewer.html）
node viewer-web/tools/build.js

# 重新生成示例抓包
node viewer-web/tools/make-samples.js
```

改完 `src/` 里的东西**一定要重新跑一次 `build.js`**，否则根目录的 HTML 还是旧的。

## 调试技巧

直接用浏览器打开 `src/index.html` 也能跑（用的是外链的 js/css），改完刷新即可，不用每次打包。
打包后的文件额外支持 `?demo=mifare&tab=frames` 这类直达链接。

## 为什么是两份实现

Flutter 和浏览器没法共用代码，而两份实现又必须给出**完全相同**的解码结果，所以：

- `lib/core/hf_sniff.dart` 是从上游**原样复制**的（可信基准）；
- `viewer-web/src/hfsniff.js` 是对它的逐函数移植；
- 两边测试断言同一批字符串（`mfkey64 ...`、`SELECT CL1  UID=04 a2 b3 c4`、`SW 90 00  OK` 等）。

改解析逻辑时，两份都要改，并且两边的测试都要通过。
