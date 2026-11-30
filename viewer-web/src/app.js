/*
 * Chameleon Trace — web viewer UI.
 *
 * Plain DOM, no build step and no network access: everything runs from the
 * single HTML file produced by `viewer-web/tools/build.js`.
 */
(function () {
  'use strict';

  var HF = window.HfSniff;
  var CT = window.ChameleonTrace;

  function $(id) {
    return document.getElementById(id);
  }

  var state = {
    bytes: null,
    result: null,
    capture: null,
    name: '',
    format: 'auto',
    tab: 'summary',
    query: '',
    dir: 'all',
    frameLimit: 400,
  };

  // Buttons rendered through innerHTML cannot capture closures, so every copy
  // action is registered here and referenced by id.
  var copies = new Map();
  var copySeq = 0;

  // ---------------------------------------------------------------- helpers --

  var ESCAPES = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  };

  function esc(value) {
    return String(value === null || value === undefined ? '' : value).replace(
      /[&<>"']/g,
      function (ch) {
        return ESCAPES[ch];
      }
    );
  }

  function copyButton(text, title, label, className) {
    copySeq += 1;
    var id = 'c' + copySeq;
    copies.set(id, text);
    return (
      '<button class="' +
      (className || 'icon-btn') +
      '" type="button" data-copy="' +
      id +
      '" title="' +
      esc(title) +
      '" aria-label="' +
      esc(title) +
      '">' +
      esc(label === undefined ? '⧉' : label) +
      '</button>'
    );
  }

  var toastTimer = null;
  function toast(message) {
    var el = $('toast');
    el.textContent = message;
    el.classList.add('show');
    if (toastTimer) {
      clearTimeout(toastTimer);
    }
    toastTimer = setTimeout(function () {
      el.classList.remove('show');
    }, 2000);
  }

  function copyText(text, message) {
    function done() {
      toast(message);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () {
        fallbackCopy(text, done);
      });
      return;
    }
    fallbackCopy(text, done);
  }

  function fallbackCopy(text, done) {
    try {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.top = '-1000px';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      document.body.removeChild(area);
      done();
    } catch (error) {
      toast('复制失败，请手动选择文本');
    }
  }

  // ------------------------------------------------------------------ state --

  function showLoaded(show) {
    $('view-empty').hidden = show;
    $('view-loaded').hidden = !show;
    $('btn-export').disabled = !show;
  }

  function applyBytes(bytes, name) {
    try {
      var result = CT.loadTrace(bytes, state.format);
      state.bytes = bytes;
      state.name = name || '未命名';
      state.result = result;
      state.capture = result.capture;
      state.frameLimit = 400;
      state.query = '';
      state.dir = 'all';
      $('frame-search').value = '';
      setDirection('all');
      showLoaded(true);
      renderAll();
      if (result.trailingBytes > 0) {
        toast('解析完成，文件尾部有 ' + result.trailingBytes + ' 字节未使用');
      }
    } catch (error) {
      toast(error && error.message ? error.message : String(error));
    }
  }

  function renderAll() {
    if (!state.capture) {
      return;
    }
    copies = new Map();
    copySeq = 0;
    renderSourceBar();
    renderTabs();
    renderActivePanel();
    updateSubtitle();
  }

  function updateSubtitle() {
    var parts = [CT.FORMATS[state.result.format]];
    parts.push(state.capture.frames.length + ' 帧');
    parts.push(state.capture.rawBytes.length + ' 字节');
    $('subtitle').textContent = parts.join(' · ');
  }

  function setTab(tab) {
    state.tab = tab;
    renderTabs();
    renderActivePanel();
  }

  function renderTabs() {
    var tabs = document.querySelectorAll('#tabs .tab');
    for (var i = 0; i < tabs.length; i++) {
      var button = tabs[i];
      button.classList.toggle('active', button.dataset.tab === state.tab);
    }
    ['summary', 'frames', 'nonces', 'raw'].forEach(function (name) {
      $('panel-' + name).hidden = name !== state.tab;
    });
  }

  function renderActivePanel() {
    if (state.tab === 'summary') {
      renderSummary();
    } else if (state.tab === 'frames') {
      renderFrameList();
    } else if (state.tab === 'nonces') {
      renderNonces();
    } else {
      renderRaw();
    }
  }

  function setDirection(dir) {
    state.dir = dir;
    var chips = document.querySelectorAll('#frame-dir .chip');
    for (var i = 0; i < chips.length; i++) {
      chips[i].classList.toggle('active', chips[i].dataset.dir === dir);
    }
  }

  // -------------------------------------------------------------- sourcebar --

  function renderSourceBar() {
    var result = state.result;
    var capture = state.capture;
    var html = '';

    html +=
      '<span class="chip static"><b>文件</b>' + esc(state.name) + '</span>';
    html +=
      '<span class="chip static"><b>格式</b>' +
      esc(CT.FORMATS[result.format]) +
      '</span>';
    html +=
      '<span class="chip static"><b>帧数</b>' +
      capture.frames.length +
      '</span>';
    html +=
      '<span class="chip static"><b>字节</b>' +
      capture.rawBytes.length +
      '</span>';
    if (result.trailingBytes > 0) {
      html +=
        '<span class="chip warn">尾部 ' +
        result.trailingBytes +
        ' 字节未使用</span>';
    }
    html += copyButton(
      CT.buildTranscriptText(capture, state.name),
      '把整份解析结果复制为文本报告',
      '复制文本报告',
      'btn small'
    );

    $('sourcebar').innerHTML = html;
  }

  // ---------------------------------------------------------------- summary --

  function statCard(title, value, subtitle, mono) {
    return (
      '<div class="stat">' +
      '<div class="stat-title">' +
      esc(title) +
      '</div>' +
      '<div class="stat-value' +
      (mono ? ' mono' : '') +
      '">' +
      esc(value) +
      '</div>' +
      '<div class="stat-sub">' +
      esc(subtitle) +
      '</div>' +
      '</div>'
    );
  }

  function row(label, value, mono) {
    return (
      '<div class="row"><div class="row-k">' +
      esc(label) +
      '</div><div class="row-v' +
      (mono ? ' mono' : '') +
      '">' +
      esc(value) +
      '</div></div>'
    );
  }

  function renderSummary() {
    var summary = state.capture.summary;
    var result = state.result;
    var amount = CT.formatAmount(summary);

    var authText;
    if (summary.authRequests.length === 0) {
      authText = '无';
    } else {
      authText = summary.authRequests
        .map(function (request) {
          return request.block >= 0
            ? request.keyType + ' · block ' + request.block
            : request.keyType;
        })
        .join('\n');
    }

    var stats =
      statCard(
        '帧数',
        String(summary.frameCount),
        '读卡器 ' + summary.readerFrameCount + ' / 卡 ' + summary.cardFrameCount
      ) +
      statCard(
        'UID',
        summary.uid === null ? '未识别' : summary.uid,
        summary.uid === null ? '抓包里没有 SELECT 响应' : 'ISO14443-A UID',
        true
      ) +
      statCard(
        '协议',
        summary.ratsSeen ? 'ISO14443-4' : 'ISO14443-A',
        summary.ratsSeen ? '检测到 RATS' : '未检测到 RATS'
      );

    var captureRows = '';
    captureRows += row('读卡器 → 卡', summary.readerFrameCount + ' 帧');
    captureRows += row('卡 → 读卡器', summary.cardFrameCount + ' 帧');
    captureRows += row('UID', summary.uid === null ? '未识别' : summary.uid, true);
    captureRows += row(
      '协议',
      summary.ratsSeen ? 'ISO14443-4（RATS 之后走 APDU）' : 'ISO14443-A'
    );
    captureRows += row('认证请求', authText);
    if (summary.aids.length > 0) {
      captureRows += row('应用 (AID)', summary.aids.join('\n'), true);
    }
    if (summary.atcLabel !== null) {
      captureRows += row('ATC 标签', summary.atcLabel, true);
    }
    if (amount !== null) {
      captureRows += row('金额', amount);
    }
    if (summary.arqcSeen) {
      captureRows += row('AC 类型', 'ARQC（联机授权）');
    }
    if (summary.tcSeen) {
      captureRows += row('AC 类型', 'TC（脱机批准）');
    }
    if (summary.halted) {
      captureRows += row('结束状态', 'HALT / DESELECT');
    }

    var fileRows = '';
    fileRows += row('来源', state.name);
    fileRows += row('格式', CT.FORMATS[result.format]);
    fileRows += row('原始字节', state.capture.rawBytes.length + ' 字节');
    fileRows += row('解析帧数', String(summary.frameCount));
    fileRows += row(
      '未使用字节',
      result.trailingBytes > 0
        ? result.trailingBytes + '（文件尾部多余数据）'
        : '0'
    );

    $('panel-summary').innerHTML =
      '<div class="stats">' +
      stats +
      '</div>' +
      '<div class="grid">' +
      '<section class="card"><h3>抓包摘要</h3>' +
      captureRows +
      '</section>' +
      '<section class="card"><h3>文件信息</h3>' +
      fileRows +
      '</section>' +
      '</div>';
  }

  // ----------------------------------------------------------------- frames --

  function visibleFrames() {
    var frames = state.capture.annotatedFrames;
    var query = state.query.trim().toLowerCase();
    var visible = [];

    for (var i = 0; i < frames.length; i++) {
      var annotated = frames[i];
      var frame = annotated.frame;
      if (state.dir === 'reader' && !frame.isReaderToCard) {
        continue;
      }
      if (state.dir === 'card' && !frame.isCardToReader) {
        continue;
      }
      if (query.length > 0) {
        var haystack = (
          CT.formatHexBytes(frame.data) +
          ' ' +
          annotated.label
        ).toLowerCase();
        if (haystack.indexOf(query) === -1) {
          continue;
        }
      }
      visible.push({ index: i, annotated: annotated });
    }

    return visible;
  }

  function renderFrameList() {
    var frames = state.capture.annotatedFrames;
    var visible = visibleFrames();
    var limit = Math.min(visible.length, state.frameLimit);
    var html = '';

    if (visible.length === 0) {
      html = '<p class="empty-hint">没有匹配的帧。</p>';
    } else {
      for (var i = 0; i < limit; i++) {
        var entry = visible[i];
        var frame = entry.annotated.frame;
        var reader = frame.isReaderToCard;
        html +=
          '<div class="frame ' +
          (reader ? 'from-reader' : 'from-card') +
          '"><div class="bubble">' +
          '<div class="bubble-head">' +
          '<span class="idx">#' +
          (entry.index + 1) +
          '</span>' +
          '<span class="route">' +
          (reader ? '读卡器 → 卡' : '卡 → 读卡器') +
          '</span>' +
          '<span class="bits">' +
          frame.bitLength +
          ' bit</span>' +
          copyButton(
            CT.formatHexBytes(frame.data),
            '复制这一帧的十六进制'
          ) +
          '</div>' +
          '<div class="hex">' +
          esc(CT.formatHexBytes(frame.data)) +
          '</div>' +
          '<div class="label">' +
          esc(entry.annotated.label) +
          '</div>' +
          '</div></div>';
      }

      if (visible.length > limit) {
        html +=
          '<button class="btn" id="btn-more" type="button">再多显示 ' +
          Math.min(400, visible.length - limit) +
          ' 帧（共 ' +
          visible.length +
          ' 帧匹配）</button>';
      }

      html +=
        '<p class="hint">显示 ' +
        limit +
        ' / ' +
        visible.length +
        ' 帧匹配，抓包共 ' +
        frames.length +
        ' 帧。</p>';
    }

    $('frame-list').innerHTML = html;

    var more = $('btn-more');
    if (more) {
      more.addEventListener('click', function () {
        state.frameLimit += 400;
        renderFrameList();
      });
    }
  }

  // ----------------------------------------------------------------- nonces --

  function renderNonces() {
    var groups = state.capture.nonceGroups;

    if (groups.length === 0) {
      $('nonce-list').innerHTML =
        '<p class="empty-hint">抓包里没有 MIFARE Classic 认证交换。\n' +
        '需要 0x60/0x61 → 4 字节 NT → 8 字节 NR||AR 这样的三步流程。</p>';
      return;
    }

    var recoverable = 0;
    var allCommands = '';
    for (var i = 0; i < groups.length; i++) {
      var group = groups[i];
      if (group.canRecover) {
        recoverable += 1;
      }
      allCommands +=
        '# UID ' +
        group.uid +
        ' · block ' +
        group.block +
        ' · Key' +
        group.keyType +
        '\n' +
        HF.buildMfkey64Command(group) +
        '\n';
      if (group.canRecover) {
        allCommands += HF.buildMfkey32Command(group) + '\n';
      }
      allCommands += '\n';
    }

    var html =
      '<div class="nonce-head"><p>共 ' +
      groups.length +
      ' 组随机数，其中 ' +
      recoverable +
      ' 组可以离线解密钥（需要 2 次认证）。</p>' +
      copyButton(allCommands, '复制全部 mfkey 命令', '复制全部命令', 'btn small') +
      '</div>';

    for (var g = 0; g < groups.length; g++) {
      var item = groups[g];
      var mfkey64 = HF.buildMfkey64Command(item);
      var mfkey32 = item.canRecover ? HF.buildMfkey32Command(item) : '';

      html += '<section class="card"><h3>UID ' + esc(item.uid) + ' · block ' + item.block + ' · Key' + esc(item.keyType) + '</h3>';

      html += '<div class="nonce-lines">';
      for (var e = 0; e < item.exchanges.length; e++) {
        var exchange = item.exchanges[e];
        html +=
          '<div class="mono">#' +
          (e + 1) +
          '  NT=' +
          esc(HF.helpers.u32Hex(exchange.nt)) +
          '  NR=' +
          esc(HF.helpers.u32Hex(exchange.nr)) +
          '  AR=' +
          esc(HF.helpers.u32Hex(exchange.ar)) +
          '</div>';
      }
      html += '</div>';

      if (!item.canRecover) {
        html +=
          '<p class="note">只有 1 组随机数，还不能解出密钥；再抓一次同样的认证即可凑齐 2 组。</p>';
      }

      html +=
        '<div class="cmd"><span class="cmd-name">mfkey64</span><code>' +
        esc(mfkey64) +
        '</code>' +
        copyButton(mfkey64, '复制 mfkey64 命令') +
        '</div>';

      if (mfkey32.length > 0) {
        html +=
          '<div class="cmd"><span class="cmd-name">mfkey32v2</span><code>' +
          esc(mfkey32) +
          '</code>' +
          copyButton(mfkey32, '复制 mfkey32v2 命令') +
          '</div>';
      }

      html += '</section>';
    }

    $('nonce-list').innerHTML = html;
  }

  // -------------------------------------------------------------------- raw --

  function renderRaw() {
    var capture = state.capture;
    var total = capture.rawBytes.length;
    var previewBytes = 8192;
    var shown = Math.min(total, previewBytes);
    var preview = CT.buildHexDumpText(capture.rawBytes, previewBytes);

    var html =
      '<div class="raw-head"><p class="hint">' +
      (total > shown
        ? '显示前 ' + shown + ' / 共 ' + total + ' 字节。'
        : '共 ' + total + ' 字节，完整显示。') +
      '</p>' +
      copyButton(
        CT.buildHexDumpText(capture.rawBytes, total),
        '复制全部十六进制',
        '复制全部',
        'btn small'
      ) +
      '</div>' +
      '<pre class="dump">' +
      esc(preview) +
      '</pre>';

    $('raw-body').innerHTML = html;
  }

  // ----------------------------------------------------------------- events --

  function handleFile(file) {
    if (!file) {
      return;
    }
    file
      .arrayBuffer()
      .then(function (buffer) {
        applyBytes(new Uint8Array(buffer), file.name);
      })
      .catch(function (error) {
        toast('读取文件失败：' + error.message);
      });
  }

  function exportTrace() {
    var capture = state.capture;
    if (!capture) {
      return;
    }
    var blob = new Blob([capture.rawBytes], {
      type: 'application/octet-stream',
    });
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download =
      'chameleon-trace-' +
      new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) +
      '.trace';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
    toast('已导出 .trace 文件');
  }

  function openPaste() {
    var dialog = $('paste-dialog');
    if (typeof dialog.showModal === 'function') {
      dialog.showModal();
      $('paste-input').focus();
    } else {
      // Very old browsers: fall back to a prompt.
      var text = window.prompt('粘贴十六进制：');
      if (text) {
        try {
          applyBytes(CT.parseHexInput(text), '粘贴的十六进制');
        } catch (error) {
          toast(error.message);
        }
      }
    }
  }

  function confirmPaste() {
    var input = $('paste-input');
    if (!input.value.trim()) {
      return;
    }
    try {
      applyBytes(CT.parseHexInput(input.value), '粘贴的十六进制');
      input.value = '';
      $('paste-dialog').close();
    } catch (error) {
      toast(error.message);
    }
  }

  function boot() {
    $('btn-open').addEventListener('click', function () {
      $('file-input').click();
    });
    $('btn-open-2').addEventListener('click', function () {
      $('file-input').click();
    });
    $('file-input').addEventListener('change', function (event) {
      var file = event.target.files && event.target.files[0];
      handleFile(file);
      event.target.value = '';
    });

    $('btn-paste').addEventListener('click', openPaste);
    $('btn-paste-2').addEventListener('click', openPaste);
    $('paste-confirm').addEventListener('click', confirmPaste);
    $('paste-cancel').addEventListener('click', function () {
      $('paste-dialog').close();
    });

    $('btn-export').addEventListener('click', exportTrace);

    $('format').addEventListener('change', function (event) {
      state.format = event.target.value;
      if (state.bytes) {
        applyBytes(state.bytes, state.name);
      }
    });

    $('btn-sample-mifare').addEventListener('click', function () {
      applyBytes(CT.buildSampleTrace('mifare'), '示例：MIFARE Classic 认证');
    });
    $('btn-sample-emv').addEventListener('click', function () {
      applyBytes(CT.buildSampleTrace('emv'), '示例：EMV 银行卡选卡');
    });

    document.querySelectorAll('#tabs .tab').forEach(function (tab) {
      tab.addEventListener('click', function () {
        setTab(tab.dataset.tab);
      });
    });

    $('frame-search').addEventListener('input', function (event) {
      state.query = event.target.value;
      if (state.capture) {
        renderFrameList();
      }
    });

    document.querySelectorAll('#frame-dir .chip').forEach(function (chip) {
      chip.addEventListener('click', function () {
        setDirection(chip.dataset.dir);
        if (state.capture) {
          renderFrameList();
        }
      });
    });

    document.addEventListener('click', function (event) {
      var trigger = event.target.closest ? event.target.closest('[data-copy]') : null;
      if (!trigger) {
        return;
      }
      var text = copies.get(trigger.dataset.copy);
      if (text !== undefined) {
        copyText(text, '已复制');
      }
    });

    ['dragenter', 'dragover'].forEach(function (name) {
      document.addEventListener(name, function (event) {
        event.preventDefault();
        document.body.classList.add('dragging');
      });
    });
    ['dragleave', 'dragend', 'drop'].forEach(function (name) {
      document.addEventListener(name, function (event) {
        if (name === 'dragleave' && event.relatedTarget) {
          return;
        }
        document.body.classList.remove('dragging');
      });
    });
    document.addEventListener('drop', function (event) {
      event.preventDefault();
      var file =
        event.dataTransfer &&
        event.dataTransfer.files &&
        event.dataTransfer.files[0];
      if (file) {
        handleFile(file);
      }
    });

    // ?demo=mifare&tab=frames opens a demo capture directly (also used by the
    // screenshot script in docs/).
    var params = new URLSearchParams(window.location.search);
    var demo = params.get('demo');
    if (demo) {
      var id = demo === 'emv' ? 'emv' : 'mifare';
      applyBytes(CT.buildSampleTrace(id), id === 'emv' ? '示例：EMV 银行卡选卡' : '示例：MIFARE Classic 认证');
      var tab = params.get('tab');
      if (tab && ['summary', 'frames', 'nonces', 'raw'].indexOf(tab) !== -1) {
        setTab(tab);
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
