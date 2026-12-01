/*
 * Bundles viewer-web/src into one standalone HTML file:
 *
 *   node viewer-web/tools/build.js
 *
 * Output: <workspace>/chameleon-trace-viewer.html
 * The result has no external requests, so it works by double clicking, from a
 * USB stick, or from inside an offline machine.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..', '..');
const srcDir = path.join(__dirname, '..', 'src');
const outFile = path.resolve(root, '..', 'chameleon-trace-viewer.html');

const template = fs.readFileSync(path.join(srcDir, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(srcDir, 'style.css'), 'utf8');

let html = template.replace(
  '<link rel="stylesheet" href="style.css" />',
  () => '<style>\n' + css + '\n</style>'
);

for (const name of ['hfsniff.js', 'mfkey.js', 'trace.js', 'app.js']) {
  const code = fs.readFileSync(path.join(srcDir, name), 'utf8');
  const needle = '<script src="' + name + '"></script>';
  if (!html.includes(needle)) {
    throw new Error('template is missing ' + needle);
  }
  html = html.replace(needle, () => '<script>\n' + code + '\n</script>');
}

const leftovers = html.match(/<script[^>]*\ssrc=|<link[^>]*\shref=/g) || [];
if (leftovers.length > 0) {
  // Only the inlined <style> and <script> blocks may remain; a leftover
  // reference would break the offline promise.
  throw new Error('bundled file still references: ' + leftovers.join(', '));
}

fs.writeFileSync(outFile, html, 'utf8');

const kib = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
console.log('wrote ' + outFile + ' (' + kib + ' KiB)');
