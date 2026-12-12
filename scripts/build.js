// Inlines assets/*.css and assets/app.js into one self-contained dist/index.html,
// which can be pasted into a Google Sites "Embed code" box or served from any static host.
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
let html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

html = html.replace(/<link rel="stylesheet" href="(assets\/[^"]+\.css)" \/>/g, (_, file) =>
  `<style>\n${fs.readFileSync(path.join(root, file), 'utf8')}\n</style>`);
html = html.replace(/<script src="(assets\/[^"]+\.js)" defer><\/script>/g, (_, file) => {
  const js = fs.readFileSync(path.join(root, file), 'utf8');
  if (js.includes('</script')) throw new Error(`${file} contains "</script" and cannot be inlined`);
  return `<script>\n${js}\n</script>`;
});

fs.mkdirSync(path.join(root, 'dist'), { recursive: true });
fs.writeFileSync(path.join(root, 'dist', 'index.html'), html);
console.log(`dist/index.html written (${(html.length / 1024).toFixed(0)} KB)`);
