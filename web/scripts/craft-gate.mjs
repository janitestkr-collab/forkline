#!/usr/bin/env node
/**
 * Forkline 11-Gate Mechanical Craft CI
 * Enforces Rules-of-Hooks, Linear architectural matte discipline, 4-mode accessibility,
 * zero leaks, self-hosted fonts, and raw bundle size caps.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = resolve(__dirname, '..');
const SRC_DIR = join(WEB_ROOT, 'src');
const DIST_ASSETS = join(WEB_ROOT, 'dist', 'assets');
const FONTS_DIR = join(WEB_ROOT, 'public', 'fonts');

function walk(dir, filterFn) {
  const results = [];
  if (!existsSync(dir)) return results;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === '__tests__') continue;
      results.push(...walk(full, filterFn));
    } else if (!filterFn || filterFn(full)) {
      results.push(full);
    }
  }
  return results;
}

const tsxFiles = walk(SRC_DIR, (f) => /\.(tsx|ts)$/.test(f));
const cssFiles = walk(SRC_DIR, (f) => extname(f) === '.css');
const indexHtmlPath = join(WEB_ROOT, 'index.html');
const indexHtml = existsSync(indexHtmlPath) ? readFileSync(indexHtmlPath, 'utf8') : '';

const gates = [];
function recordGate(id, name, violations) {
  gates.push({
    id,
    name,
    passed: violations.length === 0,
    violations,
  });
}

// Gate 1: Rules of Hooks — zero hooks called after an early return inside a React component/hook
{
  const violations = [];
  const hookCallRe = /\buse(?:State|Effect|LayoutEffect|Memo|Callback|Ref|Id|Reducer|Context|Transition|DeferredValue|SyncExternalStore|RunStream|OverlayFocus)\s*\(/;
  const earlyReturnRe = /^\s*if\s*\([^)]*\)\s*(?:\{\s*)?return\b/;

  for (const file of tsxFiles) {
    const content = readFileSync(file, 'utf8');
    const lines = content.split(/\r?\n/);
    let inComponent = false;
    let braceDepth = 0;
    let sawEarlyReturnAtDepth = null;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^export\s+(?:const|function)\s+(?:[A-Z]\w*|use[A-Z]\w*)\b/.test(line)) {
        inComponent = true;
        braceDepth = 0;
        sawEarlyReturnAtDepth = null;
      }
      if (!inComponent) continue;

      const opens = (line.match(/\{/g) || []).length;
      const closes = (line.match(/\}/g) || []).length;

      if (braceDepth === 1 && earlyReturnRe.test(line)) {
        sawEarlyReturnAtDepth = braceDepth;
      }
      if (sawEarlyReturnAtDepth !== null && braceDepth >= 1 && hookCallRe.test(line)) {
        violations.push(`${relative(WEB_ROOT, file)}:${i + 1} hook after early return`);
      }

      braceDepth += opens - closes;
      if (braceDepth <= 0 && (opens > 0 || closes > 0)) {
        inComponent = false;
        sawEarlyReturnAtDepth = null;
      }
    }
  }
  recordGate('G01', 'Rules-of-Hooks (no hook after early return)', violations);
}

// Gate 2: Zero inline style= attributes
{
  const violations = [];
  for (const file of tsxFiles) {
    const text = readFileSync(file, 'utf8');
    if (/\bstyle\s*=\s*\{/.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} contains inline JSX style={...}`);
    }
  }
  if (/\bstyle\s*=\s*["']/.test(indexHtml)) {
    violations.push('index.html contains inline style="..."');
  }
  recordGate('G02', 'Zero inline style= attributes', violations);
}

// Gate 3: Zero CSS gradients & specular bevels
{
  const violations = [];
  const bannedRe = /(?:repeating-)?(?:linear|radial|conic)-gradient\s*\(|inset\s+0\s+-?1px\s+0|feTurbulence/i;
  for (const file of cssFiles) {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (bannedRe.test(line)) {
        violations.push(`${relative(WEB_ROOT, file)}:${idx + 1} banned gradient/bevel/noise`);
      }
    });
  }
  recordGate('G03', 'Zero CSS gradients, bevels, or noise overlays', violations);
}

// Gate 4: Zero drop shadows (box-shadow banned except none / focus-visible 2px ring)
{
  const violations = [];
  for (const file of cssFiles) {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (/box-shadow\s*:/i.test(line) && !/box-shadow\s*:\s*none\b/i.test(line)) {
        violations.push(`${relative(WEB_ROOT, file)}:${idx + 1} disallowed box-shadow`);
      }
    });
  }
  recordGate('G04', 'Zero drop shadows (outline focus ring only)', violations);
}

// Gate 5: Strict font-weight <= 600 ceiling
{
  const violations = [];
  for (const file of cssFiles) {
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, idx) => {
      const m = /font-weight\s*:\s*([a-z0-9]+)/i.exec(line);
      if (!m) return;
      const val = m[1].toLowerCase();
      if (val === 'bold' || val === 'bolder' || (Number(val) >= 700)) {
        violations.push(`${relative(WEB_ROOT, file)}:${idx + 1} font-weight ${val} exceeds 600 ceiling`);
      }
    });
  }
  recordGate('G05', 'Font weight strictly <= 600', violations);
}

// Gate 6: Zero nested <button>, zero Unicode UI glyphs, zero UI emoji
{
  const violations = [];
  const unicodeGlyphRe = /[\u25B6\u275A\u2605\u2193\u203A\u2713\u00D7\u25CF\u25BE\u21C4\u2298]/u;
  const emojiRe = /\p{Extended_Pictographic}/u;

  for (const file of tsxFiles) {
    const text = readFileSync(file, 'utf8');
    const lines = text.split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (unicodeGlyphRe.test(line) || emojiRe.test(line)) {
        violations.push(`${relative(WEB_ROOT, file)}:${idx + 1} disallowed Unicode UI glyph or emoji`);
      }
    });

    // Check nested <button> tags
    let depth = 0;
    const tagRe = /<\/?button\b/g;
    let m;
    while ((m = tagRe.exec(text)) !== null) {
      if (m[0].startsWith('</')) {
        depth = Math.max(0, depth - 1);
      } else {
        depth += 1;
        if (depth > 1) {
          violations.push(`${relative(WEB_ROOT, file)} contains nested <button>`);
        }
      }
    }
  }
  recordGate('G06', 'Zero nested <button>, Unicode UI glyphs, or emoji', violations);
}

// Gate 7: Zero transition: all and zero layout/shadow transitions
{
  const violations = [];
  const bannedTransitionRe = /transition(?:-property)?\s*:[^;]*\b(all|width|height|top|left|box-shadow|border-radius)\b/i;
  for (const file of cssFiles) {
    const text = readFileSync(file, 'utf8');
    if (bannedTransitionRe.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} contains disallowed transition property`);
    }
  }
  recordGate('G07', 'Zero layout/shadow/all CSS transitions', violations);
}

// Gate 8: 4-Mode Accessibility, 3-tier reduced motion, max-height: 700px guard, overflow-x: clip, tabular-nums
{
  const violations = [];
  const allCss = cssFiles.map((f) => readFileSync(f, 'utf8')).join('\n');
  const requiredCssTokens = [
    ['prefers-reduced-motion: reduce', /prefers-reduced-motion\s*:\s*reduce/],
    ['prefers-reduced-transparency: reduce', /prefers-reduced-transparency\s*:\s*reduce/],
    ['prefers-contrast: more', /prefers-contrast\s*:\s*more/],
    ['forced-colors: active', /forced-colors\s*:\s*active/],
    ['max-height: 700px guard', /max-height\s*:\s*700px/],
    ['overflow-x: clip', /overflow-x\s*:\s*clip/],
    ['tabular-nums', /font-variant-numeric\s*:\s*tabular-nums/],
  ];
  for (const [label, re] of requiredCssTokens) {
    if (!re.test(allCss)) {
      violations.push(`Missing required CSS rule: ${label}`);
    }
  }
  recordGate('G08', '4-mode accessibility, short-viewport guard, overflow-x: clip, tabular-nums', violations);
}

// Gate 9: AppErrorBoundary root wrap & single-overlay modal exclusivity
{
  const violations = [];
  const mainSrc = readFileSync(join(SRC_DIR, 'main.tsx'), 'utf8');
  const appSrc = readFileSync(join(SRC_DIR, 'App.tsx'), 'utf8');
  if (!mainSrc.includes('AppErrorBoundary')) {
    violations.push('src/main.tsx must wrap root in <AppErrorBoundary>');
  }
  if (!appSrc.includes('activeOverlay') || !appSrc.includes("OverlayId")) {
    violations.push('src/App.tsx must enforce single mutually exclusive activeOverlay state');
  }
  recordGate('G09', 'AppErrorBoundary root wrapper & single-overlay exclusivity', violations);
}

// Gate 10: Zero forbidden leaks (internal refs, local paths, secrets, raw currency symbols, plaintext PII)
{
  const violations = [];
  const internalTokens = [
    ['du', 'kong'].join(''),
    ['sight', 'line'].join(''),
    ['orbit', 'cap'].join(''),
    ['pulse', 'desk'].join(''),
    ['autonomous', 'work'].join(''),
    ['stage2-', 'design-spec'].join(''),
  ];
  const pathLeakRe = /(?:[A-Z]:\\Users\\|[A-Z]:\\Autonomous|\/Users\/[a-z0-9_-]+\/)/i;
  const secretLeakRe = /\b(?:sk-proj-|sk-ant-|AIza[0-9A-Za-z_-]{10,}|ghp_[0-9A-Za-z]{16,}|fm2_[0-9A-Za-z]{8,}|pcsk_[0-9A-Za-z]{8,})\b/;
  const rawForeignCurrencyRe = /[\u20A9\u20AC\u00A3\u00A5]/;
  const rawDollarInJsxRe = />\s*[+-]?\$\d/;

  const scanFiles = [...tsxFiles, ...cssFiles, indexHtmlPath];
  for (const file of scanFiles) {
    const text = readFileSync(file, 'utf8');
    const lower = text.toLowerCase();
    for (const token of internalTokens) {
      if (lower.includes(token)) {
        violations.push(`${relative(WEB_ROOT, file)} leaked forbidden internal reference`);
      }
    }
    if (pathLeakRe.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} leaked local filesystem path`);
    }
    if (secretLeakRe.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} leaked secret token prefix`);
    }
    if (rawForeignCurrencyRe.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} contains raw currency symbol`);
    }
    if (file.endsWith('.tsx') && rawDollarInJsxRe.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} contains hardcoded raw dollar amount in JSX`);
    }
    if (file.endsWith('.tsx') && /\bplaintext_local\b/.test(text)) {
      violations.push(`${relative(WEB_ROOT, file)} references forbidden plaintext_local field`);
    }
  }
  recordGate('G10', 'Zero forbidden internal refs, paths, secrets, raw currency, or plaintext PII', violations);
}

// Gate 11: Self-hosted fonts & built raw bundle size limits (index-*.js <= 140 kB, index-*.css <= 38 kB)
{
  const violations = [];
  const requiredFonts = [
    'inter-400.woff2',
    'inter-500.woff2',
    'inter-600.woff2',
    'jetbrains-mono-400.woff2',
    'jetbrains-mono-500.woff2',
  ];
  for (const fontFile of requiredFonts) {
    if (!existsSync(join(FONTS_DIR, fontFile))) {
      violations.push(`Missing self-hosted font: public/fonts/${fontFile}`);
    }
  }
  if (/fonts\.googleapis\.com|fonts\.gstatic\.com/i.test(indexHtml)) {
    violations.push('index.html must not load external Google Fonts CDN');
  }

  if (existsSync(DIST_ASSETS)) {
    const assets = readdirSync(DIST_ASSETS);
    const indexJs = assets.find((f) => /^index-.*\.js$/.test(f));
    const indexCss = assets.find((f) => /^index-.*\.css$/.test(f));
    if (!indexJs) {
      violations.push('Missing dist/assets/index-*.js build artifact');
    } else {
      const jsBytes = statSync(join(DIST_ASSETS, indexJs)).size;
      if (jsBytes > 140 * 1024) {
        violations.push(`${indexJs} is ${(jsBytes / 1024).toFixed(2)} kB (> 140 kB limit)`);
      }
    }
    if (!indexCss) {
      violations.push('Missing dist/assets/index-*.css build artifact');
    } else {
      const cssBytes = statSync(join(DIST_ASSETS, indexCss)).size;
      if (cssBytes > 38 * 1024) {
        violations.push(`${indexCss} is ${(cssBytes / 1024).toFixed(2)} kB (> 38 kB limit)`);
      }
    }
  }
  recordGate('G11', 'Self-hosted fonts & bundle size caps (JS <= 140 kB, CSS <= 38 kB)', violations);
}

const passedCount = gates.filter((g) => g.passed).length;
const failedGates = gates.filter((g) => !g.passed);

for (const gate of gates) {
  const status = gate.passed ? 'PASS' : 'FAIL';
  console.log(`[${status}] ${gate.id} ${gate.name}`);
  for (const v of gate.violations) {
    console.log(`       -> ${v}`);
  }
}

console.log(`\nCRAFT_GATES_PASSED=${passedCount}/${gates.length}`);
if (failedGates.length > 0) {
  process.exit(1);
}
