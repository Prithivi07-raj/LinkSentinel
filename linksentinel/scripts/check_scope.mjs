import fs from 'fs';
import * as babel from '@babel/parser';
import _traverse from '@babel/traverse';
const traverse = _traverse.default || _traverse;

const code = fs.readFileSync('js/app.js', 'utf8');

const ast = babel.parse(code, {
  sourceType: 'module',
  plugins: []
});

const globalScope = new Set();
const undeclaredAccesses = [];

traverse(ast, {
  Program(path) {
    const bindings = path.scope.bindings;
    for (const name of Object.keys(bindings)) {
      globalScope.add(name);
    }
  },
  Identifier(path) {
    const name = path.node.name;
    // We only care if it's a reference, not a declaration, property, etc.
    if (!path.isReferencedIdentifier()) return;

    // Check if resolved in scope
    if (!path.scope.hasBinding(name)) {
      // Check if it's standard browser global
      const browserGlobals = new Set([
        'window', 'document', 'console', 'setTimeout', 'clearTimeout',
        'setInterval', 'clearInterval', 'requestAnimationFrame', 'cancelAnimationFrame',
        'Image', 'FileReader', 'Blob', 'URL', 'Date', 'Math', 'Number', 'String', 'Boolean',
        'Array', 'Object', 'Set', 'Map', 'Error', 'Promise', 'JSON', 'RegExp', 'NaN', 'undefined',
        'alert', 'confirm', 'prompt', 'encodeURIComponent', 'decodeURIComponent', 'location',
        'history', 'navigator', 'screen', 'AbortController', 'fetch', 'Headers', 'Request', 'Response'
      ]);
      if (!browserGlobals.has(name)) {
        undeclaredAccesses.push({ name, line: path.node.loc?.start.line });
      }
    }
  }
});

console.log('Undeclared identifier accesses found:');
console.log(undeclaredAccesses);
