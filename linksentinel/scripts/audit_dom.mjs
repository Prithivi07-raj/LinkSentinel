import fs from 'fs';

const html = fs.readFileSync('index.html', 'utf8');
const appJs = fs.readFileSync('js/app.js', 'utf8');

const idRegex = /document\.getElementById\(['"]([^'"]+)['"]\)/g;
let match;
const queriedIds = new Set();
while ((match = idRegex.exec(appJs)) !== null) {
  queriedIds.add(match[1]);
}

const missingIds = [];
for (const id of queriedIds) {
  const inHtml = html.includes(`id="${id}"`) || html.includes(`id='${id}'`);
  if (!inHtml) {
    missingIds.push(id);
  }
}

console.log('Total queried IDs in app.js:', queriedIds.size);
console.log('Missing IDs in index.html:', missingIds);

// Also check for addEventListener on variables that might be null
const listenerRegex = /([a-zA-Z0-9_]+)\.addEventListener\(/g;
const listeners = new Set();
while ((match = listenerRegex.exec(appJs)) !== null) {
  listeners.add(match[1]);
}
console.log('Total addEventListener targets:', listeners.size);
console.log('List of targets:', Array.from(listeners));
