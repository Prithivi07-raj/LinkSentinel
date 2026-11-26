/**
 * parser.test.js - Unit tests for urlParser.js
 */

import { parseUrl } from '../js/urlParser.js';

export function runParserTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'URL Parser',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // Test 1: Standard URL parsing
  {
    const p = parseUrl('https://portal.example:8443/docs/faq?topic=network&id=5#section2');
    assert('Parse scheme', p.scheme === 'https', { actual: p.scheme });
    assert('Parse hostname', p.hostname === 'portal.example', { actual: p.hostname });
    assert('Parse port', p.port === '8443', { actual: p.port });
    assert('Parse path', p.pathname === '/docs/faq', { actual: p.pathname });
    assert('Parse query params', p.queryParams.topic === 'network' && p.queryParams.id === '5', { actual: p.queryParams });
    assert('Parse hash', p.hash === '#section2', { actual: p.hash });
    assert('Original input preserved', p.originalInput === 'https://portal.example:8443/docs/faq?topic=network&id=5#section2');
  }

  // Test 2: User-info extraction
  {
    const p = parseUrl('https://admin:secretPass@auth.example/login');
    assert('Extract user info flag', p.hasUserInfo === true);
    assert('Extract username', p.username === 'admin', { actual: p.username });
    assert('Extract password', p.password === 'secretPass', { actual: p.password });
    assert('Extract host correctly', p.hostname === 'auth.example', { actual: p.hostname });
  }

  // Test 3: Dangerous schemes
  {
    const jsUrl = parseUrl('javascript:alert(1)');
    assert('Detect javascript scheme', jsUrl.isDangerousScheme === true && jsUrl.scheme === 'javascript');
    
    const dataUrl = parseUrl('data:text/html;base64,PHNjcmlwdD4=');
    assert('Detect data scheme', dataUrl.isDangerousScheme === true && dataUrl.scheme === 'data');
    
    const fileUrl = parseUrl('file:///etc/hosts');
    assert('Detect file scheme', fileUrl.isDangerousScheme === true && fileUrl.scheme === 'file');
  }

  // Test 4: Missing scheme handling
  {
    const p = parseUrl('docs.example/setup');
    assert('Handle missing scheme flag', p.schemeMissing === true);
    assert('Assumed default scheme', p.scheme === 'http');
    assert('Normalized host without scheme', p.hostname === 'docs.example');
    assert('Normalized pathname', p.pathname === '/setup');
  }

  // Test 5: IPv4 and IPv6 literals
  {
    const ipv4 = parseUrl('http://192.0.2.1/index.html');
    assert('Detect IPv4 literal', ipv4.isIpLiteral === true && ipv4.ipVersion === 'IPv4');

    const ipv6 = parseUrl('http://[2001:db8::1]:8080/path');
    assert('Detect IPv6 literal', ipv6.isIpLiteral === true && ipv6.ipVersion === 'IPv6');
  }

  // Test 6: Malformed / Empty strings
  {
    const empty = parseUrl('');
    assert('Handle empty string', empty.isValid === false && Boolean(empty.parseError));

    const spaces = parseUrl('   ');
    assert('Handle spaces string', spaces.isValid === false && Boolean(spaces.parseError));
  }

  return results;
}
