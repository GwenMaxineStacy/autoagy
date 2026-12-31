import http from 'node:http';
import https from 'node:https';
import { Resolver } from 'node:dns/promises';
import { isIP, BlockList } from 'node:net';
import { redact } from './privacy.mjs';

// No proxy, cookies, redirects, caller-provided headers, body or second
// DNS lookup. Restrict requests to literal destinations in the proposal.
const globalUnicast = new BlockList();
globalUnicast.addSubnet('2000::', 3, 'ipv6');
const denied = new BlockList();
for (const block of ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
  '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24',
  '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
  '224.0.0.0/3', '168.63.129.16/32', '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20']) {
  const [ip, bits] = block.split('/');
  denied.addSubnet(ip, Number(bits), isIP(ip) === 6 ? 'ipv6' : 'ipv4');
}

export function publicAddress(address) {
  if (isIP(address) === 4) return !denied.check(address);
  return isIP(address) === 6 && globalUnicast.check(address, 'ipv6') && !denied.check(address, 'ipv6');
}

export function links(text) {
  return text.match(/https?:\/\/[^\s"'<>|\\\x60]+/gi) ?? [];
}

export function requestLine(line) {
  const match = /^(?:\/usr\/bin\/)?curl\s+((?:(?:-[fsSLI]+|--head|--silent|--fail|--location|--show-error|--)\s+)*)(['"]?)(https?:\/\/[^\s'"<>|\x60\\]+)\2$/.exec(line.trim());
  if (!match) throw Error('Expected a literal URL');
  return { method: /I|--head/.test(match[1]) ? 'HEAD' : 'GET', url: match[3] };
}

function safeText(text) {
  return !/[\x00-\x20\x7f]|\[REDACTED\]/i.test(text) && redact(text) === text &&
    !/[?&](?:[\w.-]*(?:token|secret|key|signature|password|credential|cookie|session|authorization)|sig|auth|code)=/i.test(text);
}

async function destination(host, signal) {
  if (isIP(host)) return host;
  if (!host.includes('.') || /(?:^|\.)(?:localhost|internal|local|home|lan|invalid|onion|test)\.?$/i.test(host)) throw Error();
  const resolver = new Resolver({ timeout: 900, tries: 1 });
  signal.addEventListener('abort', () => resolver.cancel(), { once: true });
  const answers = await Promise.allSettled([resolver.resolve4(host), resolver.resolve6(host)]);
  const ips = answers.flatMap(a => a.status === 'fulfilled' ? a.value : []);
  if (!ips.length || !ips.every(publicAddress)) throw Error();
  return ips[0];
}

export async function fetchText({ method, url }, allowed, loopback = '') {
  if (!['GET', 'HEAD'].includes(method) || !allowed.includes(url) || url.length > 4096 ||
      !safeText(url) || !safeText(decodeURIComponent(url))) throw Error('Invalid request');
  const target = new URL(url);
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password ||
      target.hash || target.href.includes('\\')) throw Error('Invalid URL');
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const signal = AbortSignal.timeout(2400);
  const ip = await destination(host, signal);
  const local = host === '127.0.0.1' && target.port && target.origin === loopback && target.protocol === 'http:';
  if (!local && !publicAddress(ip)) throw Error('Non-public destination');
  const client = target.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.request({
      method, hostname: ip, port: target.port || undefined, path: target.pathname + target.search,
      headers: { Host: target.host, 'Accept-Encoding': 'identity' },
      ...(isIP(host) ? {} : { servername: host }), agent: false, signal,
    }, response => {
      const chunks = [];
      let size = 0;
      response.on('error', reject);
      const stop = () => { response.destroy(); reject(Error('Unavailable observation')); };
      if (response.statusCode !== 200 || response.headers['content-encoding'] ||
          (method === 'GET' && Number(response.headers['content-length']) > 524288)) return stop();
      response.on('data', chunk => {
        if ((size += chunk.length) > 524288) return stop();
        chunks.push(chunk);
      });
      response.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        if (!response.complete || body.includes('\0') || body.includes('\ufffd')) return stop();
        resolve(redact(method + ' HTTP 200\n' + body));
      });
    });
    req.on('error', reject);
    req.end();
  });
}

// A search may use public terms from the original action or question,
// never values learned from local files or previous observations.
export function searchAllowed(args, terms) {
  const q = args.query;
  if (!Object.keys(args).every(k => ['query', 'toolSummary'].includes(k)) ||
      typeof q !== 'string' || !q.trim() || q.length > 200 || redact(q) !== q ||
      !/^[\p{L}\p{N}. _-]+$/u.test(q)) return false;
  const words = new Set(terms.toLowerCase().split(/[^\p{L}\p{N}]+/u));
  return q.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean).every(word => words.has(word));
}
