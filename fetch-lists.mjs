// Download the blocklists over HTTPS (Node's OpenSSL stack; PowerShell's
// Schannel fails with SEC_E_NO_CREDENTIALS inside this sandbox).
import { mkdir, writeFile, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';

const here = dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const outDir = join(here, 'raw');

const sources = [
  ['adguard-filter_1', 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt'],
  ['hagezi-pro', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt'],
  ['hagezi-tif', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt'],
  ['hagezi-popupads', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt'],
  ['hagezi-native-tiktok', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt'],
  ['hagezi-native-xiaomi', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt'],
  ['hagezi-native-samsung', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt'],
];

await mkdir(outDir, { recursive: true });

const report = [];
for (const [name, url] of sources) {
  const started = Date.now();
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      headers: { 'user-agent': 'dsh-blocklist-merger/1.0' },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
    const buf = Buffer.from(await res.arrayBuffer());
    const file = join(outDir, `${name}.txt`);
    await writeFile(file, buf);
    const lines = buf.toString('utf8').split(/\r?\n/);
    report.push({
      name,
      url,
      status: res.status,
      bytes: (await stat(file)).size,
      lines: lines.length,
      sha256: createHash('sha256').update(buf).digest('hex').slice(0, 16),
      ms: Date.now() - started,
      ok: true,
    });
  } catch (err) {
    report.push({ name, url, ok: false, error: String(err?.message ?? err) });
  }
}

for (const r of report) {
  if (r.ok) {
    console.log(
      `${r.name.padEnd(22)} HTTP ${r.status}  ${String(r.bytes).padStart(9)} B  ${String(r.lines).padStart(7)} lines  ${r.ms} ms  sha256:${r.sha256}`,
    );
  } else {
    console.log(`${r.name.padEnd(22)} FAILED  ${r.error}`);
  }
}

const failed = report.filter((r) => !r.ok);
console.log(`\n${report.length - failed.length}/${report.length} downloaded`);
if (failed.length) process.exitCode = 1;
