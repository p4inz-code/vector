const form = document.getElementById('scan-form');
const input = document.getElementById('target-input');
const scanBtn = document.getElementById('scan-btn');
const exportTxtBtn = document.getElementById('export-lite-btn');
const exportJsonBtn = document.getElementById('export-json-btn');
const statusEl = document.getElementById('lite-status');
const scoreEl = document.getElementById('lite-score-pill');
const resultsArea = document.getElementById('lite-results-area');
const postureGrid = document.getElementById('posture-grid');
const findingsList = document.getElementById('findings-list');
const findingsCount = document.getElementById('findings-count');
const dnsEl = document.getElementById('res-dns');
const rdapEl = document.getElementById('res-rdap');
const geoEl = document.getElementById('res-geo');
const ctEl = document.getElementById('res-ct');
const copyTabBtn = document.getElementById('copy-tab-btn');

let lastBatchResults = [];
let allFindings = [];
let activeTab = 'dns';

document.querySelectorAll('.tab[data-tab]').forEach(tab => {
  tab.addEventListener('click', () => {
    activeTab = tab.getAttribute('data-tab') || 'dns';
    document.querySelectorAll('.tab[data-tab]').forEach(t => {
      const isAct = t === tab;
      t.classList.toggle('active', isAct);
      t.setAttribute('aria-selected', String(isAct));
    });
    document.querySelectorAll('.tab-panel').forEach(p => {
      p.hidden = p.id !== `res-${activeTab}`;
    });
  });
});

if (copyTabBtn) {
  copyTabBtn.addEventListener('click', () => {
    const el = document.getElementById(`res-${activeTab}`);
    if (!el) return;
    navigator.clipboard?.writeText(el.textContent || '');
    copyTabBtn.textContent = 'Copied';
    setTimeout(() => { copyTabBtn.textContent = 'Copy'; }, 1200);
  });
}

function isIpv4(s) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) && s.split('.').every(n => Number(n) <= 255);
}

function cleanTarget(raw) {
  let s = raw.trim().toLowerCase();
  if (s.startsWith('https://')) s = s.slice(8);
  else if (s.startsWith('http://')) s = s.slice(7);
  s = s.split('/')[0].split(':')[0];
  if (isIpv4(s)) return s;
  return /^[a-z0-9.-]{1,253}$/.test(s) && s.includes('.') && !s.startsWith('-') ? s : '';
}

function parseTargets(raw) {
  return [...new Set(raw.split(/[,;\n\r]+/).map(cleanTarget).filter(Boolean))];
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function dohQuery(domain, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`;
  const res = await fetchWithTimeout(url, { headers: { Accept: 'application/dns-json' } }, 7000);
  if (!res.ok) throw new Error(`DoH ${type} HTTP ${res.status}`);
  return res.json();
}

function setPosture(cells) {
  if (!postureGrid) return;
  postureGrid.textContent = '';
  for (const { label, value, tone } of cells) {
    const cell = document.createElement('div');
    cell.className = 'posture-cell';
    const k = document.createElement('div');
    k.className = 'posture-k';
    k.textContent = label;
    const v = document.createElement('div');
    v.className = `posture-v ${tone || ''}`;
    v.textContent = value;
    cell.append(k, v);
    postureGrid.appendChild(cell);
  }
}

async function checkDns(target) {
  if (isIpv4(target)) {
    return {
      firstIp: target,
      posture: { ip: target, spf: 'N/A', dmarc: 'N/A', dnssec: 'N/A', caa: 'N/A', mtasts: 'N/A' },
      text: `Direct IPv4 Target : ${target}\nDNS lookup skipped (raw IP supplied).`,
      findings: [{ sev: 'INFO', title: `${target}: Direct IPv4 audit`, detail: 'Querying GeoIP/ASN and IP RDAP directly.', fix: '' }],
      summary: { ips: [target], v6s: [], mxs: [], spfRec: '', dmarcRecs: [], caaRecs: [], hasDnssec: false, hasMtaSts: false },
    };
  }

  const [a, aaaa, mx, txt, dmarc, cname, dnskey, caa, mtaSts, tlsrpt, bimi] = await Promise.all([
    dohQuery(target, 'A'),
    dohQuery(target, 'AAAA'),
    dohQuery(target, 'MX'),
    dohQuery(target, 'TXT'),
    dohQuery(`_dmarc.${target}`, 'TXT'),
    dohQuery(target, 'CNAME'),
    dohQuery(target, 'DNSKEY'),
    dohQuery(target, 'CAA'),
    dohQuery(`_mta-sts.${target}`, 'TXT'),
    dohQuery(`_smtp._tls.${target}`, 'TXT'),
    dohQuery(`default._bimi.${target}`, 'TXT'),
  ]);

  const ips = (a.Answer || []).map(x => x.data).filter(isIpv4);
  const v6s = (aaaa.Answer || []).map(x => x.data);
  const mxs = (mx.Answer || []).map(x => x.data);
  const txts = (txt.Answer || []).map(x => x.data);
  const cnames = (cname.Answer || []).map(x => x.data);
  const spfRec = txts.find(t => t.toLowerCase().includes('v=spf1')) || '';
  const dmarcRecs = (dmarc.Answer || []).map(x => x.data).filter(d => d.toLowerCase().includes('v=dmarc1'));
  const caaRecs = (caa.Answer || []).map(x => x.data);
  const hasDnssec = (dnskey.Answer || []).length > 0;
  const hasMtaSts = (mtaSts.Answer || []).some(x => String(x.data).includes('v=STSv1'));
  const hasTlsRpt = (tlsrpt.Answer || []).some(x => String(x.data).includes('v=TLSRPTv1'));
  const hasBimi   = (bimi.Answer || []).some(x => String(x.data).includes('v=BIMI1'));

  const findings = [];
  if (!ips.length && !v6s.length) {
    findings.push({ sev: 'MEDIUM', title: `${target}: No A/AAAA records`, detail: 'Domain did not resolve to IPv4 or IPv6.', fix: 'Verify authoritative DNS zone.' });
  } else {
    findings.push({ sev: 'INFO', title: `${target}: Resolves to ${ips.join(', ') || v6s.join(', ')}`, detail: `IPv4: ${ips.length}, IPv6: ${v6s.length}`, fix: '' });
  }

  let spfState = { label: 'SPF', value: 'Configured', tone: 'ok' };
  if (!spfRec) {
    spfState = { label: 'SPF', value: 'Missing', tone: 'bad' };
    findings.push({ sev: 'HIGH', title: `${target}: Missing SPF record`, detail: 'No v=spf1 TXT record found.', fix: 'Publish an SPF TXT record (e.g. v=spf1 -all).' });
  } else if (spfRec.includes('+all')) {
    spfState = { label: 'SPF', value: 'Permissive', tone: 'bad' };
    findings.push({ sev: 'HIGH', title: `${target}: Permissive SPF (+all)`, detail: spfRec, fix: 'Change +all to -all or ~all.' });
  } else {
    findings.push({ sev: 'PASS', title: `${target}: SPF policy configured`, detail: spfRec, fix: '' });
  }

  let dmarcState = { label: 'DMARC', value: 'Enforced', tone: 'ok' };
  if (!dmarcRecs.length) {
    dmarcState = { label: 'DMARC', value: 'Missing', tone: 'warn' };
    findings.push({ sev: 'MEDIUM', title: `${target}: Missing DMARC policy`, detail: `No v=DMARC1 record at _dmarc.${target}.`, fix: 'Add _dmarc TXT record with p=quarantine or p=reject.' });
  } else if (dmarcRecs.some(r => r.toLowerCase().includes('p=none'))) {
    dmarcState = { label: 'DMARC', value: 'p=none', tone: 'warn' };
    findings.push({ sev: 'MEDIUM', title: `${target}: DMARC p=none`, detail: dmarcRecs[0], fix: 'Upgrade policy from p=none to p=quarantine or p=reject.' });
  } else {
    findings.push({ sev: 'PASS', title: `${target}: Enforced DMARC policy`, detail: dmarcRecs[0], fix: '' });
  }

  if (!caaRecs.length) {
    findings.push({ sev: 'LOW', title: `${target}: Missing CAA record`, detail: 'No DNS Certificate Authority restriction published.', fix: 'Publish CAA records for trusted CAs.' });
  } else {
    findings.push({ sev: 'PASS', title: `${target}: CAA policy configured`, detail: caaRecs.join(' | '), fix: '' });
  }

  if (!hasDnssec) {
    findings.push({ sev: 'LOW', title: `${target}: DNSSEC not signed`, detail: 'No DNSKEY records present.', fix: 'Enable DNSSEC at your DNS registrar.' });
  } else {
    findings.push({ sev: 'PASS', title: `${target}: DNSSEC signed`, detail: 'DNSKEY records present.', fix: '' });
  }

  if (mxs.length && !hasMtaSts) {
    findings.push({ sev: 'LOW', title: `${target}: Missing MTA-STS`, detail: `MX records exist without _mta-sts.${target}.`, fix: 'Publish MTA-STS policy for inbound mail TLS.' });
  }

  const text = [
    `A Records    : ${ips.length ? ips.join(', ') : 'None'}`,
    `AAAA Records : ${v6s.length ? v6s.join(', ') : 'None'}`,
    `CNAME        : ${cnames.length ? cnames.join(', ') : 'None'}`,
    `CAA Records  : ${caaRecs.length ? caaRecs.join(' | ') : 'None'}`,
    `DNSSEC       : ${hasDnssec ? 'Enabled (DNSKEY present)' : 'Not signed'}`,
    `MTA-STS      : ${hasMtaSts ? 'Present' : 'Not configured'}`,
    `TLSRPT       : ${hasTlsRpt ? 'Present' : 'Not configured'}`,
    `BIMI         : ${hasBimi ? 'Present' : 'Not configured'}`,
    `MX Records   : ${mxs.length ? mxs.join(', ') : 'None'}`,
    `SPF Policy   : ${spfRec || 'Missing'}`,
    `DMARC        : ${dmarcRecs.length ? dmarcRecs.join(' | ') : 'Missing'}`,
  ].join('\n');

  return {
    firstIp: ips[0] || '',
    posture: [
      { label: 'Resolved IP', value: ips[0] || v6s[0] || 'None', tone: ips[0] || v6s[0] ? '' : 'warn' },
      spfState,
      dmarcState,
      { label: 'DNSSEC', value: hasDnssec ? 'Signed' : 'Unsigned', tone: hasDnssec ? 'ok' : 'warn' },
      { label: 'CAA', value: caaRecs.length ? 'Configured' : 'Missing', tone: caaRecs.length ? 'ok' : 'warn' },
      { label: 'MTA-STS', value: hasMtaSts ? 'Present' : (mxs.length ? 'Missing' : 'No MX'), tone: hasMtaSts ? 'ok' : (mxs.length ? 'warn' : '') },
    ],
    text,
    findings,
    summary: { ips, v6s, mxs, spfRec, dmarcRecs, caaRecs, hasDnssec, hasMtaSts },
  };
}

async function checkRdap(target) {
  try {
    const ep = isIpv4(target) ? `https://rdap.org/ip/${encodeURIComponent(target)}` : `https://rdap.org/domain/${encodeURIComponent(target)}`;
    const res = await fetchWithTimeout(ep, {}, 8000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const events = (data.events || []).map(e => `${e.eventAction}: ${e.eventDate}`).join('\n');
    const ns = (data.nameservers || []).map(n => n.ldhName).join(', ');
    return [
      `Handle     : ${data.handle || '-'}`,
      `Name       : ${data.name || data.ldhName || target}`,
      ns ? `Nameservers: ${ns}` : null,
      events || 'No event dates returned',
    ].filter(Boolean).join('\n');
  } catch (err) {
    return `RDAP unavailable: ${err.name === 'AbortError' ? '8s timeout' : err.message}`;
  }
}

async function checkGeo(ip) {
  if (!ip || !isIpv4(ip)) {
    return 'No resolved target IPv4 address.';
  }
  try {
    const res = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 7000);
    const g = await res.json();
    if (g.success === false) throw new Error(g.message || 'Lookup failed');
    return [
      `Target IP: ${g.ip || ip}`,
      `Location : ${[g.city, g.region, g.country].filter(Boolean).join(', ') || '-'}`,
      `ASN / Org: ${g.connection ? `${g.connection.asn || ''} ${g.connection.org || ''}` : '-'}`,
      `ISP      : ${g.connection?.isp || '-'}`,
    ].join('\n');
  } catch (err) {
    return `GeoIP unavailable: ${err.name === 'AbortError' ? '7s timeout' : err.message}`;
  }
}

async function checkCrtSh(target) {
  if (isIpv4(target)) return 'CT log search applies to domains.';
  try {
    const res = await fetchWithTimeout(`https://crt.sh/?q=${encodeURIComponent('%.' + target)}&output=json`, {}, 9000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rows = await res.json();
    const names = new Set();
    for (const r of rows.slice(0, 150)) {
      for (const n of String(r.name_value || '').split('\n')) {
        const clean = n.trim().toLowerCase().replace(/^\*\./, '');
        if (clean.endsWith(target)) names.add(clean);
      }
    }
    const list = [...names].sort().slice(0, 30);
    return list.length ? list.join('\n') : 'No CT entries found.';
  } catch (err) {
    return `crt.sh unavailable (${err.name === 'AbortError' ? '9s timeout' : err.message}). Vector Desktop runs CT + local wordlist brute-force.`;
  }
}

function renderFindings(items) {
  findingsList.textContent = '';
  findingsCount.textContent = `${items.length} finding${items.length === 1 ? '' : 's'}`;
  for (const f of items) {
    const row = document.createElement('div');
    row.className = 'finding-item';
    const top = document.createElement('div');
    top.className = 'finding-top';
    const badge = document.createElement('span');
    badge.className = `sev sev-${f.sev}`;
    badge.textContent = f.sev;
    const title = document.createElement('span');
    title.className = 'finding-title';
    title.textContent = f.title;
    top.append(badge, title);
    row.appendChild(top);
    if (f.detail) {
      const det = document.createElement('div');
      det.className = 'finding-detail';
      det.textContent = f.detail;
      row.appendChild(det);
    }
    if (f.fix) {
      const fix = document.createElement('div');
      fix.className = 'finding-fix';
      fix.textContent = `Fix: ${f.fix}`;
      row.appendChild(fix);
    }
    findingsList.appendChild(row);
  }
  const weights = { HIGH: 15, MEDIUM: 7, LOW: 3, INFO: 0, PASS: 0 };
  const score = Math.min(100, items.reduce((acc, f) => acc + (weights[f.sev] || 0), 0));
  if (scoreEl) {
    scoreEl.textContent = `Risk score: ${score}/100`;
    scoreEl.hidden = false;
  }
}

if (form) {
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const targets = parseTargets(input.value);
    if (!targets.length) {
      statusEl.textContent = 'Enter a valid domain (example.com) or IPv4 address.';
      return;
    }

    if (resultsArea) resultsArea.hidden = false;
    lastBatchResults = [];
    allFindings = [];
    exportTxtBtn.disabled = true;
    exportJsonBtn.disabled = true;
    if (scoreEl) scoreEl.hidden = true;
    if (scanBtn) { scanBtn.disabled = true; scanBtn.textContent = 'Analyzing...'; }
    statusEl.textContent = `Running passive checks on ${targets.length} target(s)...`;
    dnsEl.textContent = rdapEl.textContent = geoEl.textContent = ctEl.textContent = 'Querying...';
    findingsList.textContent = '';

    const t0 = performance.now();
    const dnsOut = [], rdapOut = [], geoOut = [], ctOut = [];

    try {
      for (let i = 0; i < targets.length; i++) {
        const target = targets[i];
        const dns = await checkDns(target).catch(err => ({
          firstIp: '',
          posture: [{ label: 'DNS', value: 'Error', tone: 'bad' }],
          text: err.message,
          findings: [{ sev: 'LOW', title: `${target}: DNS error`, detail: err.message, fix: '' }],
          summary: {},
        }));
        if (i === 0 && Array.isArray(dns.posture)) setPosture(dns.posture);
        allFindings.push(...dns.findings);
        renderFindings(allFindings);

        const [rdap, geo, ct] = await Promise.all([checkRdap(target), checkGeo(dns.firstIp), checkCrtSh(target)]);
        const prefix = targets.length > 1 ? `=== ${target} ===\n` : '';
        dnsOut.push(prefix + dns.text);
        rdapOut.push(prefix + rdap);
        geoOut.push(prefix + geo);
        ctOut.push(prefix + ct);
        lastBatchResults.push({ target, findings: dns.findings, dns: dns.summary, rdap, geo, ct });
      }

      dnsEl.textContent = dnsOut.join('\n\n');
      rdapEl.textContent = rdapOut.join('\n\n');
      geoEl.textContent = geoOut.join('\n\n');
      ctEl.textContent = ctOut.join('\n\n');

      const ms = Math.round(performance.now() - t0);
      statusEl.textContent = `Completed passive checks on ${targets.join(', ')} in ${ms}ms.`;
      exportTxtBtn.disabled = false;
      exportJsonBtn.disabled = false;
    } finally {
      if (scanBtn) { scanBtn.disabled = false; scanBtn.textContent = 'Analyze'; }
    }
  });
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

if (exportTxtBtn) {
  exportTxtBtn.addEventListener('click', () => {
    const first = lastBatchResults[0]?.target || 'target';
    const report = [
      'Vector Lite - Passive OSINT Report',
      `Targets: ${lastBatchResults.map(r => r.target).join(', ')}`,
      `Date: ${new Date().toISOString()}`,
      '',
      '[Findings]',
      ...allFindings.map(f => `- [${f.sev}] ${f.title}: ${f.detail}${f.fix ? ' | Fix: ' + f.fix : ''}`),
      '',
      '[DNS, CAA, DNSSEC & Mail Policy]',
      dnsEl.textContent,
      '',
      '[RDAP Registration]',
      rdapEl.textContent,
      '',
      '[GeoIP & ASN]',
      geoEl.textContent,
      '',
      '[Certificate Transparency]',
      ctEl.textContent,
    ].join('\n');
    downloadBlob(`vector_lite_${first}.txt`, report, 'text/plain;charset=utf-8');
  });
}

if (exportJsonBtn) {
  exportJsonBtn.addEventListener('click', () => {
    const first = lastBatchResults[0]?.target || 'target';
    downloadBlob(`vector_lite_${first}.json`, JSON.stringify({
      tool: 'Vector Lite',
      generated: new Date().toISOString(),
      results: lastBatchResults,
    }, null, 2), 'application/json;charset=utf-8');
  });
}
