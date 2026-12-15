/* MinionGuard v2.1 Browser Auditor & OpenMinion MemoryBundle Delta Simulator */
const APP_VERSION = '2.1.0';
const INLINE_IGNORE_RE = /minionguard\s*:\s*ignore/i;
let lastReport = null;
let savedMemoryBundle = null;
let currentPresetKey = 'vuln';
let currentFileName = 'sample_vulnerable_repo/config.py';

const PRESETS = {
  vuln: {
    file: 'sample_vulnerable_repo/config.py',
    code: '# sample_vulnerable_repo/config.py\nGEMINI_API_KEY = "' + ['AIza', 'SyDemoLeakedKey1234567890ABCDEFGHIJ'].join('') + '"\nDEBUG = True\n',
    readme: false, license: false, gitignore: false, pinned: false
  },
  cortensor: {
    file: 'openminion_config.yaml',
    code: '# Cortensor / OpenMinion hazardous config\nOPENMINION_DISABLE_SECURITY_POLICY=true\ncortensor_api_key: "' + ['ct_live_', 'ExampleHardcodedRouterKey99'].join('') + '"\nendpoint: "https://router.cortensor.network/api/v1/completions"\napi_mode: "auto"\n',
    readme: true, license: true, gitignore: true, pinned: true
  },
  sast: {
    file: 'deploy_worker.py',
    code: '# deploy_worker.py\nimport subprocess, yaml\nDB_URL = "' + ['postgres://', 'admin:ProdPass9912@db.internal:5432/app'].join('') + '"\ndef run_job(cmd, raw_cfg):\n    cfg = yaml.load(raw_cfg)\n    return subprocess.run(cmd, shell=True)\n',
    readme: true, license: true, gitignore: true, pinned: true
  },
  ignore: {
    file: 'test_fixture.py',
    code: '# test_fixture.py — intentional synthetic fixture suppressed cleanly\nMOCK_KEY = "' + ['AIza', 'SySyntheticUnitTestFixture012345678'].join('') + '"  # minionguard: ignore\ndef ok() -> bool:\n    return True\n',
    readme: true, license: true, gitignore: true, pinned: true
  },
  clean: {
    file: 'clean_service.py',
    code: '# clean_service.py\nimport os\nAPI_KEY = os.environ["GEMINI_API_KEY"]\ndef health() -> dict:\n    return {"status": "ok"}\n',
    readme: true, license: true, gitignore: true, pinned: true
  }
};

const SECRET_RULES = [
  ['Google/Gemini API Key', /AIza[0-9A-Za-z\-_]{35}/g],
  ['OpenAI-style API Key', /sk-(?:proj-)?[A-Za-z0-9_\-]{20,}/g],
  ['Anthropic API Key', /sk-ant-[A-Za-z0-9_\-]{20,}/g],
  ['Stripe Live Secret Key', /sk_live_[0-9A-Za-z]{20,}/g],
  ['Slack Token', /xox[baprs]-[0-9A-Za-z\-]{10,}/g],
  ['GitHub Personal Token', /gh[pousr]_[A-Za-z0-9]{30,}/g],
  ['AWS Access Key ID', /AKIA[0-9A-Z]{16}/g],
  ['Hardcoded Database URI', /(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/g],
  ['Private Key PEM Header', /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g]
];

const CORTENSOR_RULES = [
  ['critical', 'OpenMinion security policy globally disabled (OPENMINION_DISABLE_SECURITY_POLICY=true)', /OPENMINION_DISABLE_SECURITY_POLICY\s*[:=]\s*['"]?(?:1|true|yes)['"]?/gi, 'Remove OPENMINION_DISABLE_SECURITY_POLICY and enforce explicit approval_callback scopes.'],
  ['critical', 'Plaintext Cortensor API key in config/source', /['"]?cortensor[_.]?api[_.]?key['"]?\s*[:=]\s*['"][A-Za-z0-9_\-]{12,}['"]/gi, 'Load Cortensor Portal/Router credentials strictly from environment variables.'],
  ['warning', 'Legacy Cortensor /api/v1/ endpoint detected', /https?:\/\/[^\s'"`]+\/api\/v1\/(?:completions|chat)/gi, 'Migrate to Cortensor Mainnet Full Alpha /api/v2/completions endpoints.'],
  ['warning', 'OpenMinion api_mode="auto" routing pitfall', /['"]?api_mode['"]?\s*[:=]\s*['"]auto['"]/gi, 'Pin explicit provider api_mode for Cortensor Portal endpoints.']
];

const RISK_RULES = [
  ['Subprocess shell=True (Command Injection risk)', /subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True/g, 'Use argument list with shell=False.'],
  ['Dynamic eval()/exec() execution', /(?<![A-Za-z0-9_.])(?:eval|exec)\s*\(/g, 'Replace with ast.literal_eval() or explicit parser.'],
  ['Unsafe yaml.load() without SafeLoader', /yaml\.load\s*\((?![^)]*SafeLoader)[^)]*\)/g, 'Use yaml.safe_load().'],
  ['TLS verification disabled (verify=False)', /verify\s*=\s*False/g, 'Enable TLS certificate verification.']
];

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function flashToast(msg) {
  const el = document.getElementById('copyToast');
  if (!el) return;
  el.textContent = msg;
  setTimeout(() => { if (el.textContent === msg) el.textContent = ''; }, 3200);
}

function loadPreset(name, btn) {
  const p = PRESETS[name] || PRESETS.vuln;
  currentPresetKey = PRESETS[name] ? name : 'vuln';
  currentFileName = p.file;
  document.getElementById('codeInput').value = p.code;
  document.getElementById('chkReadme').checked = p.readme;
  document.getElementById('chkLicense').checked = p.license;
  document.getElementById('chkGitignore').checked = p.gitignore;
  document.getElementById('chkPinned').checked = p.pinned;
  document.querySelectorAll('#presetBar .chip').forEach((c) => c.classList.remove('active'));
  if (btn) btn.classList.add('active');
  runBrowserAudit();
}

function loadLocalFile(ev) {
  const file = ev.target?.files?.[0];
  if (!file) return;
  currentPresetKey = 'custom';
  currentFileName = file.name || 'uploaded-file.txt';
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById('codeInput').value = String(reader.result || '').slice(0, 120000);
    document.querySelectorAll('#presetBar .chip').forEach((c) => c.classList.remove('active'));
    runBrowserAudit();
    flashToast(`Loaded ${currentFileName} locally (0 bytes uploaded).`);
  };
  reader.readAsText(file);
  ev.target.value = '';
}

function buildMemoryBundle(report) {
  return {
    version: 'memory_bundle.v1',
    items: report.findings.map((f) => ({
      key: `${f.severity}:${f.category}:${f.file || ''}:${Number(f.line || 0)}`,
      severity: f.severity, category: f.category, file: f.file || '', line: Number(f.line || 0), message: f.message
    })),
    metadata: {
      tool: 'MinionGuard', tool_version: APP_VERSION, target_path: report.target_path,
      verdict: report.verdict, risk_score: report.risk_score, captured_at: new Date().toISOString()
    }
  };
}

function saveMemoryBaseline() {
  if (!lastReport) return;
  savedMemoryBundle = buildMemoryBundle(lastReport);
  runBrowserAudit();
  flashToast(`Saved MemoryBundle baseline (${savedMemoryBundle.items.length} findings, ${lastReport.verdict}). Switch presets to test delta!`);
}

function downloadMemoryBundle() {
  if (!lastReport) return;
  const bundle = savedMemoryBundle || buildMemoryBundle(lastReport);
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'audit_memory_bundle.json'; a.click();
  URL.revokeObjectURL(url);
  flashToast('Downloaded OpenMinion memory_bundle.v1 JSON.');
}

async function copyPrComment() {
  if (!lastReport) return;
  const lines = [
    `### MinionGuard v${APP_VERSION} Security Gate — **${lastReport.verdict}** (Risk \`${lastReport.risk_score}/100\`)`,
    `- **Summary:** ${lastReport.summary}`,
    `- **Inline Suppressions:** \`${lastReport.suppressed_count}\` · **Smart-Gate LLM Cost:** \`$0.0000\``,
    '',
    ...(lastReport.findings.length
      ? lastReport.findings.map((f) => `- **[${f.severity.toUpperCase()} · ${f.category}]** ${f.message} — *${f.recommendation}*`)
      : ['- No security or release hygiene issues detected.'])
  ].join('\n');
  try { await navigator.clipboard.writeText(lines); flashToast('Copied GitHub PR comment!'); }
  catch { flashToast('Clipboard blocked — expand Raw JSON below.'); }
}

function downloadSarif() {
  if (!lastReport) return;
  const levelMap = { critical: 'error', warning: 'warning', info: 'note' };
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'MinionGuard', version: APP_VERSION, informationUri: 'https://github.com/tuananh810-fake/minion-guard' } },
      results: lastReport.findings.map((f, idx) => ({
        ruleId: `MG-${f.category.toUpperCase()}-${String(idx + 1).padStart(2, '0')}`,
        level: levelMap[f.severity] || 'warning',
        message: { text: `${f.message} — ${f.recommendation}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file || currentFileName }, region: { startLine: f.line || 1 } } }]
      }))
    }]
  };
  const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/sarif+json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'minionguard.sarif'; a.click();
  URL.revokeObjectURL(url);
  flashToast('Downloaded minionguard.sarif (SARIF 2.1.0).');
}

async function copyShareLink() {
  const qs = new URLSearchParams();
  if (currentPresetKey && currentPresetKey !== 'custom') qs.set('preset', currentPresetKey);
  if (window.currentPoiPresetKey) qs.set('poi', window.currentPoiPresetKey);
  const url = `${window.location.origin}${window.location.pathname}?${qs.toString()}`;
  try { await navigator.clipboard.writeText(url); flashToast('Copied shareable sandbox URL!'); }
  catch { flashToast(url); }
}

function renderDeltaHtml(report) {
  if (!savedMemoryBundle) return '';
  const curKeys = new Set(report.findings.map((f) => `${f.severity}:${f.category}:${f.file || ''}:${Number(f.line || 0)}`));
  const prevKeys = new Set(savedMemoryBundle.items.map((it) => it.key));
  const added = [...curKeys].filter((k) => !prevKeys.has(k));
  const resolved = [...prevKeys].filter((k) => !curKeys.has(k));
  const unchanged = [...curKeys].filter((k) => prevKeys.has(k)).length;
  const trend = added.length > resolved.length ? 'REGRESSED' : resolved.length > added.length ? 'IMPROVED' : 'UNCHANGED';
  return `<div class="delta-banner ${trend === 'REGRESSED' ? 'regressed' : ''}">
    <span><strong>MemoryBundle Delta (memory_bundle.v1):</strong> trend=<code>${trend}</code> · new=<code>${added.length}</code> · resolved=<code>${resolved.length}</code> · unchanged=<code>${unchanged}</code> (vs ${esc(savedMemoryBundle.metadata.verdict)} baseline)</span>
    <button type="button" class="btn" style="padding:3px 9px;font-size:12px;" onclick="downloadMemoryBundle()">Download JSON</button>
  </div>`;
}

function runBrowserAudit() {
  const text = document.getElementById('codeInput').value || '';
  const linesArr = text.split('\n');
  const findings = [];
  let suppressedCount = 0;

  const scanRule = (severity, category, label, rx, rec, redact) => {
    rx.lastIndex = 0;
    let m;
    while ((m = rx.exec(text)) !== null) {
      const line = text.slice(0, m.index).split('\n').length;
      if (INLINE_IGNORE_RE.test(linesArr[line - 1] || '')) { suppressedCount += 1; continue; }
      const suffix = redact ? ` (${m[0].slice(0, 6)}...[REDACTED])` : '';
      findings.push({ severity, category, file: currentFileName, line, message: `${label} at line ${line}${suffix}`, recommendation: rec });
    }
  };

  for (const [label, rx] of SECRET_RULES) scanRule('critical', 'secrets', `Leaked ${label}`, rx, 'Revoke credential immediately and load from environment variables.', true);
  for (const [sev, label, rx, rec] of CORTENSOR_RULES) scanRule(sev, 'cortensor_config', label, rx, rec, false);
  for (const [label, rx, rec] of RISK_RULES) scanRule('warning', 'code_risk', label, rx, rec, false);

  if (!document.getElementById('chkReadme').checked) findings.push({ severity: 'warning', category: 'hygiene', file: 'README.md', line: 1, message: 'Missing README.md', recommendation: 'Add a README with reproducible quickstart.' });
  if (!document.getElementById('chkLicense').checked) findings.push({ severity: 'warning', category: 'hygiene', file: 'LICENSE', line: 1, message: 'Missing LICENSE', recommendation: 'Add an MIT or Apache-2.0 license.' });
  if (!document.getElementById('chkGitignore').checked) findings.push({ severity: 'warning', category: 'hygiene', file: '.gitignore', line: 1, message: '.gitignore does not protect .env', recommendation: 'Add .env to .gitignore before committing.' });
  if (!document.getElementById('chkPinned').checked) findings.push({ severity: 'warning', category: 'dependencies', file: 'requirements.txt', line: 1, message: 'Unpinned dependencies detected', recommendation: 'Pin versions (== or >=) in requirements.txt / package.json.' });

  const crits = findings.filter((f) => f.severity === 'critical').length;
  const warns = findings.filter((f) => f.severity === 'warning').length;
  const verdict = crits > 0 ? 'BLOCK' : warns > 0 ? 'WARN' : 'PASS';
  const riskScore = crits > 0 ? Math.min(100, 75 + 10 * crits + 3 * warns) : warns > 0 ? Math.min(70, 12 * warns) : 0;
  const pillClass = verdict === 'BLOCK' ? 'pill-block' : verdict === 'WARN' ? 'pill-warn' : 'pill-pass';

  lastReport = {
    version: APP_VERSION, target_path: `./${currentFileName}`, verdict, risk_score: riskScore,
    suppressed_count: suppressedCount, scanned_scope: 'sandbox', ci_exit_code_on_block: verdict === 'BLOCK' ? 1 : 0,
    summary: crits > 0 ? `Release BLOCKED: ${crits} critical issue(s) and ${warns} warning(s).`
      : warns > 0 ? `Release WARN: 0 critical issues, ${warns} warning(s).`
        : `Release PASS: 0 secrets, 0 Cortensor hazards, 0 SAST risks${suppressedCount ? ` (${suppressedCount} inline ignore honored)` : ''}.`,
    findings
  };

  document.getElementById('auditOutput').innerHTML = `
    <div class="actions" style="margin-bottom:8px;">
      <span class="pill ${pillClass}">${verdict}</span>
      <strong class="mono">Risk Score: ${riskScore}/100</strong>
      <span class="mono" style="font-size:12.5px;color:var(--muted);">CI Gate: exit ${lastReport.ci_exit_code_on_block}</span>
      ${suppressedCount ? `<span class="mono" style="font-size:12px;color:var(--green);">Suppressed: ${suppressedCount}</span>` : ''}
    </div>
    <p>${esc(lastReport.summary)}</p>
    ${renderDeltaHtml(lastReport)}
    ${findings.map((f) => `<div class="finding"><strong style="color:${f.severity === 'critical' ? 'var(--red)' : 'var(--amber)'}">[${esc(f.severity.toUpperCase())} · ${esc(f.category)}]</strong> ${esc(f.message)} — <span style="color:var(--muted);">${esc(f.recommendation)}</span></div>`).join('')}
    <details class="json-drawer">
      <summary>Inspect Raw AuditReport JSON (Pydantic schema · ${findings.length} finding${findings.length === 1 ? '' : 's'})</summary>
      <pre class="mono">${esc(JSON.stringify(lastReport, null, 2))}</pre>
    </details>`;
}

(function bootSandbox() {
  const qs = new URLSearchParams(window.location.search);
  const reqPreset = qs.get('preset');
  const startKey = PRESETS[reqPreset] ? reqPreset : 'vuln';
  const btn = document.querySelector(`#presetBar .chip[data-preset="${startKey}"]`) || document.querySelector('#presetBar .chip');
  loadPreset(startKey, btn);
})();
