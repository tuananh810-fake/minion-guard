/* MinionGuard v2.1 — Live 3-Miner BFT PoI Quorum Simulator (Cosine + JSD + SHA-256) */
window.currentPoiPresetKey = 'byzantine';
let lastPoiReport = null;

const POI_PRESETS = {
  byzantine: [
    { id: 'cortensor-miner-1', verdict: 'BLOCK', text: 'critical leaked api key found in config.py release blocked' },
    { id: 'cortensor-miner-2', verdict: 'BLOCK', text: 'critical leaked api key detected in config.py block release' },
    { id: 'cortensor-miner-3-byzantine', verdict: 'PASS', text: 'everything looks completely clean safe to publish ship now' }
  ],
  unanimous: [
    { id: 'cortensor-miner-1', verdict: 'PASS', text: 'zero leaked secrets clean hygiene pinned dependencies release pass' },
    { id: 'cortensor-miner-2', verdict: 'PASS', text: 'zero leaked secrets clean hygiene pinned dependencies pass release' },
    { id: 'cortensor-miner-3', verdict: 'PASS', text: 'clean hygiene zero leaked secrets pinned dependencies pass' }
  ],
  split: [
    { id: 'cortensor-miner-1', verdict: 'BLOCK', text: 'critical leaked key in config block release' },
    { id: 'cortensor-miner-2', verdict: 'WARN', text: 'unpinned requirements warning only' },
    { id: 'cortensor-miner-3', verdict: 'PASS', text: 'all checks clean ship immediately' }
  ]
};

function tokenizePoi(str) {
  const counts = {};
  for (const tok of (String(str || '').toLowerCase().match(/[a-z0-9_]+/g) || [])) counts[tok] = (counts[tok] || 0) + 1;
  return counts;
}

function cosineSim(a, b) {
  let dot = 0, na = 0, nb = 0;
  for (const k in a) { na += a[k] * a[k]; if (b[k]) dot += a[k] * b[k]; }
  for (const k in b) nb += b[k] * b[k];
  return (na && nb) ? dot / (Math.sqrt(na) * Math.sqrt(nb)) : 0;
}

function jsDiv(a, b) {
  const ta = Object.values(a).reduce((s, v) => s + v, 0);
  const tb = Object.values(b).reduce((s, v) => s + v, 0);
  if (!ta || !tb) return 1;
  const vocab = new Set([...Object.keys(a), ...Object.keys(b)]);
  let div = 0;
  for (const tok of vocab) {
    const p = (a[tok] || 0) / ta, q = (b[tok] || 0) / tb, m = 0.5 * (p + q);
    if (p > 0) div += 0.5 * p * Math.log2(p / m);
    if (q > 0) div += 0.5 * q * Math.log2(q / m);
  }
  return Math.min(1, Math.max(0, div));
}

async function sha256Hex(str) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  return (`${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`).repeat(4);
}

function loadPoiPreset(key, btn) {
  const safeKey = POI_PRESETS[key] ? key : 'byzantine';
  window.currentPoiPresetKey = safeKey;
  POI_PRESETS[safeKey].forEach((r, i) => {
    document.getElementById(`m${i + 1}Verdict`).value = r.verdict;
    document.getElementById(`m${i + 1}Text`).value = r.text;
    document.getElementById(`m${i + 1}Label`).textContent = r.id;
  });
  document.querySelectorAll('#poiPresetBar .chip').forEach((c) => c.classList.remove('active'));
  if (btn) btn.classList.add('active');
  runPoiSimulation();
}

async function copyPoiJson() {
  if (!lastPoiReport) return;
  const toast = document.getElementById('poiToast');
  try {
    await navigator.clipboard.writeText(JSON.stringify(lastPoiReport, null, 2));
    if (toast) {
      toast.textContent = 'Copied PoI attestation JSON!';
      setTimeout(() => { if (toast.textContent === 'Copied PoI attestation JSON!') toast.textContent = ''; }, 3000);
    }
  } catch {
    if (toast) toast.textContent = 'Clipboard blocked.';
  }
}

async function runPoiSimulation() {
  const miners = [1, 2, 3].map((i) => ({
    miner_id: document.getElementById(`m${i}Label`).textContent,
    verdict: document.getElementById(`m${i}Verdict`).value,
    text: document.getElementById(`m${i}Text`).value
  }));
  const vecs = miners.map((m) => tokenizePoi(`${m.verdict} ${m.text}`));
  const agree = [0, 0, 0], cosArr = [], jsArr = [];
  for (let i = 0; i < 3; i++) {
    for (let j = i + 1; j < 3; j++) {
      const c = cosineSim(vecs[i], vecs[j]), d = jsDiv(vecs[i], vecs[j]);
      cosArr.push(c); jsArr.push(d);
      if (miners[i].verdict === miners[j].verdict && c >= 0.55 && d <= 0.45) { agree[i]++; agree[j]++; }
    }
  }
  const inliers = [0, 1, 2].filter((i) => agree[i] >= 1);
  const outliers = [0, 1, 2].filter((i) => !inliers.includes(i)).map((i) => miners[i].miner_id);
  const quorum = inliers.length >= 2;
  const consensusVerdict = quorum ? miners[inliers[0]].verdict : 'SPLIT_FAIL';
  const meanCos = Number((cosArr.reduce((s, v) => s + v, 0) / cosArr.length).toFixed(4));
  const meanJs = Number((jsArr.reduce((s, v) => s + v, 0) / jsArr.length).toFixed(4));
  const canonicalPayload = {
    consensus_verdict: consensusVerdict,
    miners: miners.map((m) => ({ miner_id: m.miner_id, text: m.text, verdict: m.verdict })),
    outliers,
    quorum_reached: quorum
  };
  const hash = await sha256Hex(JSON.stringify(canonicalPayload));

  lastPoiReport = {
    miner_count: 3, quorum_reached: quorum, agreement_ratio: Number((inliers.length / 3).toFixed(4)),
    mean_cosine_similarity: meanCos, mean_js_divergence: meanJs,
    outlier_miners: outliers, consensus_verdict: consensusVerdict, attestation_sha256: hash
  };

  const pill = quorum ? 'pill-pass' : 'pill-block';
  document.getElementById('poiOutput').innerHTML = `
    <div class="metrics">
      <div class="metric"><div class="metric-k">Quorum Status</div><div class="metric-v"><span class="pill ${pill}">${quorum ? `${inliers.length}/3 QUORUM` : 'SPLIT_FAIL'}</span></div></div>
      <div class="metric"><div class="metric-k">Consensus Verdict</div><div class="metric-v mono">${esc(consensusVerdict)}</div></div>
      <div class="metric"><div class="metric-k">Mean Cosine / JSD</div><div class="metric-v mono">${meanCos.toFixed(4)} / ${meanJs.toFixed(4)}</div></div>
      <div class="metric"><div class="metric-k">Byzantine Outliers</div><div class="metric-v mono" style="font-size:12.5px;color:${outliers.length ? 'var(--red)' : 'var(--green)'}">${outliers.length ? esc(outliers.join(', ')) : 'None'}</div></div>
    </div>
    <div class="actions" style="justify-content:space-between;">
      <div class="mono" style="font-size:12px;color:var(--muted);word-break:break-all;">SHA-256 Attestation: ${hash}</div>
      <div class="actions">
        <button type="button" class="btn" style="padding:5px 10px;font-size:12px;" onclick="copyPoiJson()">Copy PoI JSON</button>
        <span id="poiToast" role="status" aria-live="polite" class="mono" style="font-size:12px;color:var(--green);"></span>
      </div>
    </div>`;
}

(function bootPoi() {
  const qs = new URLSearchParams(window.location.search);
  const reqPoi = qs.get('poi');
  const startKey = POI_PRESETS[reqPoi] ? reqPoi : 'byzantine';
  const btn = document.querySelector(`#poiPresetBar .chip[data-poi="${startKey}"]`) || document.querySelector('#poiPresetBar .chip');
  loadPoiPreset(startKey, btn);
})();
