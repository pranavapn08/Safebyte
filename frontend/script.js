// ======= DOM ELEMENTS =======
const urlBtn = document.getElementById('urlBtn');
const fileBtn = document.getElementById('fileBtn');
const urlBox = document.getElementById('urlBox');
const fileBox = document.getElementById('fileBox');
const fileInput = document.getElementById('fileInput');
const chooseBtn = document.getElementById('chooseBtn');
const fileNameDisp = document.getElementById('fileName');
const dropZone = document.getElementById('dropZone');
const clearBtn = document.getElementById('clearBtn');
const queryInput = document.getElementById('query');
const scanBtn = document.getElementById('scanBtn');
const scanBtnText = document.getElementById('scanBtnText');
const scanBtnLoader = document.getElementById('scanBtnLoader');
const resultArea = document.getElementById('resultArea');

let currentMode = 'url';

// ======= MODE TOGGLE =======
urlBtn.onclick = () => {
  urlBtn.classList.add('active');
  fileBtn.classList.remove('active');
  urlBox.style.display = 'block';
  fileBox.style.display = 'none';
  currentMode = 'url';
  resultArea.innerHTML = '';
};

fileBtn.onclick = () => {
  fileBtn.classList.add('active');
  urlBtn.classList.remove('active');
  fileBox.style.display = 'block';
  urlBox.style.display = 'none';
  currentMode = 'file';
  resultArea.innerHTML = '';
};

// ======= CLEAR BUTTON =======
clearBtn.onclick = () => {
  queryInput.value = '';
  queryInput.focus();
  resultArea.innerHTML = '';
};

// ======= FILE SELECTION =======
chooseBtn.onclick = () => fileInput.click();

// ======= DRAG AND DROP =======
dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
dropZone.addEventListener('dragleave', e => { e.preventDefault(); dropZone.classList.remove('dragover'); });
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  if (e.dataTransfer.files.length > 0) {
    const file = e.dataTransfer.files[0];
    if (file.size > 10 * 1024 * 1024) {
      alert("File is too large (max 10MB)");
      return;
    }
    fileInput.files = e.dataTransfer.files;
    fileNameDisp.textContent = '📎 ' + file.name;
    // Auto-trigger scan for better UX
    handleScan();
  }
});

fileInput.onchange = () => {
  if (fileInput.files.length > 0) {
    const file = fileInput.files[0];
    if (file.size > 10 * 1024 * 1024) {
      alert("File is too large (max 10MB)");
      fileInput.value = '';
      fileNameDisp.textContent = 'No file chosen';
      return;
    }
    fileNameDisp.textContent = '📎 ' + file.name;
  }
};

// ======= LOADING STATE =======
function setLoading(on) {
  scanBtn.disabled = on;
  if (on) {
    scanBtnText.style.display = 'none';
    scanBtnLoader.style.display = 'flex';
    resultArea.innerHTML = `
      <div class="loading-card">
        <div class="loading-spinner"></div>
        <p class="loading-text">🤖 AI is verifying with Gemini...</p>
        <p class="loading-sub">This may take a few seconds</p>
      </div>`;
  } else {
    scanBtnText.style.display = 'flex';
    scanBtnLoader.style.display = 'none';
  }
}

// ======= RENDER RESULT =======
function renderResult(result, mode, originalInput) {
  let level = result.prediction || '';
  const isDanger = level.includes('Phishing') || level.includes('Malware');
  const isWarn = level.includes('Suspicious');
  const isSafe = !isDanger && !isWarn;

  const headerClass = isDanger ? 'danger-header' : isWarn ? 'warn-header' : 'safe-header';
  const scoreClass = isDanger ? 'score-danger' : isWarn ? 'score-warn' : 'score-safe';
  const icon = isDanger ? '🚨' : isWarn ? '⚠️' : '✅';
  const verdictLabel = isDanger ? 'Threat Detected'
    : isWarn ? 'Suspicious Activity'
      : 'Safe & Verified';

  const score = parseFloat(result.risk_score || 0).toFixed(1);

  let patternsHTML = '';
  if (mode === 'url' && result.important_words && result.important_words.length > 0) {
    const tags = result.important_words.map(w =>
      `<span class="pattern-tag">${escHtml(w)}</span>`
    ).join('');
    patternsHTML = `
      <div class="result-section">
        <div class="section-title">📌 ML-Detected Pattern Weights</div>
        <div class="pattern-tags">${tags}</div>
      </div>
      <div class="divider"></div>`;
  }
  if (mode === 'file' && result.scan_type === 'generic_heuristics' && result.reasons && result.reasons.length > 0) {
    const tags = result.reasons.map(r =>
      `<span class="pattern-tag">${escHtml(r)}</span>`
    ).join('');
    patternsHTML = `
      <div class="result-section">
        <div class="section-title">🧩 Static Analysis Findings</div>
        <div class="pattern-tags">${tags}</div>
      </div>
      <div class="divider"></div>`;
  } else if (mode === 'file' && result.scan_type === 'pe_ml_model' && result.technical_traits && result.technical_traits.length > 0) {
    const tags = result.technical_traits.map(t =>
      `<span class="pattern-tag">${escHtml(t)}</span>`
    ).join('');
    patternsHTML = `
      <div class="result-section">
        <div class="section-title">🛡️ PE Header Insights</div>
        <div class="pattern-tags">${tags}</div>
      </div>
      <div class="divider"></div>`;
  }

  let safeUrlHTML = '';
  if (result.suggested_url) {
    safeUrlHTML = `
      <div class="result-section">
        <div class="section-title">🔗 Safe Alternative</div>
        <div class="safe-url-box">
          <span>✅</span>
          <a href="${escHtml(result.suggested_url)}" target="_blank" rel="noopener noreferrer">${escHtml(result.suggested_url)}</a>
        </div>
      </div>
      <div class="divider"></div>`;
  }

  let hashHTML = '';
  if (mode === 'file' && result.file_hash) {
    hashHTML = `
      <div class="result-section">
        <div class="section-title">🆔 SHA-256 File Identity</div>
        <div class="hash-box">${escHtml(result.file_hash)}</div>
      </div>
      <div class="divider"></div>`;
  }

  let aiHTML = '';
  if (result.ai_explanation) {
    aiHTML = `
      <div class="result-section">
        <div class="section-title">🤖 AI Security Analyst Notes</div>
        <div class="ai-explanation-box">${escHtml(result.ai_explanation)}</div>
      </div>`;
  }

  const subtitleText = mode === 'url'
    ? escHtml(originalInput)
    : `${escHtml(originalInput)} · ${(result.file_size / 1024).toFixed(1)} KB · Entropy: ${result.entropy || 'N/A'}`;

  resultArea.innerHTML = `
    <div class="result-card">
      <div class="result-header ${headerClass}">
        <span class="verdict-icon">${icon}</span>
        <div>
          <div class="verdict-title">${escHtml(level)}</div>
          <div class="verdict-sub">${subtitleText}</div>
        </div>
        <div class="verdict-score">
          <div class="score-value ${scoreClass}">${score}<span style="font-size:1rem;font-weight:400">%</span></div>
          <div class="score-label">Risk Score</div>
        </div>
      </div>
      <div class="result-body">
        ${patternsHTML}
        ${safeUrlHTML}
        ${hashHTML}
        ${aiHTML}
      </div>
    </div>`;
}

// ======= SHOW ERROR =======
function renderError(msg) {
  resultArea.innerHTML = `
    <div class="error-card">
      <span style="font-size:1.4rem">❌</span>
      <div>
        <strong>Error</strong><br>
        <span style="font-size:0.82rem;opacity:0.8">${escHtml(msg)}</span>
      </div>
    </div>`;
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ======= MAIN SCAN ACTION =======
scanBtn.onclick = async () => {
  setLoading(true);

  try {
    let result;

    if (currentMode === 'url') {
      const url = queryInput.value.trim();
      if (!url) { renderError('Please enter a URL first.'); setLoading(false); return; }

      const resp = await fetch('http://127.0.0.1:5000/predict-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });

      result = await resp.json();
      if (result.error) throw new Error(result.error);
      renderResult(result, 'url', url);

    } else {
      if (fileInput.files.length === 0) { renderError('Please select a file first.'); setLoading(false); return; }

      const file = fileInput.files[0];
      const formData = new FormData();
      formData.append('file', file);

      const resp = await fetch('http://127.0.0.1:5000/predict-file', {
        method: 'POST',
        body: formData
      });

      result = await resp.json();
      if (result.error) throw new Error(result.error);
      renderResult(result, 'file', file.name);
    }

  } catch (err) {
    renderError(err.message || 'Could not connect to the backend. Make sure app.py is running.');
  } finally {
    setLoading(false);
  }
};

// ======= ENTER KEY SHORTCUT =======
queryInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') scanBtn.click();
});
