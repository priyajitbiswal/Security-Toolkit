/**
 * Security Toolkit — Cyber Terminal Frontend Engine
 * Handles terminal emulation, command parsing, API execution, dynamic workbenches, and test suite runners.
 */

// Global State
const state = {
  activeTab: 'terminal',
  activeTool: 'password',
  toolsCatalog: {},
  commandHistory: [],
  historyIndex: -1,
  scanlinesActive: true,
  runningCommand: false,
};

// Known toolkit command completions
const AUTOCOMPLETE_COMMANDS = [
  'password', 'password -g', 'password "TestPass123" -j',
  'email', 'email user@example.com -j', 'email test@mailinator.com -j',
  'url', 'url https://example.com -j', 'url http://goog1e.com -j', 'url https://httpbin.org -f -j',
  'file hash', 'file hash main.py -j', 'file hash main.py -a md5 -j',
  'file create-baseline', 'file verify', 'file verify . -j',
  '2fa generate-codes', '2fa generate-codes -n 5', '2fa totp', '2fa totp JBSWY3DPEHPK3PXP',
  'base64 encode', 'base64 encode "hello" -j', 'base64 decode', 'base64 decode "aGVsbG8=" -j',
  'secret scan', 'secret scan main.py -j', 'secret scan -t',
  'jwt decode', 'jwt decode "eyJ..." -j',
  'uuid', 'uuid -n 5 -j', 'uuid -n 1 -j',
  'random', 'random -l 32 -c hex -j', 'random -l 16 -c url-safe -j',
  'cert', 'cert example.com -j', 'cert google.com -j',
  'whois', 'whois example.com -j',
  'ip', 'ip 8.8.8.8 -j', 'ip 127.0.0.1 -j',
  'qr generate', 'qr generate "https://example.com" -o qr.png', 'qr decode',
  'username', 'username admin -j', 'username testuser123 -j',
  'help', 'clear', 'tools', 'tests', 'status'
];

// Document Ready Initialization
document.addEventListener('DOMContentLoaded', () => {
  initClock();
  initNavTabs();
  initCrtToggle();
  initTerminal();
  initWorkbenches();
  initTestSuite();
  fetchToolsCatalog();
});

/* ==========================================================================
   SYSTEM CLOCK & HEADER
   ========================================================================== */
function initClock() {
  const clockEl = document.getElementById('systemClock');
  function update() {
    const now = new Date();
    clockEl.textContent = now.toUTCString().split(' ')[4] + ' UTC';
  }
  update();
  setInterval(update, 1000);
}

function initCrtToggle() {
  const toggleBtn = document.getElementById('toggleScanlines');
  toggleBtn.addEventListener('click', () => {
    state.scanlinesActive = !state.scanlinesActive;
    document.body.classList.toggle('crt-scanlines', state.scanlinesActive);
    showToast(state.scanlinesActive ? 'CRT FX: ON' : 'CRT FX: OFF');
  });
}

function initNavTabs() {
  const navTabs = document.querySelectorAll('.nav-tab');
  navTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const targetId = tab.dataset.tab;
      switchTab(targetId);
    });
  });
}

function switchTab(tabId) {
  state.activeTab = tabId;
  
  // Update tab buttons
  document.querySelectorAll('.nav-tab').forEach(t => {
    const isTarget = t.dataset.tab === tabId;
    t.classList.toggle('active', isTarget);
    t.setAttribute('aria-selected', isTarget ? 'true' : 'false');
  });

  // Update view panels
  document.querySelectorAll('.view-panel').forEach(panel => {
    panel.classList.toggle('active', panel.id === `view-${tabId}`);
  });

  if (tabId === 'terminal') {
    setTimeout(() => document.getElementById('terminalInput').focus(), 50);
  }
}

/* ==========================================================================
   TERMINAL SHELL ENGINE
   ========================================================================== */
function initTerminal() {
  const inputEl = document.getElementById('terminalInput');
  const executeBtn = document.getElementById('executeBtn');
  const clearBtn = document.getElementById('clearTerminalBtn');
  const copyBtn = document.getElementById('copyTerminalBtn');
  const quickChips = document.getElementById('quickChips');

  // Input Key Handling
  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleTerminalSubmit();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      navigateHistory(-1);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      navigateHistory(1);
    } else if (e.key === 'Tab') {
      e.preventDefault();
      applyAutocomplete();
    } else if (e.key === 'l' && e.ctrlKey) {
      e.preventDefault();
      clearTerminal();
    }
  });

  inputEl.addEventListener('input', () => {
    updateAutocompleteHint();
  });

  executeBtn.addEventListener('click', handleTerminalSubmit);
  clearBtn.addEventListener('click', clearTerminal);
  copyBtn.addEventListener('click', copyTerminalLog);

  // Quick Chips Click Delegation
  quickChips.addEventListener('click', (e) => {
    const chip = e.target.closest('.chip');
    if (chip && chip.dataset.cmd) {
      inputEl.value = chip.dataset.cmd;
      handleTerminalSubmit();
    }
  });
}

function updateAutocompleteHint() {
  const inputEl = document.getElementById('terminalInput');
  const hintEl = document.getElementById('autocompleteHint');
  const val = inputEl.value;

  if (!val.trim()) {
    hintEl.textContent = '';
    return;
  }

  const match = AUTOCOMPLETE_COMMANDS.find(c => c.startsWith(val.toLowerCase()) && c !== val.toLowerCase());
  if (match) {
    hintEl.textContent = val + match.slice(val.length);
  } else {
    hintEl.textContent = '';
  }
}

function applyAutocomplete() {
  const inputEl = document.getElementById('terminalInput');
  const hintEl = document.getElementById('autocompleteHint');
  if (hintEl.textContent) {
    inputEl.value = hintEl.textContent;
    hintEl.textContent = '';
  }
}

function navigateHistory(direction) {
  if (state.commandHistory.length === 0) return;
  const inputEl = document.getElementById('terminalInput');

  state.historyIndex += direction;
  if (state.historyIndex < 0) {
    state.historyIndex = 0;
  } else if (state.historyIndex >= state.commandHistory.length) {
    state.historyIndex = state.commandHistory.length;
    inputEl.value = '';
    return;
  }

  inputEl.value = state.commandHistory[state.historyIndex] || '';
  updateAutocompleteHint();
}

async function handleTerminalSubmit() {
  const inputEl = document.getElementById('terminalInput');
  const cmd = inputEl.value.trim();
  if (!cmd || state.runningCommand) return;

  // Add to history
  state.commandHistory.push(cmd);
  state.historyIndex = state.commandHistory.length;
  inputEl.value = '';
  document.getElementById('autocompleteHint').textContent = '';

  // Internal Commands Check
  const lowerCmd = cmd.toLowerCase();
  if (lowerCmd === 'clear' || lowerCmd === 'cls') {
    clearTerminal();
    return;
  }
  if (lowerCmd === 'help') {
    renderTerminalHelp();
    return;
  }
  if (lowerCmd === 'tools') {
    switchTab('workbenches');
    return;
  }
  if (lowerCmd === 'tests') {
    switchTab('tests');
    return;
  }

  // Tokenize arguments for subprocess execution
  const args = tokenizeArguments(cmd);
  
  // Render command line prompt entry
  const entryEl = createCommandEntry(cmd);
  const outputsContainer = document.getElementById('commandOutputs');
  outputsContainer.appendChild(entryEl);
  scrollTerminalToBottom();

  state.runningCommand = true;
  const startTime = performance.now();

  try {
    const response = await fetch('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ args })
    });

    const elapsed = Math.round(performance.now() - startTime);
    const data = await response.json();

    const outputBlock = entryEl.querySelector('.cmd-output');
    const badgeEl = entryEl.querySelector('.cmd-badge');

    if (response.ok) {
      badgeEl.textContent = `EXIT: ${data.exit_code} (${elapsed}ms)`;
      badgeEl.className = `cmd-badge ${data.exit_code === 0 ? 'success' : 'error'}`;
      outputBlock.textContent = data.output || '(Command completed with no stdout output)';
    } else {
      badgeEl.textContent = `ERROR (${elapsed}ms)`;
      badgeEl.className = 'cmd-badge error';
      outputBlock.textContent = `Error: ${data.error || 'Server error occurred'}`;
    }
  } catch (err) {
    const outputBlock = entryEl.querySelector('.cmd-output');
    const badgeEl = entryEl.querySelector('.cmd-badge');
    badgeEl.textContent = 'NET_ERR';
    badgeEl.className = 'cmd-badge error';
    outputBlock.textContent = `Failed to connect to backend server: ${err.message}`;
  } finally {
    state.runningCommand = false;
    scrollTerminalToBottom();
  }
}

function createCommandEntry(cmd) {
  const div = document.createElement('div');
  div.className = 'cmd-entry';
  div.innerHTML = `
    <div class="cmd-line">
      <span class="cmd-prompt">root@sec-toolkit:~#</span>
      <span class="cmd-text">${escapeHtml(cmd)}</span>
      <span class="cmd-badge">RUNNING...</span>
    </div>
    <pre class="cmd-output">Executing command in isolated subprocess...</pre>
  `;
  return div;
}

function renderTerminalHelp() {
  const outputsContainer = document.getElementById('commandOutputs');
  const div = document.createElement('div');
  div.className = 'cmd-entry';
  div.innerHTML = `
    <div class="cmd-line">
      <span class="cmd-prompt">root@sec-toolkit:~#</span>
      <span class="cmd-text">help</span>
      <span class="cmd-badge success">SYSTEM HELP</span>
    </div>
    <pre class="cmd-output">
SECURITY TOOLKIT — BUILT-IN COMMANDS &amp; MODULES

AVAILABLE MODULES:
  password &lt;pass&gt; [-g] [-j]       Password strength auditor &amp; generator
  email &lt;address&gt; [-j]            Email validator, disposable &amp; typo checker
  url &lt;target&gt; [-f] [-j]          URL phishing &amp; homoglyph analyzer
  file &lt;hash|baseline|verify&gt;     File integrity &amp; directory baseline tool
  2fa &lt;generate-codes|totp&gt;       2FA backup codes &amp; RFC 6238 TOTP engine
  base64 &lt;encode|decode&gt;          UTF-8 Base64 conversion tool
  secret scan &lt;file|-t text&gt;      Credential &amp; API key leak detector
  jwt decode &lt;token&gt; [-j]         JWT claim inspector &amp; expiry auditor
  uuid [-n count] [-j]            RFC 4122 Version 4 UUID generator
  random [-l len] [-c set] [-j]   Cryptographic random token generator
  cert &lt;domain&gt; [-j]              SSL/TLS X.509 certificate inspector
  whois &lt;domain&gt; [-j]             Domain WHOIS registration registry lookup
  ip &lt;ip_address&gt; [-j]            IP geolocation &amp; ISP network intelligence
  qr &lt;generate|decode&gt;            QR code renderer &amp; security scanner
  username &lt;username&gt; [-j]        OSINT multi-platform availability checker

TERMINAL SHORTCUTS:
  clear, cls                      Clear terminal screen (or Ctrl+L)
  tools                           Switch to Visual Workbenches view
  tests                           Switch to Test Suite view
  Tab                             Autocomplete command suggestion
  Up / Down                       Traverse command history buffer
    </pre>
  `;
  outputsContainer.appendChild(div);
  scrollTerminalToBottom();
}

function clearTerminal() {
  document.getElementById('commandOutputs').innerHTML = '';
  showToast('Terminal cleared');
}

function copyTerminalLog() {
  const outputs = document.getElementById('commandOutputs').innerText;
  navigator.clipboard.writeText(outputs).then(() => {
    showToast('Terminal log copied to clipboard');
  }).catch(() => {
    showToast('Failed to copy to clipboard');
  });
}

function scrollTerminalToBottom() {
  const body = document.getElementById('terminalBody');
  body.scrollTop = body.scrollHeight;
}

/* ==========================================================================
   VISUAL WORKBENCHES ENGINE
   ========================================================================== */
function initWorkbenches() {
  const toolItems = document.querySelectorAll('.tool-item');
  const searchInput = document.getElementById('toolSearchInput');
  const wbForm = document.getElementById('wbForm');
  const clearBtn = document.getElementById('wbClearBtn');
  const copyResultBtn = document.getElementById('wbCopyResultBtn');
  const btnFormatted = document.getElementById('btnViewFormatted');
  const btnJson = document.getElementById('btnViewJson');

  // Sidebar Tool Selection
  toolItems.forEach(item => {
    item.addEventListener('click', () => {
      const toolKey = item.dataset.tool;
      selectWorkbenchTool(toolKey);
    });
  });

  // Sidebar Tool Search Filter
  searchInput.addEventListener('input', () => {
    const q = searchInput.value.toLowerCase();
    toolItems.forEach(item => {
      const name = item.querySelector('.tool-name').textContent.toLowerCase();
      item.style.display = name.includes(q) ? 'flex' : 'none';
    });
  });

  // Form Submit
  wbForm.addEventListener('submit', (e) => {
    e.preventDefault();
    executeWorkbenchTool();
  });

  clearBtn.addEventListener('click', () => {
    wbForm.reset();
  });

  copyResultBtn.addEventListener('click', () => {
    const stdout = document.getElementById('wbStdoutBlock').textContent;
    navigator.clipboard.writeText(stdout).then(() => {
      showToast('Result copied to clipboard');
    });
  });

  // Output View Switcher
  btnFormatted.addEventListener('click', () => {
    btnFormatted.classList.add('active');
    btnJson.classList.remove('active');
    document.getElementById('wbFormattedView').classList.remove('hidden');
    document.getElementById('wbJsonView').classList.add('hidden');
  });

  btnJson.addEventListener('click', () => {
    btnJson.classList.add('active');
    btnFormatted.classList.remove('active');
    document.getElementById('wbJsonView').classList.remove('hidden');
    document.getElementById('wbFormattedView').classList.add('hidden');
  });
}

async function fetchToolsCatalog() {
  try {
    const res = await fetch('/api/tools');
    if (res.ok) {
      state.toolsCatalog = await res.json();
    }
  } catch (e) {
    console.warn('Failed to fetch dynamic catalog, using client defaults.');
  }
  // Initialize with the default tool
  selectWorkbenchTool('password');
}

function selectWorkbenchTool(toolKey) {
  state.activeTool = toolKey;

  // Update sidebar active class
  document.querySelectorAll('.tool-item').forEach(el => {
    el.classList.toggle('active', el.dataset.tool === toolKey);
  });

  const toolMeta = state.toolsCatalog[toolKey];
  if (!toolMeta) return;

  // Update Header Elements
  document.getElementById('wbBadge').textContent = toolMeta.category.toUpperCase();
  document.getElementById('wbTitle').textContent = toolMeta.name;
  document.getElementById('wbDescription').textContent = toolMeta.description;

  // Render Preset Buttons
  const presetContainer = document.getElementById('wbPresetButtons');
  presetContainer.innerHTML = '';
  (toolMeta.commands || []).forEach(cmdPreset => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'preset-btn';
    btn.textContent = cmdPreset.label;
    btn.addEventListener('click', () => {
      loadPreset(toolKey, cmdPreset.args);
    });
    presetContainer.appendChild(btn);
  });

  // Render Form Fields
  renderFormFields(toolKey, toolMeta.fields || []);

  // Reset Results Panel
  document.getElementById('wbStdoutBlock').textContent = 'Ready to execute. Modify parameters or click a preset above.';
  document.getElementById('wbJsonBlock').textContent = '';
  document.getElementById('wbImageView').classList.add('hidden');
}

function renderFormFields(toolKey, fields) {
  const container = document.getElementById('wbFormFields');
  container.innerHTML = '';

  fields.forEach(field => {
    const group = document.createElement('div');
    group.className = `form-group ${field.type === 'textarea' ? 'full-width' : ''}`;

    if (field.type === 'checkbox') {
      group.innerHTML = `
        <label class="form-checkbox-label">
          <input type="checkbox" name="${field.name}" class="form-checkbox" ${field.default ? 'checked' : ''}>
          <span>${field.label}</span>
        </label>
      `;
    } else if (field.type === 'select') {
      const optionsHtml = (field.options || []).map(opt => `<option value="${opt}">${opt}</option>`).join('');
      group.innerHTML = `
        <label class="form-label">${field.label}</label>
        <select name="${field.name}" class="form-select">${optionsHtml}</select>
      `;
    } else if (field.type === 'textarea') {
      group.innerHTML = `
        <label class="form-label">${field.label}</label>
        <textarea name="${field.name}" class="form-textarea" placeholder="${field.placeholder || ''}">${field.default || ''}</textarea>
      `;
    } else {
      group.innerHTML = `
        <label class="form-label">${field.label}</label>
        <input type="${field.type || 'text'}" name="${field.name}" class="form-input" placeholder="${field.placeholder || ''}" value="${field.default || ''}">
      `;
    }
    container.appendChild(group);
  });
}

function loadPreset(toolKey, args) {
  // Execute the preset directly through the backend runner
  executeRawArgs(args);
}

async function executeWorkbenchTool() {
  const form = document.getElementById('wbForm');
  const formData = new FormData(form);
  const toolKey = state.activeTool;
  const args = [toolKey];

  // Construct CLI arguments based on active module form values
  if (toolKey === 'password') {
    if (formData.get('generate') === 'on') {
      args.push('-g');
    } else {
      const pwd = formData.get('password') || 'TestPassword123!';
      args.push(pwd, '-j');
    }
  } else if (toolKey === 'email') {
    const email = formData.get('email') || 'user@example.com';
    args.push(email, '-j');
  } else if (toolKey === 'url') {
    const url = formData.get('url') || 'https://example.com';
    args.push(url);
    if (formData.get('follow_redirects') === 'on') args.push('-f');
    args.push('-j');
  } else if (toolKey === 'file') {
    const action = formData.get('action') || 'hash';
    const path = formData.get('path') || 'main.py';
    const alg = formData.get('algorithm') || 'sha256';
    args.push(action, path, '-a', alg, '-j');
  } else if (toolKey === '2fa') {
    const action = formData.get('twofa_action') || 'generate-codes';
    args.push(action);
    if (action === 'totp') {
      args.push(formData.get('secret') || 'JBSWY3DPEHPK3PXP');
    } else {
      args.push('-n', formData.get('count') || '10');
    }
  } else if (toolKey === 'base64') {
    const action = formData.get('action') || 'encode';
    const input = formData.get('input') || 'Security Toolkit';
    args.push(action, input, '-j');
  } else if (toolKey === 'secret') {
    args.push('scan');
    const mode = formData.get('mode') || 'text';
    if (mode === 'file') {
      args.push(formData.get('file') || 'main.py');
    } else {
      args.push('-t', formData.get('text') || 'API_KEY=ghp_1234567890abcdef1234567890abcdef');
    }
    args.push('-j');
  } else if (toolKey === 'jwt') {
    const token = formData.get('token') || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIiwiZXhwIjoxNzcxODI5NDAwfQ.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    args.push('decode', token, '-j');
  } else if (toolKey === 'uuid') {
    args.push('-n', formData.get('count') || '5', '-j');
  } else if (toolKey === 'random') {
    args.push('-l', formData.get('length') || '32', '-c', formData.get('charset') || 'alphanumeric', '-j');
  } else if (toolKey === 'cert') {
    args.push(formData.get('domain') || 'example.com', '-j');
  } else if (toolKey === 'whois') {
    args.push(formData.get('domain') || 'example.com', '-j');
  } else if (toolKey === 'ip') {
    args.push(formData.get('ip') || '8.8.8.8', '-j');
  } else if (toolKey === 'qr') {
    const action = formData.get('qr_action') || 'generate';
    const val = formData.get('path_or_data') || 'https://example.com';
    args.push(action, val);
    if (action === 'decode' && formData.get('validate_url') === 'on') args.push('-v');
    if (action === 'decode') args.push('-j');
  } else if (toolKey === 'username') {
    args.push(formData.get('username') || 'testuser', '-j');
  }

  await executeRawArgs(args);
}

async function executeRawArgs(args) {
  const submitBtn = document.getElementById('wbSubmitBtn');
  const stdoutBlock = document.getElementById('wbStdoutBlock');
  const jsonBlock = document.getElementById('wbJsonBlock');
  const statusDot = document.getElementById('wbStatusDot');
  const statusText = document.getElementById('wbStatusText');
  const execTime = document.getElementById('wbExecTime');
  const imgView = document.getElementById('wbImageView');

  submitBtn.disabled = true;
  submitBtn.innerHTML = '<span class="btn-icon">⏳</span> Executing...';
  stdoutBlock.textContent = `Running: python main.py ${args.join(' ')} ...`;

  const start = performance.now();
  try {
    const res = await fetch('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ args })
    });

    const duration = Math.round(performance.now() - start);
    execTime.textContent = `${duration}ms`;

    const data = await res.json();
    if (res.ok && data.exit_code === 0) {
      statusDot.className = 'result-status-dot success';
      statusText.textContent = 'Execution Succeeded (Exit 0)';
      stdoutBlock.textContent = data.output || '(Completed with no output)';

      if (data.json) {
        jsonBlock.textContent = JSON.stringify(data.json, null, 2);
      } else {
        jsonBlock.textContent = data.output;
      }

      // Check if a QR code was generated
      if (args[0] === 'qr' && args[1] === 'generate') {
        const qrImg = document.getElementById('wbQrPreview');
        qrImg.src = `generated_qr.png?t=${Date.now()}`;
        imgView.classList.remove('hidden');
      } else {
        imgView.classList.add('hidden');
      }
    } else {
      statusDot.className = 'result-status-dot error';
      statusText.textContent = `Execution Failed (Exit ${data.exit_code || 1})`;
      stdoutBlock.textContent = data.output || data.error || 'Unknown execution error';
      jsonBlock.textContent = JSON.stringify(data, null, 2);
      imgView.classList.add('hidden');
    }
  } catch (e) {
    statusDot.className = 'result-status-dot error';
    statusText.textContent = 'Network Error';
    stdoutBlock.textContent = `Failed to contact bridge server: ${e.message}`;
    imgView.classList.add('hidden');
  } finally {
    submitBtn.disabled = false;
    submitBtn.innerHTML = '<span class="btn-icon">⚡</span> Execute Tool';
  }
}

/* ==========================================================================
   TEST SUITE RUNNER
   ========================================================================== */
function initTestSuite() {
  const runBtn = document.getElementById('runTestSuiteBtn');
  const copyBtn = document.getElementById('copyTestLogBtn');

  runBtn.addEventListener('click', runFullTestSuite);
  copyBtn.addEventListener('click', () => {
    const log = document.getElementById('testLogContent').textContent;
    navigator.clipboard.writeText(log).then(() => showToast('Test log copied to clipboard'));
  });
}

async function runFullTestSuite() {
  const runBtn = document.getElementById('runTestSuiteBtn');
  const logEl = document.getElementById('testLogContent');
  const statusEl = document.getElementById('metricStatus');
  const passedEl = document.getElementById('metricPassed');
  const failedEl = document.getElementById('metricFailed');
  const progressBar = document.getElementById('testProgressBar');

  runBtn.disabled = true;
  runBtn.innerHTML = '<span class="btn-icon">⏳</span> Running 36 Tests...';
  statusEl.textContent = 'RUNNING';
  logEl.textContent = 'Executing full test harness (run_tests.py) across all 15 modules...';
  progressBar.style.width = '20%';

  try {
    const res = await fetch('/api/run_tests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });

    const data = await res.json();
    progressBar.style.width = '100%';

    if (res.ok) {
      logEl.textContent = data.output;
      
      // Parse passed count from output
      const match = data.output.match(/Results:\s+(\d+)\s+passed,\s+(\d+)\s+failed/);
      if (match) {
        passedEl.textContent = match[1];
        failedEl.textContent = match[2];
      }

      if (data.passed) {
        statusEl.textContent = 'ALL PASSED';
        statusEl.style.color = 'var(--accent-green)';
        showToast('All 36 Tests Passed!');
      } else {
        statusEl.textContent = 'FAILURES';
        statusEl.style.color = 'var(--accent-red)';
        showToast('Test Suite encountered failures');
      }
    } else {
      logEl.textContent = `Error executing test suite: ${data.error || 'Server error'}`;
      statusEl.textContent = 'ERROR';
      statusEl.style.color = 'var(--accent-red)';
    }
  } catch (err) {
    logEl.textContent = `Network connection error: ${err.message}`;
    statusEl.textContent = 'OFFLINE';
  } finally {
    runBtn.disabled = false;
    runBtn.innerHTML = '<span class="btn-icon">🚀</span> Run All 36 Tests';
  }
}

/* ==========================================================================
   UTILITY HELPERS
   ========================================================================== */
function tokenizeArguments(commandStr) {
  const regex = /[^\s"']+|"([^"]*)"|'([^']*)'/g;
  const args = [];
  let match;
  while ((match = regex.exec(commandStr)) !== null) {
    args.push(match[1] || match[2] || match[0]);
  }
  return args;
}

function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function showToast(message) {
  const toast = document.getElementById('toast');
  toast.textContent = message;
  toast.classList.add('show');
  setTimeout(() => {
    toast.classList.remove('show');
  }, 2400);
}
