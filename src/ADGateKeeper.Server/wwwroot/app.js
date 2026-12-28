(() => {
  const state = {
    token: localStorage.getItem('adgk_token') || '',
    user: null,
    activeTab: 'overview',
    settings: null,
    branding: { organizationName: 'ADGateKeeper', logoPreset: 'shield', logoDataUrl: '', logoVersion: 'default' },
    draftBranding: { organizationName: 'ADGateKeeper', logoPreset: 'shield', logoDataUrl: '' },
    policies: [],
    admins: [],
    sse: null,
    refreshTimer: null,
    livePollInterval: null
  };

  const LOGO_PRESETS = {
    shield: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/><path d="M9 12l2 2 4-4"/></svg>`,
    building: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="2" width="16" height="20" rx="2"/><path d="M9 22v-4h6v4"/><path d="M8 6h.01M16 6h.01M12 6h.01M12 10h.01M12 14h.01M16 10h.01M16 14h.01M8 10h.01M8 14h.01"/></svg>`,
    lock: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1.5"/></svg>`,
    globe: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
    hexagon: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2"/><polyline points="8.5 12 11 14.5 16 9.5"/></svg>`,
    key: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6"/><path d="M15.5 7.5l3 3L22 7l-3-3"/></svg>`
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, m => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[m]));

  function parseIntOrDefault(val, fallback) {
    const n = parseInt(val, 10);
    return Number.isNaN(n) ? fallback : n;
  }

  function perms() {
    return state.user?.permissions || {};
  }

  function can(permKey) {
    return !!perms()[permKey];
  }

  function isFullPrivilege() {
    const p = perms();
    return !!(p.canManageSessions && p.canManagePolicies && p.canManageAgents &&
              p.canManageApiKeys && p.canViewApiKeys && p.canManageUsers && p.canExportAudit);
  }

  function rolePresetPerms(role) {
    if (role === 'SuperAdmin') {
      return {
        canManageSessions: true, canManagePolicies: true, canManageAgents: true,
        canManageApiKeys: true, canViewApiKeys: true, canManageUsers: true, canExportAudit: true
      };
    }
    if (role === 'Operator') {
      return {
        canManageSessions: true, canManagePolicies: false, canManageAgents: false,
        canManageApiKeys: false, canViewApiKeys: false, canManageUsers: false, canExportAudit: true
      };
    }
    return {
      canManageSessions: false, canManagePolicies: false, canManageAgents: false,
      canManageApiKeys: false, canViewApiKeys: false, canManageUsers: false, canExportAudit: true
    };
  }

  function summarizePerms(p, role) {
    if (!p) return '<span class="perm-chip">Read-only</span>';
    if (role === 'SuperAdmin' || (p.canManageSessions && p.canManagePolicies && p.canManageAgents && p.canManageApiKeys && p.canViewApiKeys && p.canManageUsers && p.canExportAudit)) {
      return '<span class="badge badge-success">Full Privilege</span>';
    }
    const labels = [];
    if (p.canManageSessions) labels.push('Sessions');
    if (p.canManagePolicies) labels.push('Policies & Settings');
    if (p.canManageAgents) labels.push('Endpoints');
    if (p.canManageApiKeys) labels.push('Manage Keys');
    if (p.canViewApiKeys) labels.push('View Keys');
    if (p.canManageUsers) labels.push('Admin Users');
    if (p.canExportAudit) labels.push('Audit Export');
    if (!labels.length) return '<span class="perm-chip">Read-only</span>';
    return `<div class="perm-chips">${labels.map(l => `<span class="perm-chip">${esc(l)}</span>`).join('')}</div>`;
  }

  async function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }

  function toast(msg, type = 'ok') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    $('toastContainer').appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function parseUtc(iso) {
    if (!iso) return null;
    const s = String(iso).trim();
    if (!s) return null;
    // Append 'Z' if timestamp lacks timezone designator so local-timezone browsers never misparse UTC as local
    const normalized = /[zZ]|[+-]\d{2}:?\d{2}$/.test(s) ? s : s + 'Z';
    const d = new Date(normalized);
    return Number.isNaN(d.getTime()) ? null : d;
  }

  function relTime(iso) {
    const d = parseUtc(iso);
    if (!d) return '—';
    const sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (sec < 5) return 'just now';
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }

  function fmtDate(iso) {
    const d = parseUtc(iso);
    if (!d) return '—';
    return d.toLocaleString();
  }

  async function api(path, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    const res = await fetch(path, { ...options, headers });
    if (res.status === 401 && path !== '/api/v1/admin/auth/login') {
      logout();
      throw new Error('Session expired. Please sign in again.');
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      throw new Error((data && data.error) || `Request failed (${res.status})`);
    }
    return data;
  }

  // Modal Helpers
  function openModal(html) {
    $('modalContent').innerHTML = html;
    $('modalBackdrop').classList.remove('hidden');
    document.body.style.overflow = 'hidden';
  }
  function closeModal() {
    $('modalBackdrop').classList.add('hidden');
    $('modalContent').innerHTML = '';
    document.body.style.overflow = '';
  }
  $('modalBackdrop').addEventListener('click', (e) => {
    if (e.target === $('modalBackdrop')) closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !$('modalBackdrop').classList.contains('hidden')) {
      closeModal();
    }
  });

  // Auth
  async function tryRestoreSession() {
    if (!state.token) return showLogin();
    try {
      state.user = await api('/api/v1/admin/auth/me');
      enterApp();
    } catch {
      showLogin();
    }
  }

  function showLogin() {
    if (state.sse) { state.sse.close(); state.sse = null; }
    if (state.livePollInterval) { clearInterval(state.livePollInterval); state.livePollInterval = null; }
    $('appShell').classList.add('hidden');
    $('loginView').classList.remove('hidden');
  }

  function logout() {
    state.token = '';
    state.user = null;
    localStorage.removeItem('adgk_token');
    showLogin();
  }

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('loginError').classList.add('hidden');
    $('loginBtn').disabled = true;
    try {
      const resp = await api('/api/v1/admin/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: $('loginUsername').value.trim(),
          password: $('loginPassword').value
        })
      });
      state.token = resp.token;
      state.user = resp;
      localStorage.setItem('adgk_token', resp.token);
      $('loginPassword').value = '';
      enterApp();
    } catch (err) {
      $('loginError').textContent = err.message;
      $('loginError').classList.remove('hidden');
    } finally {
      $('loginBtn').disabled = false;
    }
  });

  $('logoutBtn').addEventListener('click', logout);

  function enterApp() {
    $('loginView').classList.add('hidden');
    $('appShell').classList.remove('hidden');
    $('adminDisplayName').textContent = state.user.displayName || state.user.username;
    $('adminRole').textContent = state.user.role || 'SuperAdmin';
    $('mustChangeBanner').classList.toggle('hidden', !state.user.mustChangePassword);

    // Toggle UI controls based on granular user permissions
    $('saveGlobalSettingsBtn').classList.toggle('hidden', !can('canManagePolicies'));
    $('addPolicyBtn').classList.toggle('hidden', !can('canManagePolicies'));
    $('createApiKeyBtn').classList.toggle('hidden', !can('canManageApiKeys'));
    $('addAdminBtn').classList.toggle('hidden', !can('canManageUsers'));
    $('saveServerMetaBtn').classList.toggle('hidden', !can('canManagePolicies'));
    $('saveBrandingBtn').classList.toggle('hidden', !can('canManagePolicies'));
    $('resetBrandingBtn').classList.toggle('hidden', !can('canManagePolicies'));
    $('exportCsvBtn').classList.toggle('hidden', !can('canExportAudit'));
    $('apiKeyRevealBar').classList.toggle('hidden', !isFullPrivilege());

    updateGpoCommand();
    connectSse();
    startLivePoll();
    refreshActiveTab();
  }

  function startLivePoll() {
    if (state.livePollInterval) clearInterval(state.livePollInterval);
    // Keep Last Seen timestamps and live Online/Network Disconnected badges updated automatically
    state.livePollInterval = setInterval(() => {
      if (!state.token) return;
      if (!$('modalBackdrop').classList.contains('hidden')) return;
      if (state.activeTab === 'overview' || state.activeTab === 'sessions' || state.activeTab === 'agents') {
        refreshActiveTab();
      }
    }, 10000);
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const url = `/api/v1/admin/events?token=${encodeURIComponent(state.token)}`;
    const es = new EventSource(url);
    state.sse = es;

    es.addEventListener('connected', () => {
      $('sseStatus').innerHTML = `<span class="pulse-dot"></span><span>Live feed connected</span>`;
    });
    es.addEventListener('update', (e) => {
      let eventName = '';
      try {
        const evt = JSON.parse(e.data);
        eventName = evt.eventName || '';
        if (eventName === 'session_blocked') {
          toast(`Blocked concurrent login: ${evt.data?.username} on ${evt.data?.machineName}`, 'err');
        } else if (eventName === 'session_checkin') {
          toast(`Session started: ${evt.data?.username} on ${evt.data?.machineName}`, 'ok');
        } else if (eventName === 'agent_disconnected') {
          toast(`Network disconnected: ${evt.data?.machineName}`, 'err');
        } else if (eventName === 'agent_updated' && evt.data?.isOnline === true && evt.data?.machineName) {
          toast(`Endpoint online: ${evt.data.machineName}`, 'ok');
        } else if (eventName === 'branding_changed' && evt.data) {
          applyBranding(evt.data);
        }
      } catch {}
      scheduleRefresh(eventName);
    });
    es.onerror = () => {
      $('sseStatus').innerHTML = `<span class="pulse-dot offline"></span><span>Reconnecting live feed...</span>`;
    };
  }

  function scheduleRefresh(eventName) {
    // Do not wipe unsaved edits in Policies or Settings forms when unrelated session events fire
    if (state.activeTab === 'settings') return;
    if (state.activeTab === 'policies') {
      if (eventName !== 'policy_changed') return;
      const focused = document.activeElement;
      if (focused && focused.closest('#tab-policies')) return;
    }
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(() => refreshActiveTab(), 300);
  }

  // Navigation
  const tabMeta = {
    overview: ['Command Center Overview', 'Real-time Windows concurrent session monitoring and policy enforcement'],
    sessions: ['Active & Historical Sessions', 'Monitor logged-in Windows endpoints and remotely terminate sessions'],
    policies: ['Policies & Concurrency Rules', 'Configure global limits and Machine / User / AD Group overrides'],
    agents: ['Managed Windows Endpoints', 'Fleet inventory of workstations running the ADGateKeeper Agent'],
    audit: ['Security Audit Log', 'Immutable trail of allowed, blocked, expired, and administrative events'],
    settings: ['API Keys, Admins & AD Integration', 'Manage endpoint authentication keys, operators, and server metadata']
  };

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === `tab-${tab}`));
    const [title, sub] = tabMeta[tab] || ['ADGateKeeper', ''];
    $('pageTitle').textContent = title;
    $('pageSubtitle').textContent = sub;
    refreshActiveTab();
  }

  document.querySelectorAll('.nav-item').forEach(btn =>
    btn.addEventListener('click', () => switchTab(btn.dataset.tab))
  );
  document.querySelectorAll('[data-goto]').forEach(btn =>
    btn.addEventListener('click', () => switchTab(btn.dataset.goto))
  );
  $('refreshAllBtn').addEventListener('click', () => refreshActiveTab());

  async function refreshActiveTab() {
    try {
      if (state.activeTab === 'overview') await loadOverview();
      else if (state.activeTab === 'sessions') await loadSessions();
      else if (state.activeTab === 'policies') await loadPoliciesAndSettings();
      else if (state.activeTab === 'agents') await loadAgents();
      else if (state.activeTab === 'audit') await loadAudit();
      else if (state.activeTab === 'settings') await loadSecuritySettings();
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  // OVERVIEW
  async function loadOverview() {
    const d = await api('/api/v1/admin/overview');
    $('kpiActiveSessions').textContent = d.activeSessionsCount;
    $('kpiActiveMeta').textContent = `${d.uniqueActiveUsersCount} unique users · ${d.lockedSessionsCount} locked`;
    $('kpiOnlineAgents').textContent = `${d.onlineAgentsCount} / ${d.totalAgentsCount}`;
    $('kpiBlocked24h').textContent = d.blockedLoginsLast24h;
    $('kpiAllowedMeta').textContent = `${d.allowedLoginsLast24h} allowed logins in last 24h`;
    $('kpiDefaultLimit').textContent = d.defaultMaxSessions;
    $('kpiPolicyCount').textContent = `${d.policyRulesCount} active override rules`;
    $('navSessionCount').textContent = d.activeSessionsCount;
    $('navAgentCount').textContent = d.onlineAgentsCount;
    updateModeBadge(d.enforcementMode);

    renderActivityChart(d.hourlyActivity || []);

    const sBody = $('overviewSessionsBody');
    if (!d.recentActiveSessions || d.recentActiveSessions.length === 0) {
      sBody.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:24px">No active sessions right now.</td></tr>`;
    } else {
      sBody.innerHTML = d.recentActiveSessions.map(s => `
        <tr>
          <td><strong>${esc(s.username)}</strong></td>
          <td>${esc(s.machineName)} <span class="muted">(${esc(s.ipAddress || 'local')})</span></td>
          <td><span class="badge badge-${s.status.toLowerCase()}">${esc(s.status)}</span></td>
          <td class="muted">${relTime(s.lastHeartbeatAtUtc)}</td>
        </tr>`).join('');
    }

    const alerts = $('overviewAlertsList');
    if (!d.recentAlerts || d.recentAlerts.length === 0) {
      alerts.innerHTML = `<div class="muted" style="padding:18px;text-align:center">No recent security alerts.</div>`;
    } else {
      alerts.innerHTML = d.recentAlerts.map(a => `
        <div class="alert-row sev-${esc(a.severity)}">
          <div class="alert-row-head">
            <strong>${esc(a.eventType)}</strong>
            <span class="muted">${relTime(a.timestampUtc)}</span>
          </div>
          <div class="alert-row-body">${esc(a.details)}</div>
        </div>`).join('');
    }
  }

  function updateModeBadge(mode) {
    const el = $('modeBadge');
    el.textContent = `MODE: ${String(mode || 'Enforce').toUpperCase()}`;
    el.className = 'badge ' + (mode === 'Enforce' ? 'badge-enforce' : mode === 'WarnOnly' ? 'badge-warn' : 'badge-neutral');
  }

  function renderActivityChart(buckets) {
    const container = $('activityChart');
    if (!buckets.length) { container.innerHTML = ''; return; }
    const maxVal = Math.max(4, ...buckets.map(b => Math.max(b.allowed, b.blocked)));
    const w = 780, h = 155, padL = 32, padB = 26, padT = 12, padR = 12;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const step = plotW / buckets.length;
    const barW = Math.max(8, step * 0.28);

    let svg = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="100%" preserveAspectRatio="none">`;
    for (let g = 0; g <= 3; g++) {
      const y = padT + (plotH / 3) * g;
      const val = Math.round(maxVal - (maxVal / 3) * g);
      svg += `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="#25334d" stroke-dasharray="3,3"/>`;
      svg += `<text x="4" y="${y + 4}" fill="#64748b" font-size="10">${val}</text>`;
    }
    buckets.forEach((b, i) => {
      const cx = padL + i * step + step / 2;
      const hA = (b.allowed / maxVal) * plotH;
      const hB = (b.blocked / maxVal) * plotH;
      svg += `<rect x="${cx - barW - 2}" y="${padT + plotH - hA}" width="${barW}" height="${Math.max(2, hA)}" rx="3" fill="#3b82f6"><title>${b.hourLabel}: ${b.allowed} allowed</title></rect>`;
      svg += `<rect x="${cx + 2}" y="${padT + plotH - hB}" width="${barW}" height="${Math.max(b.blocked ? 2 : 0, hB)}" rx="3" fill="#ef4444"><title>${b.hourLabel}: ${b.blocked} blocked/warned</title></rect>`;
      svg += `<text x="${cx}" y="${h - 6}" text-anchor="middle" fill="#94a3b8" font-size="10">${esc(b.hourLabel)}</text>`;
    });
    svg += `</svg>`;
    container.innerHTML = svg;
  }

  // SESSIONS
  async function loadSessions() {
    const activeOnly = $('sessionActiveOnly').checked;
    const q = $('sessionSearch').value.trim();
    const list = await api(`/api/v1/admin/sessions?activeOnly=${activeOnly}&search=${encodeURIComponent(q)}`);
    if (activeOnly) $('navSessionCount').textContent = list.length;

    const tbody = $('sessionsTableBody');
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:28px">No matching sessions found.</td></tr>`;
      return;
    }

    tbody.innerHTML = list.map(s => {
      const isLive = ['Active', 'Locked', 'Disconnected', 'PendingLogoff'].includes(s.status);
      return `
      <tr>
        <td><strong>${esc(s.username)}</strong><div class="muted">WinSession #${s.windowsSessionId}</div></td>
        <td><strong>${esc(s.machineName)}</strong><div class="muted">${esc(s.ipAddress || '—')}</div></td>
        <td><span class="badge badge-info">${esc(s.sessionType)}</span></td>
        <td><span class="badge badge-${s.status.toLowerCase()}">${esc(s.status)}</span></td>
        <td>${esc(s.matchedPolicyName || 'Global Default')}</td>
        <td class="muted">${fmtDate(s.loggedInAtUtc)}</td>
        <td class="muted">${relTime(s.lastHeartbeatAtUtc)}</td>
        <td style="text-align:right;white-space:nowrap;">
          ${isLive && can('canManageSessions') ? `
            <button class="btn btn-sm btn-secondary" data-msg-machine="${esc(s.machineName)}" data-msg-session="${s.id}">Message</button>
            <button class="btn btn-sm btn-danger" data-force-logoff="${s.id}" data-user="${esc(s.username)}" data-machine="${esc(s.machineName)}">Force Sign Out</button>
            <button class="btn btn-sm btn-ghost" data-clear-session="${s.id}" title="Clear slot immediately">Clear</button>
          ` : `<span class="muted">${isLive ? 'Read-only' : esc(s.terminationReason || 'Closed')}</span>`}
        </td>
      </tr>`;
    }).join('');

    tbody.querySelectorAll('[data-force-logoff]').forEach(btn =>
      btn.addEventListener('click', () => openForceLogoffModal(btn.dataset.forceLogoff, btn.dataset.user, btn.dataset.machine))
    );
    tbody.querySelectorAll('[data-clear-session]').forEach(btn =>
      btn.addEventListener('click', async () => {
        if (!confirm('Administratively clear this session slot immediately?')) return;
        try {
          await api(`/api/v1/admin/sessions/${btn.dataset.clearSession}/clear`, { method: 'POST' });
          toast('Session slot cleared.');
          loadSessions();
        } catch (err) { toast(err.message, 'err'); }
      })
    );
    tbody.querySelectorAll('[data-msg-machine]').forEach(btn =>
      btn.addEventListener('click', () => openSendMessageModal(btn.dataset.msgMachine, btn.dataset.msgSession))
    );
  }
  $('sessionSearch').addEventListener('input', () => loadSessions());
  $('sessionActiveOnly').addEventListener('change', () => loadSessions());

  function openForceLogoffModal(sessionId, username, machine) {
    openModal(`
      <div class="modal-title">Force Remote Sign-Out</div>
      <p class="muted" style="margin-bottom:14px">This sends an immediate sign-out command to <strong>${esc(username)}</strong> on <strong>${esc(machine)}</strong>.</p>
      <div class="form-stack">
        <div class="field">
          <label>Message / Reason shown to user</label>
          <input id="flReason" type="text" value="Your session was terminated by IT Administration." />
        </div>
        <div class="field">
          <label>Countdown Grace Period (seconds)</label>
          <input id="flGrace" type="number" min="0" max="120" value="10" />
        </div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" id="mCancel">Cancel</button>
        <button class="btn btn-danger" id="mConfirm">Send Force Sign-Out</button>
      </div>
    `);
    $('mCancel').onclick = closeModal;
    $('mConfirm').onclick = async () => {
      try {
        await api(`/api/v1/admin/sessions/${sessionId}/force-logoff`, {
          method: 'POST',
          body: JSON.stringify({
            reason: $('flReason').value.trim(),
            graceSeconds: parseIntOrDefault($('flGrace').value, 10)
          })
        });
        toast(`Force sign-out dispatched to ${machine}.`, 'warn');
        closeModal();
        loadSessions();
      } catch (err) { toast(err.message, 'err'); }
    };
  }

  function openSendMessageModal(machineName, sessionId = null) {
    openModal(`
      <div class="modal-title">Send Message to ${esc(machineName)}</div>
      <div class="form-stack">
        <div class="field">
          <label>Notification Text</label>
          <textarea id="smText" rows="3" placeholder="Enter message to display on user desktop..."></textarea>
        </div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" id="mCancel">Cancel</button>
        <button class="btn btn-primary" id="mSend">Send Notification</button>
      </div>
    `);
    $('mCancel').onclick = closeModal;
    $('mSend').onclick = async () => {
      const msg = $('smText').value.trim();
      if (!msg) return toast('Please enter a message.', 'warn');
      try {
        await api('/api/v1/admin/agents/message', {
          method: 'POST',
          body: JSON.stringify({ machineName, sessionId: sessionId || null, message: msg })
        });
        toast(`Message queued for ${machineName}.`);
        closeModal();
      } catch (err) { toast(err.message, 'err'); }
    };
  }

  // POLICIES & GLOBAL SETTINGS
  async function loadPoliciesAndSettings() {
    const [settings, policies] = await Promise.all([
      api('/api/v1/admin/settings'),
      api('/api/v1/admin/policies')
    ]);
    state.settings = settings;
    state.policies = policies;
    updateModeBadge(settings.enforcementMode);

    $('setEnforcementMode').value = settings.enforcementMode;
    $('setDefaultMax').value = settings.defaultMaxConcurrentSessions;
    $('setGraceSeconds').value = settings.gracePeriodSeconds;
    $('setFailMode').value = settings.defaultFailMode;
    $('setHeartbeat').value = settings.heartbeatIntervalSeconds;
    $('setStaleTimeout').value = settings.staleSessionTimeoutSeconds;
    $('setAgentOfflineTimeout').value = settings.agentOfflineTimeoutSeconds ?? 35;
    $('setCountLocked').checked = settings.countLockedSessions;
    $('setCountDisconnected').checked = settings.countDisconnectedSessions;
    $('setAllowSelfDisconnect').checked = settings.allowSelfDisconnect;
    $('setGroupMostPermissive').checked = settings.groupPolicyUseMostPermissive;
    $('setWarnTitle').value = settings.warningTitle || '';
    $('setWarnMessage').value = settings.warningMessage || '';
    $('setHelpdesk').value = settings.helpdeskContact || '';

    const tbody = $('policiesTableBody');
    if (!policies.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px">No custom policy rules yet. Global default applies to everyone.</td></tr>`;
      return;
    }

    tbody.innerHTML = policies.map(p => `
      <tr>
        <td><code>#${p.priority}</code></td>
        <td><strong>${esc(p.name)}</strong><div class="muted">${esc(p.description)}</div></td>
        <td><span class="badge badge-info">${esc(p.scope)}</span></td>
        <td><code>${esc(p.target)}</code></td>
        <td>${p.isExempt ? '<span class="badge badge-success">EXEMPT (Unlimited)</span>' : `<strong>${p.maxConcurrentSessions}</strong> max`}</td>
        <td>${p.allowSelfDisconnect === null ? '<span class="muted">Inherit</span>' : (p.allowSelfDisconnect ? 'Allowed' : 'Blocked')}</td>
        <td><span class="badge ${p.isEnabled ? 'badge-success' : 'badge-neutral'}">${p.isEnabled ? 'Enabled' : 'Disabled'}</span></td>
        <td style="text-align:right;white-space:nowrap;">
          ${can('canManagePolicies') ? `
            <button class="btn btn-sm btn-secondary" data-edit-policy="${p.id}">Edit</button>
            <button class="btn btn-sm btn-danger" data-del-policy="${p.id}">Delete</button>
          ` : '<span class="muted">Read-only</span>'}
        </td>
      </tr>`).join('');

    tbody.querySelectorAll('[data-edit-policy]').forEach(b =>
      b.addEventListener('click', () => {
        const rule = state.policies.find(x => x.id === b.dataset.editPolicy);
        if (rule) openPolicyModal(rule);
      })
    );
    tbody.querySelectorAll('[data-del-policy]').forEach(b =>
      b.addEventListener('click', async () => {
        if (!confirm('Delete this policy rule?')) return;
        try {
          await api(`/api/v1/admin/policies/${b.dataset.delPolicy}`, { method: 'DELETE' });
          toast('Policy rule deleted.');
          loadPoliciesAndSettings();
        } catch (err) { toast(err.message, 'err'); }
      })
    );
  }

  $('saveGlobalSettingsBtn').addEventListener('click', async () => {
    try {
      const payload = {
        ...(state.settings || {}),
        enforcementMode: $('setEnforcementMode').value,
        defaultMaxConcurrentSessions: Math.max(1, parseIntOrDefault($('setDefaultMax').value, 1)),
        gracePeriodSeconds: Math.max(0, parseIntOrDefault($('setGraceSeconds').value, 15)),
        defaultFailMode: $('setFailMode').value,
        heartbeatIntervalSeconds: Math.max(10, parseIntOrDefault($('setHeartbeat').value, 30)),
        staleSessionTimeoutSeconds: Math.max(30, parseIntOrDefault($('setStaleTimeout').value, 90)),
        agentOfflineTimeoutSeconds: Math.max(15, parseIntOrDefault($('setAgentOfflineTimeout').value, 35)),
        countLockedSessions: $('setCountLocked').checked,
        countDisconnectedSessions: $('setCountDisconnected').checked,
        allowSelfDisconnect: $('setAllowSelfDisconnect').checked,
        groupPolicyUseMostPermissive: $('setGroupMostPermissive').checked,
        warningTitle: $('setWarnTitle').value.trim(),
        warningMessage: $('setWarnMessage').value.trim(),
        helpdeskContact: $('setHelpdesk').value.trim()
      };
      state.settings = await api('/api/v1/admin/settings', { method: 'PUT', body: JSON.stringify(payload) });
      updateModeBadge(state.settings.enforcementMode);
      toast('Global enforcement settings saved.');
    } catch (err) { toast(err.message, 'err'); }
  });

  $('addPolicyBtn').addEventListener('click', () => openPolicyModal(null));

  function openPolicyModal(rule) {
    const isEdit = !!rule;
    openModal(`
      <div class="modal-title">${isEdit ? 'Edit Policy Rule' : 'Create Policy Rule'}</div>
      <div class="form-stack">
        <div class="field">
          <label>Rule Name</label>
          <input id="pName" type="text" value="${esc(rule?.name || '')}" placeholder="e.g. Executive Multi-Device" />
        </div>
        <div class="settings-grid">
          <div class="field">
            <label>Scope</label>
            <select id="pScope">
              <option value="User" ${rule?.scope === 'User' ? 'selected' : ''}>User (DOMAIN\\user or username)</option>
              <option value="Group" ${rule?.scope === 'Group' ? 'selected' : ''}>AD Security Group</option>
              <option value="Machine" ${rule?.scope === 'Machine' ? 'selected' : ''}>Machine / Hostname (supports *)</option>
            </select>
          </div>
          <div class="field">
            <label>Priority (lower = higher)</label>
            <input id="pPriority" type="number" value="${rule?.priority ?? 50}" />
          </div>
        </div>
        <div class="field">
          <label>Target (Username, AD Group, or Hostname)</label>
          <input id="pTarget" type="text" value="${esc(rule?.target || '')}" placeholder="e.g. CORP\\jdoe or IT-Support or RDS-*" />
        </div>
        <div class="settings-grid">
          <div class="field">
            <label>Max Concurrent Sessions</label>
            <input id="pMax" type="number" min="1" max="100" value="${rule?.maxConcurrentSessions ?? 2}" ${rule?.isExempt ? 'disabled' : ''} />
          </div>
          <div class="field">
            <label>Grace Override (seconds, blank = global)</label>
            <input id="pGrace" type="number" min="0" max="300" value="${rule?.gracePeriodSeconds ?? ''}" placeholder="Inherit global" />
          </div>
        </div>
        <div class="field">
          <label>Self-Disconnect Override</label>
          <select id="pSelfDisc">
            <option value="inherit" ${rule?.allowSelfDisconnect == null ? 'selected' : ''}>Inherit Global</option>
            <option value="true" ${rule?.allowSelfDisconnect === true ? 'selected' : ''}>Allow</option>
            <option value="false" ${rule?.allowSelfDisconnect === false ? 'selected' : ''}>Deny</option>
          </select>
        </div>
        <div class="toggles-row">
          <label class="checkbox-inline"><input id="pExempt" type="checkbox" ${rule?.isExempt ? 'checked' : ''} /> Exempt (Unlimited Sessions)</label>
          <label class="checkbox-inline"><input id="pEnabled" type="checkbox" ${rule?.isEnabled !== false ? 'checked' : ''} /> Rule Enabled</label>
        </div>
        <div class="field">
          <label>Description</label>
          <input id="pDesc" type="text" value="${esc(rule?.description || '')}" placeholder="Optional admin notes" />
        </div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" id="mCancel">Cancel</button>
        <button class="btn btn-primary" id="mSave">${isEdit ? 'Update Rule' : 'Create Rule'}</button>
      </div>
    `);
    $('pExempt').onchange = () => { $('pMax').disabled = $('pExempt').checked; };
    $('mCancel').onclick = closeModal;
    $('mSave').onclick = async () => {
      const sd = $('pSelfDisc').value;
      const graceRaw = $('pGrace').value.trim();
      const body = {
        name: $('pName').value.trim(),
        scope: $('pScope').value,
        target: $('pTarget').value.trim(),
        maxConcurrentSessions: Math.max(1, parseIntOrDefault($('pMax').value, 1)),
        isExempt: $('pExempt').checked,
        priority: parseIntOrDefault($('pPriority').value, 50),
        gracePeriodSeconds: graceRaw === '' ? null : Math.max(0, parseIntOrDefault(graceRaw, 15)),
        allowSelfDisconnect: sd === 'inherit' ? null : sd === 'true',
        isEnabled: $('pEnabled').checked,
        description: $('pDesc').value.trim()
      };
      try {
        if (isEdit) {
          await api(`/api/v1/admin/policies/${rule.id}`, { method: 'PUT', body: JSON.stringify(body) });
          toast('Policy rule updated.');
        } else {
          await api('/api/v1/admin/policies', { method: 'POST', body: JSON.stringify(body) });
          toast('Policy rule created.');
        }
        closeModal();
        loadPoliciesAndSettings();
      } catch (err) { toast(err.message, 'err'); }
    };
  }

  // AGENTS
  async function loadAgents() {
    const list = await api('/api/v1/admin/agents');
    $('navAgentCount').textContent = list.filter(a => a.isOnline).length;
    const tbody = $('agentsTableBody');
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="muted" style="text-align:center;padding:28px">No endpoint agents have checked in yet. Install ADGateKeeper Agent on your Windows PCs.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map(a => {
      const connLabel = a.isOnline ? 'Online' : (a.connectionState || 'Offline');
      const connBadge = a.isOnline ? 'badge-online' : (connLabel.toLowerCase().includes('network') ? 'badge-danger' : 'badge-offline');
      const wdBadge = !a.isOnline ? 'badge-danger' : (a.serviceHealthy ? 'badge-success' : 'badge-warn');
      const wdLabel = !a.isOnline ? 'Unreachable' : (a.serviceHealthy ? 'Healthy' : 'Standalone');
      return `
      <tr>
        <td><strong>${esc(a.machineName)}</strong></td>
        <td><code>${esc(a.ipAddress || '—')}</code></td>
        <td class="muted">${esc(a.osVersion || 'Windows')}</td>
        <td><code>v${esc(a.agentVersion)}</code></td>
        <td><span class="badge ${connBadge}">${esc(connLabel)}</span></td>
        <td><span class="badge ${wdBadge}">${wdLabel}</span></td>
        <td>${esc(a.currentUsers || '—')}</td>
        <td class="muted">${relTime(a.lastSeenUtc)}</td>
        <td style="text-align:right;white-space:nowrap;">
          ${can('canManageSessions') && a.isOnline ? `<button class="btn btn-sm btn-secondary" data-msg-agent="${esc(a.machineName)}">Message</button>` : ''}
          ${can('canManageAgents') ? `<button class="btn btn-sm btn-ghost" data-del-agent="${a.id}">Remove</button>` : ''}
        </td>
      </tr>`;
    }).join('');

    tbody.querySelectorAll('[data-msg-agent]').forEach(b =>
      b.addEventListener('click', () => openSendMessageModal(b.dataset.msgAgent))
    );
    tbody.querySelectorAll('[data-del-agent]').forEach(b =>
      b.addEventListener('click', async () => {
        if (!confirm('Remove this endpoint record from inventory?')) return;
        try {
          await api(`/api/v1/admin/agents/${b.dataset.delAgent}`, { method: 'DELETE' });
          toast('Endpoint removed.');
          loadAgents();
        } catch (err) { toast(err.message, 'err'); }
      })
    );
  }

  function updateGpoCommand() {
    const origin = window.location.origin;
    $('gpoCommandBox').textContent =
      `ADGateKeeper-Agent-Setup.exe /silent /server-url="${origin}" /api-key="<YOUR_API_KEY>" /fail-mode=FailOpen /watchdog=true`;
  }
  $('copyGpoCmdBtn').addEventListener('click', async () => {
    try {
      await copyToClipboard($('gpoCommandBox').textContent);
      toast('GPO deployment command copied.');
    } catch { toast('Copy failed — please select and copy manually.', 'warn'); }
  });

  // AUDIT
  async function loadAudit() {
    const q = $('auditSearch').value.trim();
    const sev = $('auditSeverity').value;
    const ev = $('auditEventType').value;
    const rows = await api(`/api/v1/admin/audit?search=${encodeURIComponent(q)}&severity=${encodeURIComponent(sev)}&eventType=${encodeURIComponent(ev)}&limit=200`);
    const tbody = $('auditTableBody');
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center;padding:24px">No audit entries match current filters.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map(r => `
      <tr>
        <td class="muted" style="white-space:nowrap">${fmtDate(r.timestampUtc)}</td>
        <td><span class="badge badge-${r.severity.toLowerCase()}">${esc(r.severity)}</span></td>
        <td><code>${esc(r.eventType)}</code></td>
        <td>${esc(r.username || '—')}</td>
        <td>${esc(r.machineName || '—')}</td>
        <td class="muted">${esc(r.actor)}</td>
        <td>${esc(r.details)}</td>
      </tr>`).join('');
  }
  $('auditSearch').addEventListener('input', () => loadAudit());
  $('auditSeverity').addEventListener('change', () => loadAudit());
  $('auditEventType').addEventListener('change', () => loadAudit());
  $('exportCsvBtn').addEventListener('click', () => {
    const q = $('auditSearch').value.trim();
    const sev = $('auditSeverity').value;
    const ev = $('auditEventType').value;
    window.open(`/api/v1/admin/audit/export?token=${encodeURIComponent(state.token)}&search=${encodeURIComponent(q)}&severity=${encodeURIComponent(sev)}&eventType=${encodeURIComponent(ev)}`, '_blank');
  });

  // SECURITY & KEYS
  async function loadSecuritySettings() {
    const [keys, admins, settings, branding] = await Promise.all([
      api('/api/v1/admin/apikeys'),
      api('/api/v1/admin/users'),
      api('/api/v1/admin/settings'),
      fetch('/api/v1/branding').then(r => r.ok ? r.json() : state.branding).catch(() => state.branding)
    ]);
    state.settings = settings;
    state.admins = admins;
    if (branding) {
      applyBranding(branding);
      syncBrandingEditorFromState();
    }

    $('metaServerName').value = settings.serverDisplayName || '';
    $('metaAdDomain').value = settings.adDomainName || '';
    $('metaLdapServer').value = settings.ldapServer || '';
    $('metaRetentionDays').value = settings.auditRetentionDays || 90;
    $('toggleApiKeyReveal').checked = !!settings.allowAdminApiKeyReveal;

    const showRevealActions = isFullPrivilege() && !!settings.allowAdminApiKeyReveal;

    $('apiKeysTableBody').innerHTML = keys.map(k => `
      <tr>
        <td><strong>${esc(k.name)}</strong></td>
        <td><code>${esc(k.keyPrefix)}</code></td>
        <td class="muted">${fmtDate(k.createdAtUtc)}</td>
        <td class="muted">${k.lastUsedAtUtc ? relTime(k.lastUsedAtUtc) : 'Never'}</td>
        <td><span class="badge ${k.isRevoked ? 'badge-revoked' : 'badge-success'}">${k.isRevoked ? 'Revoked' : 'Active'}</span></td>
        <td style="text-align:right;white-space:nowrap;">
          ${!k.isRevoked && showRevealActions && k.canReveal ? `
            <button type="button" class="btn btn-sm btn-secondary" data-view-key="${k.id}">
              <svg class="btn-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
              View
            </button>
            <button type="button" class="btn btn-sm btn-secondary" data-copy-key="${k.id}">
              <svg class="btn-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              Copy
            </button>
          ` : (!k.isRevoked && showRevealActions && !k.canReveal ? `<span class="muted" title="Key created before reveal support — generate a new key to view/copy" style="margin-right:8px;font-size:11.5px;">Legacy key</span>` : '')}
          ${!k.isRevoked && can('canManageApiKeys') ? `<button class="btn btn-sm btn-danger" data-revoke-key="${k.id}">Revoke</button>` : (!showRevealActions ? '—' : '')}
        </td>
      </tr>`).join('');

    $('apiKeysTableBody').querySelectorAll('[data-view-key]').forEach(b =>
      b.addEventListener('click', async () => {
        try {
          const res = await api(`/api/v1/admin/apikeys/${b.dataset.viewKey}/reveal`);
          openModal(`
            <div class="modal-title">API Key — ${esc(res.name)}</div>
            <div class="alert alert-warning" style="margin-bottom:14px">This view action has been recorded in the security audit log.</div>
            <pre class="code-box">${esc(res.plaintextKey)}</pre>
            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" id="mCopyRevKey">Copy Key</button>
              <button type="button" class="btn btn-primary" id="mCloseRev">Close</button>
            </div>
          `);
          $('mCopyRevKey').onclick = async () => {
            try { await copyToClipboard(res.plaintextKey); toast('API Key copied to clipboard.'); }
            catch { toast('Copy failed — please select manually.', 'warn'); }
          };
          $('mCloseRev').onclick = closeModal;
        } catch (err) { toast(err.message, 'err'); }
      })
    );

    $('apiKeysTableBody').querySelectorAll('[data-copy-key]').forEach(b =>
      b.addEventListener('click', async () => {
        try {
          const res = await api(`/api/v1/admin/apikeys/${b.dataset.copyKey}/reveal`);
          await copyToClipboard(res.plaintextKey);
          toast(`Copied API key '${res.name}' to clipboard.`);
        } catch (err) { toast(err.message, 'err'); }
      })
    );

    $('apiKeysTableBody').querySelectorAll('[data-revoke-key]').forEach(b =>
      b.addEventListener('click', async () => {
        if (!confirm('Revoke this API key? Endpoints using it will no longer authenticate.')) return;
        try {
          await api(`/api/v1/admin/apikeys/${b.dataset.revokeKey}/revoke`, { method: 'POST' });
          toast('API key revoked.', 'warn');
          loadSecuritySettings();
        } catch (err) { toast(err.message, 'err'); }
      })
    );

    const meUser = (state.user?.username || '').toLowerCase();
    $('adminsTableBody').innerHTML = admins.map(u => `
      <tr>
        <td><strong>${esc(u.username)}</strong><div class="muted">${esc(u.displayName)}</div></td>
        <td><span class="badge badge-info">${esc(u.role)}</span></td>
        <td><span class="badge ${u.isEnabled ? 'badge-success' : 'badge-revoked'}">${u.isEnabled ? 'Enabled' : 'Disabled'}</span></td>
        <td>${summarizePerms(u.permissions, u.role)}</td>
        <td class="muted">${u.lastLoginAtUtc ? relTime(u.lastLoginAtUtc) : 'Never'}</td>
        <td style="text-align:right;white-space:nowrap;">
          ${can('canManageUsers') ? `<button class="btn btn-sm btn-secondary" data-edit-admin="${u.id}">Edit</button>` : ''}
          ${can('canManageUsers') && u.username.toLowerCase() !== meUser ? `<button class="btn btn-sm btn-danger" data-del-admin="${u.id}" data-admin-name="${esc(u.username)}">Delete</button>` : ''}
        </td>
      </tr>`).join('');

    $('adminsTableBody').querySelectorAll('[data-edit-admin]').forEach(b =>
      b.addEventListener('click', () => {
        const u = state.admins.find(x => x.id === b.dataset.editAdmin);
        if (u) openAdminUserModal(u);
      })
    );

    $('adminsTableBody').querySelectorAll('[data-del-admin]').forEach(b =>
      b.addEventListener('click', async () => {
        if (!confirm(`Delete administrator account '${b.dataset.adminName}'?`)) return;
        try {
          await api(`/api/v1/admin/users/${b.dataset.delAdmin}`, { method: 'DELETE' });
          toast(`Administrator '${b.dataset.adminName}' deleted.`);
          loadSecuritySettings();
        } catch (err) { toast(err.message, 'err'); }
      })
    );
  }

  $('toggleApiKeyReveal').addEventListener('change', async () => {
    const enabled = $('toggleApiKeyReveal').checked;
    try {
      await api('/api/v1/admin/apikeys/reveal-toggle', {
        method: 'POST',
        body: JSON.stringify({ enabled })
      });
      toast(enabled ? 'API key view & copy enabled for full-privilege admins.' : 'API key view & copy disabled.', enabled ? 'warn' : 'ok');
      loadSecuritySettings();
    } catch (err) {
      $('toggleApiKeyReveal').checked = !enabled;
      toast(err.message, 'err');
    }
  });

  $('createApiKeyBtn').addEventListener('click', () => {
    openModal(`
      <div class="modal-title">Generate New Agent API Key</div>
      <form id="akForm" class="form-stack">
        <div class="field">
          <label>Key Label / Purpose</label>
          <input id="akName" type="text" placeholder="e.g. Branch Office Workstations" />
        </div>
        <div id="akError" class="alert alert-danger hidden"></div>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" id="mCancel">Cancel</button>
          <button type="submit" class="btn btn-primary" id="mGen">Generate Key</button>
        </div>
      </form>
    `);
    $('akName').focus();
    $('mCancel').onclick = closeModal;
    $('akForm').onsubmit = async (e) => {
      e.preventDefault();
      $('akError').classList.add('hidden');
      $('mGen').disabled = true;
      $('mGen').textContent = 'Generating...';
      try {
        const res = await api('/api/v1/admin/apikeys', {
          method: 'POST',
          body: JSON.stringify({ name: $('akName').value.trim() })
        });
        // Immediately refresh background table so the new key is visible even if modal is dismissed
        loadSecuritySettings();
        openModal(`
          <div class="modal-title">API Key Generated</div>
          <div class="alert alert-success" style="margin-bottom:14px">New Agent API key <strong>${esc(res.name)}</strong> is active. Copy it now, or toggle <em>Allow viewing &amp; copying API keys</em> later as a full-privilege admin.</div>
          <pre class="code-box" id="newPlainKey">${esc(res.plaintextKey)}</pre>
          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" id="copyNewKey">Copy Key</button>
            <button type="button" class="btn btn-primary" id="mDone">Done</button>
          </div>
        `);
        $('copyNewKey').onclick = async () => {
          try { await copyToClipboard(res.plaintextKey); toast('API Key copied.'); }
          catch { toast('Copy failed — please select and copy manually.', 'warn'); }
        };
        $('mDone').onclick = () => { closeModal(); loadSecuritySettings(); };
      } catch (err) {
        $('akError').textContent = err.message || 'Failed to generate API key.';
        $('akError').classList.remove('hidden');
        $('mGen').disabled = false;
        $('mGen').textContent = 'Generate Key';
        toast(err.message, 'err');
      }
    };
  });

  $('saveServerMetaBtn').addEventListener('click', async () => {
    try {
      const payload = {
        ...(state.settings || {}),
        serverDisplayName: $('metaServerName').value.trim(),
        adDomainName: $('metaAdDomain').value.trim(),
        ldapServer: $('metaLdapServer').value.trim(),
        auditRetentionDays: Math.max(7, parseIntOrDefault($('metaRetentionDays').value, 90))
      };
      state.settings = await api('/api/v1/admin/settings', { method: 'PUT', body: JSON.stringify(payload) });
      toast('Server metadata updated.');
    } catch (err) { toast(err.message, 'err'); }
  });

  function openChangePasswordModal() {
    openModal(`
      <div class="modal-title">Change Administrator Password</div>
      <div class="form-stack">
        <div class="field"><label>Current Password</label><input id="cpCurr" type="password" /></div>
        <div class="field"><label>New Password (min 8 characters)</label><input id="cpNew" type="password" /></div>
        <div class="field"><label>Confirm New Password</label><input id="cpConf" type="password" /></div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" id="mCancel">Cancel</button>
        <button class="btn btn-primary" id="mSave">Update Password</button>
      </div>
    `);
    $('mCancel').onclick = closeModal;
    $('mSave').onclick = async () => {
      if ($('cpNew').value !== $('cpConf').value) return toast('Passwords do not match.', 'err');
      try {
        await api('/api/v1/admin/auth/change-password', {
          method: 'POST',
          body: JSON.stringify({ currentPassword: $('cpCurr').value, newPassword: $('cpNew').value })
        });
        state.user.mustChangePassword = false;
        $('mustChangeBanner').classList.add('hidden');
        toast('Password updated successfully.');
        closeModal();
      } catch (err) { toast(err.message, 'err'); }
    };
  }
  $('changePasswordBtn').addEventListener('click', openChangePasswordModal);
  $('bannerChangePassBtn').addEventListener('click', openChangePasswordModal);

  $('addAdminBtn').addEventListener('click', () => openAdminUserModal(null));

  function openAdminUserModal(user) {
    const isEdit = !!user;
    const p = user?.permissions || rolePresetPerms('Operator');
    const roleVal = user?.role || 'Operator';
    openModal(`
      <div class="modal-title">${isEdit ? `Edit Admin — ${esc(user.username)}` : 'Add Administrator Account'}</div>
      <div class="form-stack">
        ${!isEdit ? `<div class="field"><label>Username</label><input id="nuUser" type="text" placeholder="e.g. helpdesk_lead" /></div>` : ''}
        <div class="field"><label>Display Name</label><input id="nuName" type="text" value="${esc(user?.displayName || '')}" placeholder="e.g. Security Operations" /></div>
        <div class="field">
          <label>${isEdit ? 'Reset Password (optional, leave blank to keep current)' : 'Password (min 8 chars)'}</label>
          <input id="nuPass" type="password" placeholder="${isEdit ? 'Leave blank to keep existing password' : 'Minimum 8 characters'}" />
        </div>
        <div class="settings-grid">
          <div class="field"><label>Role Preset</label>
            <select id="nuRole">
              <option value="SuperAdmin" ${roleVal === 'SuperAdmin' ? 'selected' : ''}>SuperAdmin (Full Access)</option>
              <option value="Operator" ${roleVal === 'Operator' ? 'selected' : ''}>Operator (Sessions &amp; Messages)</option>
              <option value="Auditor" ${roleVal === 'Auditor' ? 'selected' : ''}>Auditor (Read-Only + Audit Export)</option>
              <option value="Custom" ${roleVal === 'Custom' ? 'selected' : ''}>Custom Permissions</option>
            </select>
          </div>
          <div class="field" style="justify-content:flex-end;">
            <label class="checkbox-inline" style="padding:10px 0;"><input id="nuEnabled" type="checkbox" ${user?.isEnabled !== false ? 'checked' : ''} /> Account Enabled</label>
          </div>
        </div>
        <div class="field">
          <label>Granular Permissions</label>
          <div class="perm-grid">
            <label class="checkbox-inline"><input class="nu-perm" id="pmSessions" type="checkbox" ${p.canManageSessions ? 'checked' : ''} /> Manage Sessions (Force Sign-Out, Clear Slot, Send Message)</label>
            <label class="checkbox-inline"><input class="nu-perm" id="pmPolicies" type="checkbox" ${p.canManagePolicies ? 'checked' : ''} /> Manage Policies &amp; Global Enforcement Settings</label>
            <label class="checkbox-inline"><input class="nu-perm" id="pmAgents" type="checkbox" ${p.canManageAgents ? 'checked' : ''} /> Manage Endpoints (Remove Workstations from Inventory)</label>
            <label class="checkbox-inline"><input class="nu-perm" id="pmKeys" type="checkbox" ${p.canManageApiKeys ? 'checked' : ''} /> Manage Agent API Keys (Generate &amp; Revoke)</label>
            <label class="checkbox-inline"><input class="nu-perm" id="pmViewKeys" type="checkbox" ${p.canViewApiKeys ? 'checked' : ''} /> View &amp; Copy Plaintext API Keys (when reveal toggle is ON)</label>
            <label class="checkbox-inline"><input class="nu-perm" id="pmUsers" type="checkbox" ${p.canManageUsers ? 'checked' : ''} /> Manage Administrator Accounts &amp; Permissions</label>
            <label class="checkbox-inline"><input class="nu-perm" id="pmAudit" type="checkbox" ${p.canExportAudit ? 'checked' : ''} /> Export Security Audit Logs (CSV)</label>
          </div>
        </div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" id="mCancel">Cancel</button>
        <button class="btn btn-primary" id="mSave">${isEdit ? 'Save Changes' : 'Create Admin'}</button>
      </div>
    `);

    const applyRoleToChecks = (role) => {
      if (role === 'Custom') return;
      const preset = rolePresetPerms(role);
      $('pmSessions').checked = preset.canManageSessions;
      $('pmPolicies').checked = preset.canManagePolicies;
      $('pmAgents').checked = preset.canManageAgents;
      $('pmKeys').checked = preset.canManageApiKeys;
      $('pmViewKeys').checked = preset.canViewApiKeys;
      $('pmUsers').checked = preset.canManageUsers;
      $('pmAudit').checked = preset.canExportAudit;
    };

    $('nuRole').onchange = () => applyRoleToChecks($('nuRole').value);
    document.querySelectorAll('.nu-perm').forEach(cb => {
      cb.onchange = () => {
        const allChecked = Array.from(document.querySelectorAll('.nu-perm')).every(x => x.checked);
        $('nuRole').value = allChecked ? 'SuperAdmin' : 'Custom';
      };
    });

    $('mCancel').onclick = closeModal;
    $('mSave').onclick = async () => {
      const permissions = {
        canManageSessions: $('pmSessions').checked,
        canManagePolicies: $('pmPolicies').checked,
        canManageAgents: $('pmAgents').checked,
        canManageApiKeys: $('pmKeys').checked,
        canViewApiKeys: $('pmViewKeys').checked,
        canManageUsers: $('pmUsers').checked,
        canExportAudit: $('pmAudit').checked
      };
      try {
        if (isEdit) {
          await api(`/api/v1/admin/users/${user.id}`, {
            method: 'PUT',
            body: JSON.stringify({
              displayName: $('nuName').value.trim(),
              role: $('nuRole').value,
              isEnabled: $('nuEnabled').checked,
              newPassword: $('nuPass').value || null,
              permissions
            })
          });
          toast(`Administrator '${user.username}' updated.`);
        } else {
          await api('/api/v1/admin/users', {
            method: 'POST',
            body: JSON.stringify({
              username: $('nuUser').value.trim(),
              displayName: $('nuName').value.trim(),
              password: $('nuPass').value,
              role: $('nuRole').value,
              isEnabled: $('nuEnabled').checked,
              permissions
            })
          });
          toast('Administrator created.');
        }
        closeModal();
        loadSecuritySettings();
      } catch (err) { toast(err.message, 'err'); }
    };
  }

  // SIMULATE LOGIN MODAL
  $('openSimulateBtn').addEventListener('click', () => {
    openModal(`
      <div class="modal-title">⚡ Simulate Endpoint Login Check-In</div>
      <p class="muted" style="margin-bottom:14px">Test how ADGateKeeper evaluates policies for a user signing in on a workstation.</p>
      <div class="form-stack">
        <div class="field"><label>Username</label><input id="simUser" type="text" value="CORP\\jdoe" /></div>
        <div class="field"><label>Workstation Name</label><input id="simMachine" type="text" value="WKSTN-FIN-01" /></div>
        <div class="field"><label>AD Groups (comma-separated, optional)</label><input id="simGroups" type="text" placeholder="e.g. Finance, Domain Users" /></div>
        <label class="checkbox-inline"><input id="simCommit" type="checkbox" /> Commit as real active session in database (great for testing multi-PC blocking!)</label>
        <div id="simResult" class="hidden"></div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" id="mCancel">Close</button>
        <button class="btn btn-primary" id="mRunSim">Run Check-In</button>
      </div>
    `);
    $('mCancel').onclick = closeModal;
    $('mRunSim').onclick = async () => {
      try {
        const groups = $('simGroups').value.split(',').map(x => x.trim()).filter(Boolean);
        const res = await api('/api/v1/admin/sessions/simulate', {
          method: 'POST',
          body: JSON.stringify({
            username: $('simUser').value.trim(),
            machineName: $('simMachine').value.trim(),
            groups,
            commitSession: $('simCommit').checked
          })
        });
        const cls = res.decision === 'Allow' ? 'alert-success' : res.decision === 'WarnOnly' ? 'alert-warning' : 'alert-danger';
        const others = (res.existingSessions || []).map(s => `${s.machineName} (${s.status})`).join(', ') || 'None';
        $('simResult').className = `alert ${cls}`;
        $('simResult').innerHTML = `
          <strong>Decision: ${esc(res.decision)}</strong><br/>
          Policy: <code>${esc(res.matchedPolicyName)}</code> · Active Count: ${res.currentActiveCount} / ${res.maxAllowedSessions || 'Unlimited'}<br/>
          Reason: ${esc(res.reason)}<br/>
          Other Active PCs: ${esc(others)}
        `;
        if ($('simCommit').checked) refreshActiveTab();
      } catch (err) { toast(err.message, 'err'); }
    };
  });

  // ORGANIZATION BRANDING & CUSTOM LOGO
  function renderLogoInto(el, branding) {
    if (!el) return;
    const dataUrl = branding?.logoDataUrl || '';
    const preset = branding?.logoPreset || 'shield';
    if (dataUrl && (dataUrl.startsWith('data:image/png;base64,') || dataUrl.startsWith('data:image/jpeg;base64,'))) {
      el.classList.add('custom-img');
      el.innerHTML = `<img src="${esc(dataUrl)}" alt="Organization Logo" />`;
    } else {
      el.classList.remove('custom-img');
      el.innerHTML = LOGO_PRESETS[preset] || LOGO_PRESETS.shield;
    }
  }

  function applyBranding(b) {
    if (!b) return;
    state.branding = {
      organizationName: b.organizationName || 'ADGateKeeper',
      logoPreset: b.logoPreset || 'shield',
      logoDataUrl: b.logoDataUrl || '',
      logoVersion: b.logoVersion || 'default'
    };

    const title = state.branding.organizationName;
    if ($('loginBrandTitle')) $('loginBrandTitle').textContent = title;
    if ($('sidebarBrandTitle')) $('sidebarBrandTitle').textContent = title;
    document.title = `${title} — Concurrent Login Control Center`;

    renderLogoInto($('loginLogoSlot'), state.branding);
    renderLogoInto($('sidebarLogoSlot'), state.branding);

    const defaultFaviconHref = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%232563eb'/%3E%3Cpath d='M16 5L7 8.5v7c0 5.5 3.8 10.6 9 11.8 5.2-1.2 9-6.3 9-11.8v-7L16 5z' fill='none' stroke='white' stroke-width='2.2'/%3E%3Cpath d='M12 16l3 3 5-6' fill='none' stroke='%2334d399' stroke-width='2.4' stroke-linecap='round'/%3E%3C/svg%3E";
    if ($('dynamicFavicon')) {
      if (state.branding.logoDataUrl) {
        $('dynamicFavicon').setAttribute('type', 'image/png');
        $('dynamicFavicon').setAttribute('href', state.branding.logoDataUrl);
      } else {
        $('dynamicFavicon').setAttribute('type', 'image/svg+xml');
        $('dynamicFavicon').setAttribute('href', defaultFaviconHref);
      }
    }
  }

  function syncBrandingEditorFromState() {
    state.draftBranding = {
      organizationName: state.branding.organizationName || 'ADGateKeeper',
      logoPreset: state.branding.logoPreset || 'shield',
      logoDataUrl: state.branding.logoDataUrl || ''
    };
    if ($('brandOrgName')) $('brandOrgName').value = state.draftBranding.organizationName;
    updateBrandingPreview();
  }

  function updateBrandingPreview() {
    document.querySelectorAll('#logoPresetGrid .preset-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.preset === state.draftBranding.logoPreset);
    });
    renderLogoInto($('brandPreviewLogo'), state.draftBranding);
    if ($('brandPreviewName')) $('brandPreviewName').textContent = state.draftBranding.organizationName || 'ADGateKeeper';
  }

  // Render crisp 256x256 PNG from built-in SVG preset so WPF Agent & ServerTray display the exact same logo
  function renderPresetToPngDataUrl(presetKey) {
    return new Promise((resolve) => {
      const innerSvg = LOGO_PRESETS[presetKey] || LOGO_PRESETS.shield;
      const styledSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
        <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#2563eb"/><stop offset="100%" stop-color="#0ea5e9"/></linearGradient></defs>
        <rect width="256" height="256" rx="52" fill="url(#g)"/>
        <g transform="translate(48,48) scale(6.6667)" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${innerSvg.replace(/<svg[^>]*>|<\/svg>/g, '')}</g>
      </svg>`;
      const blob = new Blob([styledSvg], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const img = new Image();
      img.onload = () => {
        try {
          const canvas = document.createElement('canvas');
          canvas.width = 256;
          canvas.height = 256;
          const ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, 256, 256);
          resolve(canvas.toDataURL('image/png'));
        } catch { resolve(''); }
        finally { URL.revokeObjectURL(url); }
      };
      img.onerror = () => { URL.revokeObjectURL(url); resolve(''); };
      img.src = url;
    });
  }

  // Normalize any uploaded organization image (PNG/JPG/WebP/SVG) into a centered 256x256 transparent PNG
  function normalizeImageFileToPng(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          try {
            const size = 256;
            const canvas = document.createElement('canvas');
            canvas.width = size;
            canvas.height = size;
            const ctx = canvas.getContext('2d');
            ctx.clearRect(0, 0, size, size);
            const scale = Math.min(size / img.width, size / img.height);
            const w = Math.round(img.width * scale);
            const h = Math.round(img.height * scale);
            const x = Math.round((size - w) / 2);
            const y = Math.round((size - h) / 2);
            ctx.drawImage(img, x, y, w, h);
            resolve(canvas.toDataURL('image/png'));
          } catch (err) { reject(err); }
        };
        img.onerror = () => reject(new Error('Selected file could not be decoded as an image.'));
        img.src = reader.result;
      };
      reader.onerror = () => reject(new Error('Failed to read image file.'));
      reader.readAsDataURL(file);
    });
  }

  function initBrandingControls() {
    document.querySelectorAll('[data-preset-preview]').forEach(el => {
      const k = el.dataset.presetPreview;
      el.innerHTML = LOGO_PRESETS[k] || LOGO_PRESETS.shield;
    });

    if ($('brandOrgName')) {
      $('brandOrgName').addEventListener('input', () => {
        state.draftBranding.organizationName = $('brandOrgName').value.trim() || 'ADGateKeeper';
        updateBrandingPreview();
      });
    }

    document.querySelectorAll('#logoPresetGrid .preset-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const key = btn.dataset.preset;
        state.draftBranding.logoPreset = key;
        state.draftBranding.logoDataUrl = key === 'shield' ? '' : await renderPresetToPngDataUrl(key);
        if ($('brandLogoFile')) $('brandLogoFile').value = '';
        if ($('brandFileNote')) $('brandFileNote').textContent = key === 'shield'
          ? 'Using default ADGateKeeper shield logo.'
          : `Preset '${key}' selected — click Save Branding to push to dashboard & endpoints.`;
        updateBrandingPreview();
      });
    });

    if ($('brandLogoFile')) {
      $('brandLogoFile').addEventListener('change', async (e) => {
        const file = e.target.files && e.target.files[0];
        if (!file) return;
        try {
          const pngDataUrl = await normalizeImageFileToPng(file);
          state.draftBranding.logoPreset = 'custom';
          state.draftBranding.logoDataUrl = pngDataUrl;
          if ($('brandFileNote')) $('brandFileNote').textContent = `Loaded '${file.name}' (256×256 PNG) — click Save Branding to apply.`;
          updateBrandingPreview();
        } catch (err) {
          toast(err.message || 'Invalid image file.', 'err');
        }
      });
    }

    if ($('saveBrandingBtn')) {
      $('saveBrandingBtn').addEventListener('click', async () => {
        try {
          let payloadUrl = state.draftBranding.logoDataUrl || '';
          if (state.draftBranding.logoPreset !== 'shield' && state.draftBranding.logoPreset !== 'custom' && !payloadUrl) {
            payloadUrl = await renderPresetToPngDataUrl(state.draftBranding.logoPreset);
          }
          const saved = await api('/api/v1/admin/branding', {
            method: 'POST',
            body: JSON.stringify({
              organizationName: ($('brandOrgName').value || '').trim() || 'ADGateKeeper',
              logoPreset: state.draftBranding.logoPreset || 'shield',
              logoDataUrl: payloadUrl
            })
          });
          applyBranding(saved);
          syncBrandingEditorFromState();
          toast('Organization branding saved and synced to endpoints.');
        } catch (err) { toast(err.message, 'err'); }
      });
    }

    if ($('resetBrandingBtn')) {
      $('resetBrandingBtn').addEventListener('click', async () => {
        try {
          const saved = await api('/api/v1/admin/branding', {
            method: 'POST',
            body: JSON.stringify({
              organizationName: 'ADGateKeeper',
              logoPreset: 'shield',
              logoDataUrl: ''
            })
          });
          if ($('brandLogoFile')) $('brandLogoFile').value = '';
          applyBranding(saved);
          syncBrandingEditorFromState();
          toast('Organization branding reset to default.');
        } catch (err) { toast(err.message, 'err'); }
      });
    }
  }

  async function loadPublicBranding() {
    try {
      const r = await fetch('/api/v1/branding');
      if (r.ok) {
        const b = await r.json();
        applyBranding(b);
        syncBrandingEditorFromState();
      }
    } catch { }
  }

  initBrandingControls();
  loadPublicBranding();
  tryRestoreSession();
})();
