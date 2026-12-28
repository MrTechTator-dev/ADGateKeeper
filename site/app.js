(() => {
  const REPO = 'MrTechTator-dev/ADGateKeeper';
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (m) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[m]));

  function showToast(msg) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    $('toastContainer').appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function copyText(text) {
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

  // Mobile Menu
  const mobileBtn = $('mobileMenuBtn');
  const mobileMenu = $('mobileMenu');
  if (mobileBtn && mobileMenu) {
    mobileBtn.addEventListener('click', () => {
      const open = mobileMenu.classList.toggle('open');
      mobileBtn.setAttribute('aria-expanded', String(open));
    });
    mobileMenu.querySelectorAll('a').forEach((a) =>
      a.addEventListener('click', () => {
        mobileMenu.classList.remove('open');
        mobileBtn.setAttribute('aria-expanded', 'false');
      })
    );
  }

  // Scroll-spy for active nav highlight
  const navLinks = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));
  const observedSections = navLinks
    .map((a) => ({ a, el: document.querySelector(a.getAttribute('href')) }))
    .filter((x) => x.el);

  if ('IntersectionObserver' in window && observedSections.length) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          navLinks.forEach((l) => l.classList.remove('active'));
          const match = observedSections.find((s) => s.el === entry.target);
          if (match) match.a.classList.add('active');
        }
      });
    }, { rootMargin: '-30% 0px -60% 0px' });
    observedSections.forEach((s) => io.observe(s.el));
  }

  // =========================================================================
  // 1. LIVE GITHUB RELEASES & REPO METADATA HYDRATION
  // =========================================================================
  async function hydrateGitHubData() {
    try {
      const [repoRes, relRes] = await Promise.all([
        fetch(`https://api.github.com/repos/${REPO}`, { headers: { Accept: 'application/vnd.github+json' } }),
        fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { Accept: 'application/vnd.github+json' } })
      ]);

      if (repoRes.ok) {
        const repo = await repoRes.json();
        if (typeof repo.stargazers_count === 'number') {
          $('repoStarsBadge').textContent = `★ ${repo.stargazers_count}`;
        }
      }

      if (relRes.ok) {
        const rel = await relRes.json();
        const tag = rel.tag_name || 'v1.4.0';
        const pubDate = rel.published_at ? new Date(rel.published_at).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '';

        $('navVersionBadge').textContent = tag;
        $('heroReleasePill').textContent = `${tag} Released${pubDate ? ' (' + pubDate + ')' : ''} — Native EDR-Clean Installers, MrTechTator-dev Publisher & Code Signing`;
        $('allReleasesLink').href = rel.html_url || `https://github.com/${REPO}/releases`;

        const assets = Array.isArray(rel.assets) ? rel.assets : [];
        const srvAsset = assets.find((a) => /server-setup\.exe$/i.test(a.name));
        const agtAsset = assets.find((a) => /agent-setup\.exe$/i.test(a.name));

        if (srvAsset) {
          const mb = (srvAsset.size / (1024 * 1024)).toFixed(1);
          $('downloadServerBtn').href = srvAsset.browser_download_url;
          $('serverAssetMeta').textContent = `${srvAsset.name} · ${tag} · ${mb} MB · win-x64`;
          const dlWord = srvAsset.download_count === 1 ? 'download' : 'downloads';
          $('serverDlCount').textContent = srvAsset.download_count > 0
            ? `${srvAsset.download_count.toLocaleString()} ${dlWord} · Windows Server 2019+ / Win 10+`
            : 'Windows Server 2019+ / Win 10+';
        }
        if (agtAsset) {
          const mb = (agtAsset.size / (1024 * 1024)).toFixed(1);
          $('downloadAgentBtn').href = agtAsset.browser_download_url;
          $('agentAssetMeta').textContent = `${agtAsset.name} · ${tag} · ${mb} MB · win-x64`;
          const dlWord = agtAsset.download_count === 1 ? 'download' : 'downloads';
          $('agentDlCount').textContent = agtAsset.download_count > 0
            ? `${agtAsset.download_count.toLocaleString()} ${dlWord} · Windows 10 / 11 / Server x64`
            : 'Windows 10 / 11 / Server x64';
        }
      }
    } catch {
      // Static fallback links to v1.1.0 are already wired in HTML
    }
  }
  hydrateGitHubData();

  // =========================================================================
  // 2. INTERACTIVE MULTI-PC LOGIN LIMIT & KIOSK BLOCK SIMULATOR
  // =========================================================================
  const POLICIES = {
    global1: {
      name: 'Global Default',
      max: 1,
      exempt: false,
      mode: 'Enforce',
      allowSelfDisconnect: false,
      pill: 'Limit: 1 session'
    },
    group2: {
      name: 'AD Group: IT-Support',
      max: 2,
      exempt: false,
      mode: 'Enforce',
      allowSelfDisconnect: true,
      pill: 'Limit: 2 sessions · Self-Disconnect ON'
    },
    exempt: {
      name: 'AD Group: Domain Admins',
      max: 99,
      exempt: true,
      mode: 'Enforce',
      allowSelfDisconnect: false,
      pill: 'EXEMPT (Unlimited)'
    },
    warn1: {
      name: 'Global Default (Warn-Only)',
      max: 1,
      exempt: false,
      mode: 'WarnOnly',
      allowSelfDisconnect: false,
      pill: 'Limit: 1 session · Audit Mode'
    }
  };

  const sim = {
    policyKey: 'global1',
    user: 'CORP\\jdoe',
    blockedCount: 0,
    sessions: [],
    activeBlock: null,
    selectedMachine: 'WKSTN-FIN-01',
    logs: [],
    countdownTimer: null
  };

  function addSimLog(msg, kind = 'info') {
    const t = new Date().toLocaleTimeString([], { hour12: false });
    sim.logs.unshift({ text: `[${t}] ${msg}`, kind });
    if (sim.logs.length > 8) sim.logs.pop();
  }

  function clearBlockTimer() {
    if (sim.countdownTimer) {
      clearInterval(sim.countdownTimer);
      sim.countdownTimer = null;
    }
  }

  function initSimulator() {
    clearBlockTimer();
    sim.blockedCount = 0;
    sim.activeBlock = null;
    sim.logs = [];
    sim.sessions = [
      {
        machine: 'WKSTN-FIN-01',
        ip: '10.10.10.11',
        status: 'Active',
        online: true,
        lastSeenSec: 2
      }
    ];
    sim.selectedMachine = 'WKSTN-FIN-01';
    addSimLog(`ALLOW ${sim.user} on WKSTN-FIN-01 (1 / 1 — Global Default)`, 'ok');
    renderSim();
  }

  function attemptSimLogin(machine) {
    const p = POLICIES[sim.policyKey];
    const existingOnSame = sim.sessions.find((s) => s.machine === machine);
    if (existingOnSame) {
      existingOnSame.online = true;
      existingOnSame.status = 'Active';
      existingOnSame.lastSeenSec = 0;
      sim.selectedMachine = machine;
      addSimLog(`HEARTBEAT refreshed for ${machine} (already signed in).`, 'ok');
      renderSim();
      return;
    }

    const activeSessions = sim.sessions.filter((s) => s.status === 'Active');
    const exceeds = !p.exempt && activeSessions.length >= p.max;
    const ipMap = { 'WKSTN-FIN-01': '10.10.10.11', 'WKSTN-FIN-02': '10.10.10.12', 'WKSTN-LAB-03': '10.10.10.13' };

    if (!exceeds) {
      clearBlockTimer();
      sim.activeBlock = null;
      sim.sessions.push({
        machine,
        ip: ipMap[machine] || '10.10.10.20',
        status: 'Active',
        online: true,
        lastSeenSec: 0
      });
      sim.selectedMachine = machine;
      addSimLog(`ALLOW ${sim.user} on ${machine} (${sim.sessions.filter((s) => s.status === 'Active').length} / ${p.exempt ? '∞' : p.max} — ${p.name})`, 'ok');
      renderSim();
      return;
    }

    sim.blockedCount++;
    sim.selectedMachine = machine;

    if (p.mode === 'WarnOnly') {
      sim.sessions.push({
        machine,
        ip: ipMap[machine] || '10.10.10.20',
        status: 'Active',
        online: true,
        lastSeenSec: 0
      });
      clearBlockTimer();
      sim.activeBlock = {
        machine,
        policy: p,
        isWarnOnly: true,
        remaining: 0,
        total: 15,
        existingMachines: activeSessions.map((s) => s.machine)
      };
      addSimLog(`WARN ${sim.user} on ${machine} exceeded limit (${activeSessions.length}/${p.max}) — Audit Mode allowed logon.`, 'warn');
      renderSim();
      return;
    }

    // Enforced Block + Kiosk Lockdown + Live Countdown!
    clearBlockTimer();
    sim.activeBlock = {
      machine,
      policy: p,
      isWarnOnly: false,
      remaining: 15,
      total: 15,
      existingMachines: activeSessions.map((s) => s.machine)
    };
    addSimLog(`BLOCK ${sim.user} on ${machine} (${activeSessions.length}/${p.max} active on ${activeSessions.map((s) => s.machine).join(', ')}) — Kiosk Lockdown & 15s logoff started!`, 'err');

    sim.countdownTimer = setInterval(() => {
      if (!sim.activeBlock || sim.activeBlock.isWarnOnly) {
        clearBlockTimer();
        return;
      }
      sim.activeBlock.remaining--;
      if (sim.activeBlock.remaining <= 0) {
        const blockedMachine = sim.activeBlock.machine;
        clearBlockTimer();
        sim.activeBlock = null;
        sim.selectedMachine = sim.sessions[0]?.machine || 'WKSTN-FIN-01';
        addSimLog(`WTSLogoffSession executed by SYSTEM Agent on ${blockedMachine}. User signed out cleanly.`, 'warn');
      }
      renderSim();
    }, 1000);

    renderSim();
  }

  function renderSim() {
    const p = POLICIES[sim.policyKey];
    const activeCount = sim.sessions.filter((s) => s.status === 'Active').length;
    const onlineAgents = sim.sessions.filter((s) => s.online).length;

    $('simModeBadge').textContent = p.mode === 'Enforce' ? 'MODE: ENFORCE' : 'MODE: WARN ONLY';
    $('simModeBadge').className = `badge ${p.mode === 'Enforce' ? 'badge-emerald' : 'badge-amber'}`;
    $('simLimitPill').textContent = p.pill;
    $('simKpiActive').textContent = activeCount;
    $('simKpiBlocked').textContent = sim.blockedCount;
    $('simKpiAgents').textContent = `${onlineAgents} / ${sim.sessions.length}`;
    $('simEndpointLabel').textContent = sim.selectedMachine;

    const tbody = $('simSessionsBody');
    if (!sim.sessions.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:18px;">No active sessions. Click a workstation button above to sign in.</td></tr>`;
    } else {
      tbody.innerHTML = sim.sessions.map((s) => {
        const badge = s.online
          ? `<span class="badge badge-emerald">Online</span>`
          : `<span class="badge badge-danger">Network Disconnected</span>`;
        const seen = s.lastSeenSec < 5 ? 'just now' : `${s.lastSeenSec}s ago`;
        return `
          <tr>
            <td><strong>${esc(s.machine)}</strong><div style="font-size:11px;color:var(--muted);font-family:var(--mono);">${esc(s.ip)} · ${esc(sim.user)}</div></td>
            <td>${badge}</td>
            <td style="color:var(--muted);font-family:var(--mono);font-size:11.5px;">${seen}</td>
            <td style="text-align:right;white-space:nowrap;">
              <button type="button" class="btn btn-ghost btn-sm" data-sim-net="${esc(s.machine)}" title="Toggle cable disconnect">${s.online ? 'Unplug Net' : 'Reconnect'}</button>
              <button type="button" class="btn btn-danger btn-sm" data-sim-kick="${esc(s.machine)}">Sign Out</button>
            </td>
          </tr>`;
      }).join('');

      tbody.querySelectorAll('[data-sim-net]').forEach((b) =>
        b.addEventListener('click', () => {
          const s = sim.sessions.find((x) => x.machine === b.dataset.simNet);
          if (!s) return;
          s.online = !s.online;
          s.lastSeenSec = s.online ? 0 : 42;
          addSimLog(s.online
            ? `RECONNECTED ${s.machine} heartbeat restored.`
            : `NETWORK DISCONNECTED ${s.machine} — Watchdog marked Unreachable.`, s.online ? 'ok' : 'err');
          renderSim();
        })
      );

      tbody.querySelectorAll('[data-sim-kick]').forEach((b) =>
        b.addEventListener('click', () => {
          const m = b.dataset.simKick;
          sim.sessions = sim.sessions.filter((x) => x.machine !== m);
          addSimLog(`FORCE SIGN-OUT dispatched to ${m} — slot released.`, 'warn');
          if (sim.activeBlock && !sim.activeBlock.isWarnOnly) {
            // Check if blocked user would now be allowed if they click Re-Check
            sim.activeBlock.existingMachines = sim.sessions.map((x) => x.machine);
          }
          renderSim();
        })
      );
    }

    $('simAuditLog').innerHTML = sim.logs
      .map((l) => `<div class="sim-log-item ${l.kind}">${esc(l.text)}</div>`)
      .join('');

    const screen = $('simEndpointScreen');
    if (sim.activeBlock) {
      const b = sim.activeBlock;
      const pct = Math.max(0, Math.round((b.remaining / b.total) * 100));
      screen.innerHTML = `
        <div class="block-screen-sim ${b.isWarnOnly ? 'warn-mode' : ''}">
          <div class="block-header">
            <div class="block-title">${b.isWarnOnly ? 'Concurrent Login Warning' : 'Concurrent Login Limit Reached'}</div>
            <span class="badge ${b.isWarnOnly ? 'badge-amber' : 'badge-danger'}">${b.isWarnOnly ? 'AUDIT / WARN' : 'KIOSK LOCKED'}</span>
          </div>
          <p class="block-msg">
            Account <strong>${esc(sim.user)}</strong> is already active on <code>${esc(b.existingMachines.join(', ') || 'another PC')}</code>.
            Policy: <strong>${esc(b.policy.name)}</strong> (Max ${b.policy.max}).
          </p>
          ${!b.isWarnOnly ? `
            <div class="kiosk-lock-pills">
              <span class="kiosk-pill">Win/Start Blocked</span>
              <span class="kiosk-pill">Virtual Desktops Blocked</span>
              <span class="kiosk-pill">Alt+Tab Blocked</span>
              <span class="kiosk-pill">SAS TaskMgr Disabled</span>
              <span class="kiosk-pill">SYSTEM DACL</span>
            </div>
            <div class="block-countdown-box">
              <div class="block-countdown-top">
                <span>Signing out ${esc(b.machine)} via WTSLogoffSession...</span>
                <span>${b.remaining}s</span>
              </div>
              <div class="block-bar"><div class="block-bar-fill" style="width:${pct}%"></div></div>
            </div>
          ` : ''}
          <div class="block-actions">
            <button type="button" class="btn btn-secondary btn-sm" id="simRecheckBtn">↻ Re-Check Now</button>
            ${b.policy.allowSelfDisconnect && !b.isWarnOnly ? `<button type="button" class="btn btn-amber btn-sm" id="simSelfDiscBtn">⚡ Sign Out Other PC &amp; Continue</button>` : ''}
            ${b.isWarnOnly
              ? `<button type="button" class="btn btn-primary btn-sm" id="simAckBtn">Acknowledge &amp; Continue</button>`
              : `<button type="button" class="btn btn-danger btn-sm" id="simSignOutNowBtn">Sign Out Now</button>`}
          </div>
        </div>`;

      const recheckBtn = $('simRecheckBtn');
      if (recheckBtn) {
        recheckBtn.onclick = () => {
          const curActive = sim.sessions.filter((s) => s.status === 'Active').length;
          if (curActive < b.policy.max) {
            const target = b.machine;
            clearBlockTimer();
            sim.activeBlock = null;
            attemptSimLogin(target);
            showToast(`Re-check passed! ${target} is now allowed.`);
          } else {
            showToast('Still over limit — sign out an existing workstation first.');
          }
        };
      }
      const selfDiscBtn = $('simSelfDiscBtn');
      if (selfDiscBtn) {
        selfDiscBtn.onclick = () => {
          const oldest = sim.sessions[0];
          const target = b.machine;
          if (oldest) {
            sim.sessions = sim.sessions.filter((x) => x.machine !== oldest.machine);
            addSimLog(`SELF-DISCONNECT: Remotely signed out ${oldest.machine} so ${target} can continue.`, 'warn');
          }
          clearBlockTimer();
          sim.activeBlock = null;
          attemptSimLogin(target);
        };
      }
      const ackBtn = $('simAckBtn');
      if (ackBtn) {
        ackBtn.onclick = () => {
          sim.activeBlock = null;
          renderSim();
        };
      }
      const signOutBtn = $('simSignOutNowBtn');
      if (signOutBtn) {
        signOutBtn.onclick = () => {
          const target = b.machine;
          clearBlockTimer();
          sim.activeBlock = null;
          sim.selectedMachine = sim.sessions[0]?.machine || 'WKSTN-FIN-01';
          addSimLog(`User clicked Sign Out Now on ${target}.`, 'warn');
          renderSim();
        };
      }
    } else {
      const activeObj = sim.sessions.find((s) => s.machine === sim.selectedMachine) || sim.sessions[0];
      if (!activeObj) {
        screen.innerHTML = `<div style="text-align:center;color:var(--muted);padding:24px;">All workstations signed out.<br/>Click <strong>+ Sign In WKSTN-FIN-01</strong> above to start a session.</div>`;
      } else {
        screen.innerHTML = `
          <div class="agent-card-ok">
            <div class="agent-card-head">
              <div>
                <div style="font-weight:700;font-size:15px;">ADGateKeeper Agent v1.4.0</div>
                <div style="font-size:12px;color:var(--muted);">Windows Concurrent Session Protection</div>
              </div>
              <span class="badge ${activeObj.online ? 'badge-emerald' : 'badge-amber'}">${activeObj.online ? 'PROTECTED' : 'RECONNECTING'}</span>
            </div>
            <div class="agent-meta-list">
              <div class="agent-meta-row"><span>Signed-In User</span><span>${esc(sim.user)}</span></div>
              <div class="agent-meta-row"><span>Workstation</span><span>${esc(activeObj.machine)} (${esc(activeObj.ip)})</span></div>
              <div class="agent-meta-row"><span>Matched Policy</span><span>${esc(p.name)}</span></div>
              <div class="agent-meta-row"><span>Watchdog Service</span><span style="color:#34d399;">Running (SYSTEM-Protected)</span></div>
              <div class="agent-meta-row"><span>Process Context</span><span style="font-family:var(--mono);font-size:11.5px;">NT AUTHORITY\\SYSTEM</span></div>
            </div>
          </div>`;
      }
    }
  }

  // Tick Last Seen smoothly for disconnected endpoints in demo
  setInterval(() => {
    let dirty = false;
    sim.sessions.forEach((s) => {
      if (!s.online) { s.lastSeenSec += 1; dirty = true; }
    });
    if (dirty && !sim.activeBlock) renderSim();
  }, 1000);

  $('simPolicySelect').addEventListener('change', (e) => {
    sim.policyKey = e.target.value;
    clearBlockTimer();
    sim.activeBlock = null;
    addSimLog(`Policy switched to ${POLICIES[sim.policyKey].name}.`, 'info');
    renderSim();
  });

  document.querySelectorAll('[data-sim-login]').forEach((btn) =>
    btn.addEventListener('click', () => attemptSimLogin(btn.dataset.simLogin))
  );
  $('simResetBtn').addEventListener('click', initSimulator);

  initSimulator();

  // =========================================================================
  // 3. INTERACTIVE GPO / CLI COMMAND BUILDER
  // =========================================================================
  let builderMode = 'install';

  function updateBuilderCommand() {
    const url = ($('bldServerUrl').value.trim() || 'http://10.10.10.10:5443').replace(/"/g, '');
    const key = ($('bldApiKey').value.trim() || 'adgk_YOUR_AGENT_API_KEY').replace(/"/g, '');
    const fail = $('bldFailMode').value || 'FailOpen';

    let cmd = '';
    if (builderMode === 'install') {
      cmd = `ADGateKeeper-Agent-Setup.exe /silent /server-url="${url}" /api-key="${key}" /fail-mode=${fail} /watchdog=true`;
    } else if (builderMode === 'relink') {
      cmd = `"C:\\Program Files\\ADGateKeeper\\Agent\\ADGateKeeper.Agent.exe" --set-config --server-url "${url}" --api-key "${key}" --fail-mode ${fail}`;
    } else if (builderMode === 'server') {
      const portMatch = url.match(/:(\d+)/);
      const port = portMatch ? portMatch[1] : '5443';
      cmd = `ADGateKeeper-Server-Setup.exe /silent /port=${port} /admin-password="ChangeMe#2026!" /api-key="${key}" /max-sessions=1 /mode=Enforce`;
    } else {
      cmd = `"C:\\Program Files\\ADGateKeeper\\Agent\\Uninstall.exe" /uninstall /silent /wipe-config`;
    }
    $('builderOutput').textContent = cmd;
  }

  document.querySelectorAll('[data-builder-mode]').forEach((btn) =>
    btn.addEventListener('click', () => {
      builderMode = btn.dataset.builderMode;
      document.querySelectorAll('[data-builder-mode]').forEach((b) => b.classList.toggle('active', b === btn));
      updateBuilderCommand();
    })
  );

  ['bldServerUrl', 'bldApiKey', 'bldFailMode'].forEach((id) => {
    $(id).addEventListener('input', updateBuilderCommand);
    $(id).addEventListener('change', updateBuilderCommand);
  });

  $('copyBuilderBtn').addEventListener('click', async () => {
    try {
      await copyText($('builderOutput').textContent);
      showToast('Command copied to clipboard.');
    } catch {
      showToast('Copy failed — please select manually.');
    }
  });

  updateBuilderCommand();

  // Quick Start Doc Tabs + Copy buttons
  document.querySelectorAll('[data-doc-tab]').forEach((btn) =>
    btn.addEventListener('click', () => {
      const target = btn.dataset.docTab;
      document.querySelectorAll('[data-doc-tab]').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.doc-panel').forEach((p) => p.classList.toggle('active', p.id === target));
    })
  );

  document.querySelectorAll('[data-copy-target]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      const target = $(btn.dataset.copyTarget);
      if (!target) return;
      try {
        await copyText(target.textContent);
        showToast('Snippet copied to clipboard.');
      } catch {
        showToast('Copy failed — please select manually.');
      }
    })
  );

  // FAQ Accordion
  document.querySelectorAll('.faq-q').forEach((btn) =>
    btn.addEventListener('click', () => {
      const item = btn.closest('.faq-item');
      const isOpen = item.classList.toggle('open');
      btn.setAttribute('aria-expanded', String(isOpen));
    })
  );
})();
