const state = {
  me: null,
  vaultSecrets: [],
  releases: [],
  envFilter: 'all',
  search: '',
  createOpen: false,
  createEnv: 'dev',
  selectedSecretIds: new Set(),
  verifyResults: new Map(),
  justLandedId: null,
};

const els = {
  userIdentity: document.getElementById('userIdentity'),
  peerLink: document.getElementById('peerLink'),
  vaultStatus: document.getElementById('vaultStatus'),
  refreshVaultBtn: document.getElementById('refreshVaultBtn'),
  envFilters: document.getElementById('envFilters'),
  searchInput: document.getElementById('searchInput'),
  statDeployed: document.getElementById('statDeployed'),
  statRolledBack: document.getElementById('statRolledBack'),
  oidcIdp: document.getElementById('oidcIdp'),
  oidcSub: document.getElementById('oidcSub'),
  oidcClaimsPre: document.getElementById('oidcClaimsPre'),
  visibleCount: document.getElementById('visibleCount'),
  toggleCreateBtn: document.getElementById('toggleCreateBtn'),
  inlineCreateWrap: document.getElementById('inlineCreateWrap'),
  releaseForm: document.getElementById('releaseForm'),
  relProject: document.getElementById('relProject'),
  relVersion: document.getElementById('relVersion'),
  relNotes: document.getElementById('relNotes'),
  createEnvGroup: document.getElementById('createEnvGroup'),
  secretPickerBtn: document.getElementById('secretPickerBtn'),
  secretPickerLabel: document.getElementById('secretPickerLabel'),
  secretPickerPopover: document.getElementById('secretPickerPopover'),
  cancelCreateBtn: document.getElementById('cancelCreateBtn'),
  releasesList: document.getElementById('releasesList'),
  toast: document.getElementById('toast'),
};

let toastTimer = null;
function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove('show'), 2000);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Folder Tabs
document.querySelectorAll('.folder-tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.folder-tab').forEach((t) => {
      t.classList.remove('active');
      t.setAttribute('aria-selected', 'false');
    });
    document.querySelectorAll('.tab-pane').forEach((p) => p.classList.remove('active'));
    tab.classList.add('active');
    tab.setAttribute('aria-selected', 'true');
    document.getElementById(`pane-${tab.dataset.tab}`).classList.add('active');
  });
});

// Create Form Toggle (+ rotates 45deg -> X)
function setCreateOpen(open) {
  state.createOpen = open;
  els.toggleCreateBtn.classList.toggle('open', open);
  els.inlineCreateWrap.classList.toggle('open', open);
  els.inlineCreateWrap.setAttribute('aria-hidden', String(!open));
  if (open) {
    setTimeout(() => els.relProject.focus(), 60);
  } else {
    els.secretPickerPopover.classList.remove('open');
  }
}

els.toggleCreateBtn.addEventListener('click', () => setCreateOpen(!state.createOpen));
els.cancelCreateBtn.addEventListener('click', () => setCreateOpen(false));

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (state.createOpen) setCreateOpen(false);
    els.secretPickerPopover.classList.remove('open');
  } else if (
    e.key.toLowerCase() === 'n' &&
    !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)
  ) {
    e.preventDefault();
    setCreateOpen(true);
  }
});

// Env pills in inline form
els.createEnvGroup.addEventListener('click', (e) => {
  const btn = e.target.closest('.env-pill');
  if (!btn) return;
  state.createEnv = btn.dataset.env;
  els.createEnvGroup.querySelectorAll('.env-pill').forEach((b) =>
    b.classList.toggle('active', b === btn),
  );
});

// Custom Secret Picker Popover
function updateSecretPickerLabel() {
  const n = state.selectedSecretIds.size;
  els.secretPickerLabel.textContent = `시크릿 바인딩 (${n})`;
  els.secretPickerBtn.classList.toggle('dashed', n === 0);
}

function renderSecretPicker() {
  if (state.vaultSecrets.length === 0) {
    els.secretPickerPopover.innerHTML = `<div style="padding:8px;color:var(--text-muted);font-size:12px">바인딩할 시크릿이 없습니다</div>`;
    return;
  }
  els.secretPickerPopover.innerHTML = state.vaultSecrets
    .map((s) => {
      const checked = state.selectedSecretIds.has(s.id) ? 'checked' : '';
      return `
        <label class="secret-pick-item ${s.expired ? 'expired' : ''}">
          <span class="secret-pick-left">
            <input type="checkbox" value="${escapeHtml(s.id)}" ${checked} />
            <span class="secret-pick-name">${escapeHtml(s.name)}</span>
          </span>
          <span class="secret-pick-meta">${escapeHtml(s.env)}${s.expired ? ' · 만료' : ''}</span>
        </label>
      `;
    })
    .join('');
}

els.secretPickerBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  renderSecretPicker();
  els.secretPickerPopover.classList.toggle('open');
});

els.secretPickerPopover.addEventListener('change', (e) => {
  const cb = e.target.closest('input[type="checkbox"]');
  if (!cb) return;
  if (cb.checked) state.selectedSecretIds.add(cb.value);
  else state.selectedSecretIds.delete(cb.value);
  updateSecretPickerLabel();
});

document.addEventListener('click', (e) => {
  if (!e.target.closest('.popover-anchor')) {
    els.secretPickerPopover.classList.remove('open');
  }
});

// Create Release Submit
els.releaseForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const created = await api('/api/releases', {
      method: 'POST',
      body: JSON.stringify({
        project: els.relProject.value.trim(),
        version: els.relVersion.value.trim(),
        env: state.createEnv,
        notes: els.relNotes.value.trim(),
        secretIds: Array.from(state.selectedSecretIds),
      }),
    });
    state.justLandedId = created.id;
    els.relVersion.value = '';
    els.relNotes.value = '';
    state.selectedSecretIds.clear();
    updateSecretPickerLabel();
    setCreateOpen(false);
    await loadReleases();
    showToast(`${created.project} ${created.version} 배포됨`);
  } catch (err) {
    showToast(`배포 실패: ${err.message}`);
  }
});

// Filters
els.envFilters.addEventListener('click', (e) => {
  const chip = e.target.closest('.filter-chip');
  if (!chip) return;
  state.envFilter = chip.dataset.env;
  els.envFilters.querySelectorAll('.filter-chip').forEach((c) =>
    c.classList.toggle('active', c === chip),
  );
  renderReleases();
});

els.searchInput.addEventListener('input', () => {
  state.search = els.searchInput.value.trim().toLowerCase();
  renderReleases();
});

els.refreshVaultBtn.addEventListener('click', async () => {
  await loadVaultSecrets(true);
});

function renderReleases() {
  const filtered = state.releases.filter((r) => {
    if (state.envFilter !== 'all' && r.env !== state.envFilter) return false;
    if (state.search) {
      const hay = `${r.project} ${r.version} ${r.notes} ${r.env}`.toLowerCase();
      if (!hay.includes(state.search)) return false;
    }
    return true;
  });

  els.visibleCount.textContent = String(filtered.length);
  els.statDeployed.textContent = String(state.releases.filter((r) => r.status === 'deployed').length);
  els.statRolledBack.textContent = String(state.releases.filter((r) => r.status === 'rolled-back').length);

  if (filtered.length === 0) {
    els.releasesList.innerHTML = `<div class="empty-state">배포 이력이 없습니다. 우측 상단 + 버튼 또는 N 키로 릴리스를 생성하세요.</div>`;
    return;
  }

  els.releasesList.innerHTML = '';
  for (const rel of filtered) {
    const card = document.createElement('article');
    const vResult = state.verifyResults.get(rel.id);
    const secretCount = rel.secretBundle?.manifest?.secrets?.length || 0;

    card.className = 'release-card';
    if (rel.status === 'rolled-back') card.classList.add('rolled-back');
    if (vResult) card.classList.add('expanded');
    if (state.justLandedId === rel.id) {
      card.classList.add('landing');
      state.justLandedId = null;
    }

    card.innerHTML = `
      <div class="card-head">
        <div class="card-title-group">
          <span class="env-dot ${escapeHtml(rel.env)}"></span>
          <span class="card-name">${escapeHtml(rel.project)}</span>
          <span class="card-version">${escapeHtml(rel.version)}</span>
          <span class="card-sub-inline">${rel.status === 'rolled-back' ? 'rolled-back' : rel.env}</span>
        </div>
        <span class="card-sub-inline">${secretCount > 0 ? `signed · ${secretCount}` : 'no bundle'}</span>
      </div>
      <div class="card-details">
        <div class="card-meta-row">
          <div class="meta-items">
            <span>${formatTime(rel.deployedAt)}</span>
            ${rel.notes ? `<span>${escapeHtml(rel.notes)}</span>` : ''}
            ${rel.secretBundle ? `<span>Ed25519:${escapeHtml(rel.secretBundle.keyFingerprint)}</span>` : ''}
          </div>
          <div class="card-actions">
            ${
              rel.secretBundle
                ? `
                  <button type="button" class="icon-btn accent" data-action="verify" title="Ed25519 서명 검증">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="20 6 9 17 4 12"/></svg>
                  </button>
                  <button type="button" class="icon-btn warn" data-action="tamper" title="1-Byte 변조 검증 테스트">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                  </button>
                `
                : ''
            }
            ${
              rel.status === 'deployed'
                ? `
                  <button type="button" class="icon-btn danger" data-action="rollback" title="릴리스 롤백">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/></svg>
                  </button>
                `
                : ''
            }
          </div>
        </div>
        ${
          vResult
            ? `<div class="verify-bar ${vResult.valid ? 'ok' : 'fail'}">
                ${
                  vResult.valid
                    ? `Ed25519 서명 유효 (key ${escapeHtml(vResult.keyFingerprint)})`
                    : vResult.tampered
                      ? `1-Byte 변조 탐지됨 → Ed25519 서명 검증 실패 (valid: false)`
                      : `Ed25519 서명 검증 실패`
                }
              </div>`
            : ''
        }
      </div>
    `;

    // 0.6s (600ms) Hover Progressive Disclosure
    let hoverTimer = null;
    card.addEventListener('mouseenter', () => {
      if (state.verifyResults.has(rel.id)) return;
      hoverTimer = setTimeout(() => card.classList.add('expanded'), 600);
    });
    card.addEventListener('mouseleave', () => {
      clearTimeout(hoverTimer);
      if (!state.verifyResults.has(rel.id)) {
        card.classList.remove('expanded');
      }
    });

    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;

      if (action === 'verify' || action === 'tamper') {
        try {
          const res = await api(`/api/releases/${rel.id}/verify`, {
            method: 'POST',
            body: JSON.stringify({ tamperTest: action === 'tamper' }),
          });
          state.verifyResults.set(rel.id, res);
          renderReleases();
          showToast(res.valid ? 'Ed25519 서명 검증 통과' : '변조 탐지: 서명 무효');
        } catch (err) {
          showToast(`검증 오류: ${err.message}`);
        }
      } else if (action === 'rollback') {
        try {
          await api(`/api/releases/${rel.id}/rollback`, { method: 'POST' });
          await loadReleases();
          showToast(`${rel.project} ${rel.version} 롤백됨`);
        } catch (err) {
          showToast(`롤백 실패: ${err.message}`);
        }
      }
    });

    els.releasesList.appendChild(card);
  }
}

async function loadVaultSecrets(notify = false) {
  try {
    const data = await api('/api/vault-secrets');
    state.vaultSecrets = data.secrets || [];
    els.vaultStatus.textContent = `${state.vaultSecrets.length}개 동기화됨`;
    renderSecretPicker();
    if (notify) showToast(`SecretVault 시크릿 ${state.vaultSecrets.length}건 동기화됨`);
  } catch (err) {
    els.vaultStatus.textContent = '연결 실패';
    if (notify) showToast(`SecretVault 오류: ${err.message}`);
  }
}

async function loadReleases() {
  const data = await api('/api/releases');
  state.releases = data.releases || [];
  renderReleases();
}

async function init() {
  try {
    const me = await api('/api/me');
    state.me = me;
    const idpLabel = me.user.idp === 'google' ? 'Google' : 'Keycloak';
    els.userIdentity.textContent = `${me.user.email || me.user.preferred_username} · ${idpLabel}`;
    els.peerLink.href = me.peerServiceUrl || 'http://localhost:3001';
    els.oidcIdp.textContent = idpLabel;
    els.oidcSub.textContent = me.user.sub;
    els.oidcClaimsPre.textContent = JSON.stringify(me.claims || me.user, null, 2);
    await Promise.all([loadVaultSecrets(false), loadReleases()]);
  } catch (err) {
    showToast(`초기화 오류: ${err.message}`);
  }
}

init();
