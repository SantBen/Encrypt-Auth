const state = {
  me: null,
  kekVersion: 1,
  secrets: [],
  envFilter: 'all',
  search: '',
  createOpen: false,
  createEnv: 'dev',
  createExpiresAt: null,
  editingId: null,
  decryptedMap: new Map(),
  justLandedId: null,
};

const els = {
  userIdentity: document.getElementById('userIdentity'),
  peerLink: document.getElementById('peerLink'),
  kekVersionBadge: document.getElementById('kekVersionBadge'),
  keyFingerprintBadge: document.getElementById('keyFingerprintBadge'),
  rotateKekBtn: document.getElementById('rotateKekBtn'),
  envFilters: document.getElementById('envFilters'),
  searchInput: document.getElementById('searchInput'),
  statTotal: document.getElementById('statTotal'),
  statExpired: document.getElementById('statExpired'),
  oidcIdp: document.getElementById('oidcIdp'),
  oidcSub: document.getElementById('oidcSub'),
  oidcClaimsPre: document.getElementById('oidcClaimsPre'),
  visibleCount: document.getElementById('visibleCount'),
  toggleCreateBtn: document.getElementById('toggleCreateBtn'),
  inlineCreateWrap: document.getElementById('inlineCreateWrap'),
  createForm: document.getElementById('createForm'),
  newName: document.getElementById('newName'),
  newValue: document.getElementById('newValue'),
  newProject: document.getElementById('newProject'),
  createEnvGroup: document.getElementById('createEnvGroup'),
  createExpiryBtn: document.getElementById('createExpiryBtn'),
  createExpiryLabel: document.getElementById('createExpiryLabel'),
  createExpiryPopover: document.getElementById('createExpiryPopover'),
  cancelCreateBtn: document.getElementById('cancelCreateBtn'),
  secretsList: document.getElementById('secretsList'),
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

function formatShortDate(iso) {
  if (!iso) return '만료 없음';
  const d = new Date(iso);
  return `${d.getMonth() + 1}월 ${d.getDate()}일`;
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
    setTimeout(() => els.newName.focus(), 60);
  } else {
    els.createExpiryPopover.classList.remove('open');
  }
}

els.toggleCreateBtn.addEventListener('click', () => setCreateOpen(!state.createOpen));
els.cancelCreateBtn.addEventListener('click', () => setCreateOpen(false));

// Keyboard shortcuts: N to open create, Esc to close
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (state.editingId) {
      state.editingId = null;
      renderSecrets();
      return;
    }
    if (state.createOpen) setCreateOpen(false);
    els.createExpiryPopover.classList.remove('open');
  } else if (
    e.key.toLowerCase() === 'n' &&
    !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)
  ) {
    e.preventDefault();
    setCreateOpen(true);
  }
});

// Create env pills
els.createEnvGroup.addEventListener('click', (e) => {
  const btn = e.target.closest('.env-pill');
  if (!btn) return;
  state.createEnv = btn.dataset.env;
  els.createEnvGroup.querySelectorAll('.env-pill').forEach((b) =>
    b.classList.toggle('active', b === btn),
  );
});

// Custom Expiry Popover
els.createExpiryBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  els.createExpiryPopover.classList.toggle('open');
});

els.createExpiryPopover.addEventListener('click', (e) => {
  const btn = e.target.closest('button');
  if (!btn) return;
  const val = btn.dataset.days;
  if (val === 'none') {
    state.createExpiresAt = null;
    els.createExpiryLabel.textContent = '만료 없음';
    els.createExpiryBtn.classList.add('dashed');
  } else {
    const days = Number(val);
    const dt = new Date(Date.now() + days * 86400_000);
    state.createExpiresAt = dt.toISOString();
    els.createExpiryLabel.textContent = days < 0 ? '어제 (만료)' : formatShortDate(state.createExpiresAt);
    els.createExpiryBtn.classList.remove('dashed');
  }
  els.createExpiryPopover.classList.remove('open');
});

document.addEventListener('click', (e) => {
  if (!e.target.closest('.popover-anchor')) {
    els.createExpiryPopover.classList.remove('open');
  }
});

// Create Secret Submit
els.createForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const created = await api('/api/secrets', {
      method: 'POST',
      body: JSON.stringify({
        name: els.newName.value.trim(),
        value: els.newValue.value,
        project: els.newProject.value.trim() || 'default',
        env: state.createEnv,
        expiresAt: state.createExpiresAt,
      }),
    });
    state.justLandedId = created.id;
    els.newName.value = '';
    els.newValue.value = '';
    state.createExpiresAt = null;
    els.createExpiryLabel.textContent = '만료 없음';
    els.createExpiryBtn.classList.add('dashed');
    setCreateOpen(false);
    await loadSecrets();
    showToast(`${created.name} 암호화 저장됨`);
  } catch (err) {
    showToast(`오류: ${err.message}`);
  }
});

// Sidebar Filters
els.envFilters.addEventListener('click', (e) => {
  const chip = e.target.closest('.filter-chip');
  if (!chip) return;
  state.envFilter = chip.dataset.env;
  els.envFilters.querySelectorAll('.filter-chip').forEach((c) =>
    c.classList.toggle('active', c === chip),
  );
  renderSecrets();
});

els.searchInput.addEventListener('input', () => {
  state.search = els.searchInput.value.trim().toLowerCase();
  renderSecrets();
});

// Rotate KEK
els.rotateKekBtn.addEventListener('click', async () => {
  try {
    const res = await api('/api/keys/rotate', { method: 'POST' });
    state.kekVersion = res.kekVersion;
    els.kekVersionBadge.textContent = `v${res.kekVersion}`;
    await loadSecrets();
    showToast(`KEK v${res.kekVersion} 로테이션 완료 (${res.rotatedCount}건 재래핑)`);
  } catch (err) {
    showToast(`로테이션 실패: ${err.message}`);
  }
});

function renderSecrets() {
  const filtered = state.secrets.filter((s) => {
    if (state.envFilter !== 'all' && s.env !== state.envFilter) return false;
    if (state.search) {
      const hay = `${s.name} ${s.project} ${s.env}`.toLowerCase();
      if (!hay.includes(state.search)) return false;
    }
    return true;
  });

  els.visibleCount.textContent = String(filtered.length);
  els.statTotal.textContent = String(state.secrets.length);
  els.statExpired.textContent = String(state.secrets.filter((s) => s.expired).length);

  if (filtered.length === 0) {
    els.secretsList.innerHTML = `<div class="empty-state">저장된 시크릿이 없습니다. 우측 상단 + 버튼 또는 N 키로 추가하세요.</div>`;
    return;
  }

  els.secretsList.innerHTML = '';
  for (const secret of filtered) {
    const card = document.createElement('article');
    const isEditing = state.editingId === secret.id;
    const decryptedVal = state.decryptedMap.get(secret.id);

    card.className = 'secret-card';
    if (!secret.expiresAt) card.classList.add('no-expiry');
    if (secret.expired) card.classList.add('expired');
    if (isEditing || decryptedVal) card.classList.add('expanded');
    if (state.justLandedId === secret.id) {
      card.classList.add('landing');
      state.justLandedId = null;
    }

    if (isEditing) {
      card.innerHTML = `
        <form class="inline-form" style="border:none;padding:0;background:transparent" data-edit-id="${escapeHtml(secret.id)}">
          <div class="inline-row-1">
            <input name="name" class="inline-input" value="${escapeHtml(secret.name)}" required />
            <input name="value" class="inline-input" type="password" placeholder="새 시크릿 값 (비워두면 유지)" />
          </div>
          <div class="inline-row-2">
            <div class="inline-toolbar-left">
              <div class="env-pill-group">
                ${['dev', 'staging', 'prod']
                  .map(
                    (e) =>
                      `<button type="button" class="env-pill ${secret.env === e ? 'active' : ''}" data-edit-env="${e}">${e}</button>`,
                  )
                  .join('')}
              </div>
              <input name="project" class="inline-mini-input" value="${escapeHtml(secret.project)}" required />
            </div>
            <div class="inline-toolbar-right">
              <button type="submit" class="icon-btn accent" title="저장 (Enter)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
              </button>
              <button type="button" class="icon-btn" data-cancel-edit title="취소 (Esc)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
              </button>
            </div>
          </div>
        </form>
      `;
      let editEnv = secret.env;
      const form = card.querySelector('form');
      form.addEventListener('click', (e) => {
        const eb = e.target.closest('[data-edit-env]');
        if (eb) {
          editEnv = eb.dataset.editEnv;
          form.querySelectorAll('[data-edit-env]').forEach((b) =>
            b.classList.toggle('active', b === eb),
          );
        }
        if (e.target.closest('[data-cancel-edit]')) {
          state.editingId = null;
          renderSecrets();
        }
      });
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const fd = new FormData(form);
          await api(`/api/secrets/${secret.id}`, {
            method: 'PUT',
            body: JSON.stringify({
              name: fd.get('name'),
              project: fd.get('project'),
              env: editEnv,
              value: fd.get('value') || undefined,
            }),
          });
          state.editingId = null;
          state.decryptedMap.delete(secret.id);
          await loadSecrets();
          showToast(`${secret.name} 업데이트됨`);
        } catch (err) {
          showToast(`수정 실패: ${err.message}`);
        }
      });
      els.secretsList.appendChild(card);
      continue;
    }

    card.innerHTML = `
      <div class="card-head">
        <div class="card-title-group">
          <span class="env-dot ${escapeHtml(secret.env)}"></span>
          <span class="card-name">${escapeHtml(secret.name)}</span>
          <span class="card-sub-inline">${escapeHtml(secret.project)}</span>
        </div>
        <span class="card-sub-inline">v${secret.version}</span>
      </div>
      <div class="card-details">
        <div class="card-meta-row">
          <div class="meta-items">
            <span>${escapeHtml(secret.env)}</span>
            <span>KEK v${secret.crypto.kekVersion}</span>
            <span class="${secret.expired ? 'meta-warn' : ''}">${secret.expired ? '만료됨' : formatShortDate(secret.expiresAt)}</span>
          </div>
          <div class="card-actions">
            <button type="button" class="icon-btn accent" data-action="decrypt" title="${decryptedVal ? '평문 숨기기' : '복호화'}">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                ${
                  decryptedVal
                    ? '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><line x1="1" y1="1" x2="23" y2="23"/>'
                    : '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>'
                }
              </svg>
            </button>
            <button type="button" class="icon-btn" data-action="edit" title="인라인 편집">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
                <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
              </svg>
            </button>
            <button type="button" class="icon-btn danger" data-action="delete" title="삭제">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <polyline points="3 6 5 6 21 6"/>
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
              </svg>
            </button>
          </div>
        </div>
        ${
          decryptedVal
            ? `<div class="decrypted-bar">
                <code class="selectable">${escapeHtml(decryptedVal)}</code>
                <button type="button" class="icon-btn" data-action="copy" title="복사">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>`
            : ''
        }
      </div>
    `;

    // 0.6s (600ms) Hover Progressive Disclosure
    let hoverTimer = null;
    card.addEventListener('mouseenter', () => {
      if (state.decryptedMap.has(secret.id)) return;
      hoverTimer = setTimeout(() => card.classList.add('expanded'), 600);
    });
    card.addEventListener('mouseleave', () => {
      clearTimeout(hoverTimer);
      if (!state.decryptedMap.has(secret.id)) {
        card.classList.remove('expanded');
      }
    });

    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;

      if (action === 'decrypt') {
        if (state.decryptedMap.has(secret.id)) {
          state.decryptedMap.delete(secret.id);
          renderSecrets();
          return;
        }
        try {
          const data = await api(`/api/secrets/${secret.id}/decrypt`, { method: 'POST' });
          state.decryptedMap.set(secret.id, data.plaintext);
          renderSecrets();
          showToast(`${secret.name} 복호화됨`);
        } catch (err) {
          showToast(`복호화 실패: ${err.message}`);
        }
      } else if (action === 'copy') {
        await navigator.clipboard?.writeText(state.decryptedMap.get(secret.id) || '');
        showToast('클립보드에 복사됨');
      } else if (action === 'edit') {
        state.editingId = secret.id;
        renderSecrets();
      } else if (action === 'delete') {
        try {
          await api(`/api/secrets/${secret.id}`, { method: 'DELETE' });
          state.decryptedMap.delete(secret.id);
          await loadSecrets();
          showToast(`${secret.name} 삭제됨`);
        } catch (err) {
          showToast(`삭제 실패: ${err.message}`);
        }
      }
    });

    els.secretsList.appendChild(card);
  }
}

async function loadSecrets() {
  const data = await api('/api/secrets');
  state.kekVersion = data.kekVersion;
  state.secrets = data.secrets;
  els.kekVersionBadge.textContent = `v${data.kekVersion}`;
  renderSecrets();
}

async function init() {
  try {
    const me = await api('/api/me');
    state.me = me;
    const idpLabel = me.user.idp === 'google' ? 'Google' : 'Keycloak';
    els.userIdentity.textContent = `${me.user.email || me.user.preferred_username} · ${idpLabel}`;
    els.peerLink.href = me.peerServiceUrl || 'http://localhost:3002';
    els.kekVersionBadge.textContent = `v${me.kekVersion}`;
    els.keyFingerprintBadge.textContent = me.keyFingerprint;
    els.oidcIdp.textContent = idpLabel;
    els.oidcSub.textContent = me.user.sub;
    els.oidcClaimsPre.textContent = JSON.stringify(me.claims || me.user, null, 2);
    await loadSecrets();
  } catch (err) {
    showToast(`초기화 오류: ${err.message}`);
  }
}

init();
