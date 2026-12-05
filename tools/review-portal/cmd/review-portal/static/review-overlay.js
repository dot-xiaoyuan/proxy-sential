(function () {
  if (window.__PS_REVIEW_OVERLAY_LOADED__) return;
  window.__PS_REVIEW_OVERLAY_LOADED__ = true;

  const STATUS_TEXT = {
    open: '待处理',
    in_progress: '处理中',
    resolved: '已解决',
  };

  const state = {
    annotating: false,
    showPins: true,
    drawerOpen: false,
    user: null,
    authMode: 'dev',
    loginUrl: '/api/auth/cas/login',
    annotations: [],
    allAnnotations: [],
    lastKnownCount: -1,
    currentKey: '',
    activePopover: null,
    pinsLayer: null,
  };

  function getRouteInfo() {
    let pathname = window.location.pathname || '/';
    if (pathname.startsWith('/demo')) {
      pathname = pathname.slice('/demo'.length) || '/';
    }
    const search = window.location.search || '';
    const titleEl = document.querySelector('.app-current-title, h1');
    const pageTitle = titleEl ? titleEl.textContent.trim().slice(0, 60) : pathname;
    return { route_path: pathname, route_query: search, page_title: pageTitle };
  }

  function buildSelector(el) {
    if (!el || el.nodeType !== 1) return '';
    if (el.id) return '#' + CSS.escape(el.id);
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 5) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift('#' + CSS.escape(cur.id));
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          part += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      parts.unshift(part);
      cur = parent;
      depth += 1;
    }
    return parts.join(' > ');
  }

  function extractTargetText(el) {
    if (!el) return '';
    const text = (el.innerText || el.textContent || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
    return text.slice(0, 140);
  }

  function showToast(msg) {
    const t = document.createElement('div');
    t.className = 'ps-review-toast ps-review-root';
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 2600);
  }

  function closePopover() {
    if (state.activePopover) {
      state.activePopover.remove();
      state.activePopover = null;
    }
  }

  function positionPopover(pop, clientX, clientY) {
    const pad = 12;
    const w = 340;
    const h = 300;
    let left = Math.min(window.innerWidth - w - pad, Math.max(pad, clientX + 12));
    let top = Math.min(window.innerHeight - h - pad, Math.max(pad, clientY + 12));
    pop.style.left = left + 'px';
    pop.style.top = top + 'px';
  }

  async function api(url, opts) {
    const resp = await fetch(url, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      ...opts,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || '请求失败 (' + resp.status + ')');
    }
    return data;
  }

  // 构建根节点与底部悬浮条
  const root = document.createElement('div');
  root.className = 'ps-review-root';
  root.setAttribute('data-ps-review-ui', 'true');

  const banner = document.createElement('div');
  banner.className = 'ps-review-banner';
  banner.innerHTML = '<span>标注模式已开启：点击页面上任意看不懂的文案、指标或按钮即可添加意见</span>';
  const bannerExit = document.createElement('button');
  bannerExit.className = 'ps-review-btn';
  bannerExit.textContent = '退出标注 (Esc)';
  bannerExit.onclick = () => setAnnotating(false);
  banner.appendChild(bannerExit);

  const hoverBox = document.createElement('div');
  hoverBox.className = 'ps-review-hover-box';

  const pinsLayer = document.createElement('div');
  pinsLayer.setAttribute('data-ps-review-ui', 'true');
  state.pinsLayer = pinsLayer;

  const dock = document.createElement('div');
  dock.className = 'ps-review-dock';

  const toggleBtn = document.createElement('button');
  toggleBtn.className = 'ps-review-btn ps-review-btn-primary';
  toggleBtn.textContent = '开始标注';
  toggleBtn.onclick = () => setAnnotating(!state.annotating);

  const pinsBtn = document.createElement('button');
  pinsBtn.className = 'ps-review-btn';
  pinsBtn.textContent = '本页图钉 (0)';
  pinsBtn.onclick = () => {
    state.showPins = !state.showPins;
    renderPins();
  };

  const allBtn = document.createElement('button');
  allBtn.className = 'ps-review-btn';
  allBtn.innerHTML = '<span>全站标注</span><span class="ps-review-dot" id="psAllBadge" style="display:none;">0</span>';
  allBtn.onclick = () => toggleDrawer(!state.drawerOpen);

  const progressLink = document.createElement('a');
  progressLink.className = 'ps-review-btn';
  progressLink.href = '/progress';
  progressLink.target = '_blank';
  progressLink.rel = 'noopener';
  progressLink.textContent = '优化进度';

  const homeLink = document.createElement('a');
  homeLink.className = 'ps-review-btn';
  homeLink.href = '/';
  homeLink.textContent = '返回官网';

  const userChip = document.createElement('span');
  userChip.className = 'ps-review-user-chip';
  userChip.textContent = '加载身份…';

  // 右侧全站标注抽屉
  const drawer = document.createElement('aside');
  drawer.className = 'ps-review-drawer ps-review-root';
  drawer.setAttribute('data-ps-review-ui', 'true');
  drawer.innerHTML =
    '<div class="ps-review-drawer-head">' +
    '  <span class="ps-review-popover-title">全站标注与提醒</span>' +
    '  <button class="ps-review-close" aria-label="关闭">&times;</button>' +
    '</div>' +
    '<div class="ps-review-drawer-body" id="psDrawerBody"></div>';
  drawer.querySelector('.ps-review-close').onclick = () => toggleDrawer(false);

  const isEmbedded = window.self !== window.top;
  if (isEmbedded) {
    homeLink.style.display = 'none';
    dock.style.right = '12px';
    dock.style.bottom = '12px';
    dock.style.padding = '6px 10px';
  }

  dock.append(toggleBtn, pinsBtn, allBtn, progressLink, homeLink, userChip);
  root.append(banner, hoverBox, pinsLayer, drawer, dock);
  document.body.appendChild(root);

  function toggleDrawer(open) {
    state.drawerOpen = open;
    drawer.classList.toggle('open', open);
    if (open) renderDrawer();
  }

  function redirectToCASLogin() {
    const loginBase = state.loginUrl || '/api/auth/cas/login';
    const nextPath = window.self !== window.top
      ? (window.location.pathname + window.location.search)
      : (window.location.pathname + window.location.search);
    const target = loginBase + '?next=' + encodeURIComponent(nextPath || '/demo/');
    try {
      window.top.location.href = target;
    } catch (_) {
      window.location.href = target;
    }
  }

  function setAnnotating(enabled) {
    if (enabled && !state.user) {
      redirectToCASLogin();
      return;
    }
    state.annotating = enabled;
    closePopover();
    banner.classList.toggle('visible', enabled);
    hoverBox.style.display = 'none';
    toggleBtn.textContent = enabled ? '退出标注' : '开始标注';
    toggleBtn.className = enabled ? 'ps-review-btn ps-review-btn-active' : 'ps-review-btn ps-review-btn-primary';
    document.body.style.cursor = enabled ? 'crosshair' : '';
  }

  function isReviewUI(el) {
    return Boolean(el && el.closest && el.closest('[data-ps-review-ui="true"]'));
  }

  document.addEventListener('mousemove', (e) => {
    if (!state.annotating) return;
    const target = document.elementFromPoint(e.clientX, e.clientY);
    if (!target || isReviewUI(target)) {
      hoverBox.style.display = 'none';
      return;
    }
    const rect = target.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) {
      hoverBox.style.display = 'none';
      return;
    }
    hoverBox.style.display = 'block';
    hoverBox.style.left = rect.left + 'px';
    hoverBox.style.top = rect.top + 'px';
    hoverBox.style.width = rect.width + 'px';
    hoverBox.style.height = rect.height + 'px';
  }, true);

  document.addEventListener('click', (e) => {
    if (!state.annotating) return;
    if (isReviewUI(e.target)) return;
    e.preventDefault();
    e.stopPropagation();
    hoverBox.style.display = 'none';
    openCreatePopover(e.target, e.clientX, e.clientY, e.pageX, e.pageY);
  }, true);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (state.activePopover) closePopover();
      else if (state.annotating) setAnnotating(false);
    }
  });

  function openCreatePopover(targetEl, clientX, clientY, pageX, pageY) {
    closePopover();
    const route = getRouteInfo();
    const selector = buildSelector(targetEl);
    const quote = extractTargetText(targetEl) || '（无文本元素）';
    const docW = Math.max(document.documentElement.scrollWidth, window.innerWidth, 1);
    const docH = Math.max(document.documentElement.scrollHeight, window.innerHeight, 1);
    const xPct = Number(((pageX / docW) * 100).toFixed(2));
    const yPct = Number(((pageY / docH) * 100).toFixed(2));

    const pop = document.createElement('div');
    pop.className = 'ps-review-popover ps-review-root';
    pop.setAttribute('data-ps-review-ui', 'true');
    pop.innerHTML =
      '<div class="ps-review-popover-head">' +
      '  <span class="ps-review-popover-title">添加页面标注</span>' +
      '  <button class="ps-review-close" aria-label="关闭">&times;</button>' +
      '</div>' +
      '<div class="ps-review-quote"></div>' +
      '<div class="ps-review-field">' +
      '  <label>问题类型</label>' +
      '  <select name="category">' +
      '    <option value="术语看不懂">术语看不懂</option>' +
      '    <option value="文案有歧义">文案有歧义</option>' +
      '    <option value="逻辑不理解">逻辑不理解</option>' +
      '    <option value="交互建议">交互建议</option>' +
      '    <option value="其他">其他</option>' +
      '  </select>' +
      '</div>' +
      '<div class="ps-review-field">' +
      '  <label>你的疑问或修改建议</label>' +
      '  <textarea name="comment" placeholder="例如：这里写的“物化延迟”看不懂，建议改成通俗说明…"></textarea>' +
      '</div>' +
      '<div class="ps-review-actions">' +
      '  <button class="ps-review-btn" data-act="cancel">取消</button>' +
      '  <button class="ps-review-btn ps-review-btn-primary" data-act="submit">提交标注</button>' +
      '</div>';

    pop.querySelector('.ps-review-quote').textContent = '选中内容：' + quote;
    pop.querySelector('.ps-review-close').onclick = closePopover;
    pop.querySelector('[data-act="cancel"]').onclick = closePopover;
    pop.querySelector('[data-act="submit"]').onclick = async () => {
      const comment = pop.querySelector('textarea[name="comment"]').value.trim();
      const category = pop.querySelector('select[name="category"]').value;
      if (!comment) {
        showToast('请先填写你的疑问或建议');
        return;
      }
      try {
        await api('/review-api/annotations', {
          method: 'POST',
          body: JSON.stringify({
            route_path: route.route_path,
            route_query: route.route_query,
            page_title: route.page_title,
            selector,
            target_text: quote,
            x_percent: xPct,
            y_percent: yPct,
            category,
            comment,
          }),
        });
        closePopover();
        setAnnotating(false);
        showToast('标注已提交，所有同事和进度页均可实时看到');
        await loadAnnotations(true);
      } catch (err) {
        showToast(err.message);
      }
    };

    positionPopover(pop, clientX, clientY);
    document.body.appendChild(pop);
    state.activePopover = pop;
    pop.querySelector('textarea').focus();
  }

  function openDetailPopover(item, anchorX, anchorY) {
    closePopover();
    const isAdmin = Boolean(state.user && state.user.is_admin);
    const isOwner = Boolean(state.user && state.user.username === item.author_username);
    const pop = document.createElement('div');
    pop.className = 'ps-review-popover ps-review-root';
    pop.setAttribute('data-ps-review-ui', 'true');

    const head = document.createElement('div');
    head.className = 'ps-review-popover-head';
    head.innerHTML =
      '<span class="ps-review-popover-title">标注详情 · ' + item.category + '</span>' +
      '<button class="ps-review-close" aria-label="关闭">&times;</button>';
    head.querySelector('.ps-review-close').onclick = closePopover;

    const meta = document.createElement('div');
    meta.className = 'ps-review-meta';
    meta.innerHTML =
      '<span class="ps-review-badge ' + item.status + '">' + (STATUS_TEXT[item.status] || item.status) + '</span>' +
      '<span>标注人：<strong>' + (item.author_name || item.author_username) + '</strong></span>' +
      '<span>' + (item.created_at || '').replace('T', ' ').slice(0, 16) + '</span>';

    const quote = document.createElement('div');
    quote.className = 'ps-review-quote';
    quote.textContent = '原文：' + (item.target_text || '（无文本）');

    const commentBox = document.createElement('div');
    commentBox.style.marginBottom = '10px';
    commentBox.style.whiteSpace = 'pre-wrap';
    commentBox.textContent = item.comment;

    pop.append(head, meta, quote, commentBox);

    if (item.resolution_note) {
      const res = document.createElement('div');
      res.style.background = '#f0fdf4';
      res.style.border = '1px solid #bbf7d0';
      res.style.borderRadius = '8px';
      res.style.padding = '8px 10px';
      res.style.fontSize = '12px';
      res.style.marginBottom = '10px';
      res.textContent = '处理说明：' + item.resolution_note;
      pop.appendChild(res);
    }

    if (isAdmin) {
      const adminBox = document.createElement('div');
      adminBox.innerHTML =
        '<div class="ps-review-field"><label>更新整改状态</label>' +
        '<select name="status">' +
        '  <option value="open">待处理</option>' +
        '  <option value="in_progress">处理中</option>' +
        '  <option value="resolved">已解决</option>' +
        '</select></div>' +
        '<div class="ps-review-field"><label>处理说明</label>' +
        '<input name="resolution_note" placeholder="填写已修改的文案或处理进展…" /></div>';
      adminBox.querySelector('select').value = item.status;
      adminBox.querySelector('input').value = item.resolution_note || '';
      pop.appendChild(adminBox);
    }

    const actions = document.createElement('div');
    actions.className = 'ps-review-actions';
    if (isOwner || isAdmin) {
      const delBtn = document.createElement('button');
      delBtn.className = 'ps-review-btn';
      delBtn.textContent = '删除';
      delBtn.onclick = async () => {
        if (!window.confirm('确认删除这条标注？')) return;
        try {
          await api('/review-api/annotations/' + encodeURIComponent(item.id), { method: 'DELETE' });
          closePopover();
          showToast('已删除标注');
          await loadAnnotations(true);
        } catch (err) {
          showToast(err.message);
        }
      };
      actions.appendChild(delBtn);
    }
    if (isAdmin) {
      const saveBtn = document.createElement('button');
      saveBtn.className = 'ps-review-btn ps-review-btn-primary';
      saveBtn.textContent = '保存状态';
      saveBtn.onclick = async () => {
        const status = pop.querySelector('select[name="status"]').value;
        const resolution_note = pop.querySelector('input[name="resolution_note"]').value;
        try {
          await api('/review-api/annotations/' + encodeURIComponent(item.id), {
            method: 'PATCH',
            body: JSON.stringify({ status, resolution_note }),
          });
          closePopover();
          showToast('整改状态已更新');
          await loadAnnotations(true);
        } catch (err) {
          showToast(err.message);
        }
      };
      actions.appendChild(saveBtn);
    }
    pop.appendChild(actions);

    positionPopover(pop, anchorX, anchorY);
    document.body.appendChild(pop);
    state.activePopover = pop;
  }

  function resolvePinPosition(item) {
    if (item.selector) {
      try {
        const el = document.querySelector(item.selector);
        if (el) {
          const rect = el.getBoundingClientRect();
          if (rect.width > 0 && rect.height > 0) {
            const visible = rect.bottom > 8 && rect.top < window.innerHeight - 8 && rect.right > 8 && rect.left < window.innerWidth - 8;
            return {
              x: Math.min(window.innerWidth - 28, Math.max(18, rect.left + Math.min(rect.width - 10, 28))),
              y: Math.min(window.innerHeight - 28, Math.max(18, rect.top + Math.min(rect.height / 2, 18))),
              el,
              visible,
            };
          }
        }
      } catch (_) {}
    }
    return {
      x: Math.min(window.innerWidth - 28, Math.max(18, (item.x_percent / 100) * window.innerWidth)),
      y: Math.min(window.innerHeight - 80, Math.max(64, (item.y_percent / 100) * window.innerHeight)),
      el: null,
      visible: true,
    };
  }

  function renderDrawer() {
    const body = document.getElementById('psDrawerBody');
    if (!body) return;
    const route = getRouteInfo();
    if (!state.allAnnotations.length) {
      body.innerHTML = '<div style="color:#64748b;text-align:center;padding:32px 12px;">全站暂无标注意见，点击右下角「开始标注」即可提交第一条。</div>';
      return;
    }
    body.innerHTML = '';
    state.allAnnotations.forEach((item) => {
      const isCurrent = item.route_path === route.route_path;
      const card = document.createElement('div');
      card.className = 'ps-review-drawer-item' + (isCurrent ? ' is-current' : '');
      const statusLabel = STATUS_TEXT[item.status] || item.status;
      card.innerHTML =
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">' +
        '  <span class="ps-review-badge ' + item.status + '">' + statusLabel + '</span>' +
        '  <span style="font-size:11px;color:' + (isCurrent ? '#d94f2b' : '#64748b') + ';font-weight:600;">' + (isCurrent ? '当前页面' : '点击跳转定位 →') + '</span>' +
        '</div>' +
        '<div style="font-weight:600;font-size:13px;color:#0f172a;margin-bottom:4px;"></div>' +
        '<div style="font-size:12px;color:#475569;margin-bottom:6px;white-space:pre-wrap;"></div>' +
        '<div style="font-size:11px;color:#64748b;display:flex;justify-content:space-between;gap:8px;">' +
        '  <span>标注人：<strong></strong></span>' +
        '  <span></span>' +
        '</div>';
      const divs = card.querySelectorAll('div');
      divs[1].textContent = (item.page_title || item.route_path) + ' · ' + (item.category || '意见');
      divs[2].textContent = item.comment;
      card.querySelector('strong').textContent = item.author_name || item.author_username;
      card.querySelectorAll('span')[3].textContent = (item.created_at || '').replace('T', ' ').slice(5, 16);

      card.onclick = () => {
        if (isCurrent) {
          toggleDrawer(false);
          state.showPins = true;
          renderPins(item.id);
        } else {
          window.location.href = '/demo' + item.route_path + (item.route_query || '') + '#review-pin=' + encodeURIComponent(item.id);
        }
      };
      body.appendChild(card);
    });
  }

  function renderPins(focusId) {
    pinsLayer.innerHTML = '';
    pinsBtn.textContent = '本页图钉 (' + state.annotations.length + ')' + (state.showPins ? '' : ' · 已隐藏');
    if (!state.showPins) return;

    state.annotations.forEach((item, index) => {
      const pos = resolvePinPosition(item);
      if (!pos.visible && !focusId) return;
      const pin = document.createElement('button');
      pin.className = 'ps-review-pin status-' + (item.status || 'open');
      pin.style.left = pos.x + 'px';
      pin.style.top = pos.y + 'px';
      pin.title = (item.author_name || item.author_username) + '：' + item.comment;
      pin.innerHTML = '<span>' + (index + 1) + '</span>';
      pin.onclick = (e) => {
        e.stopPropagation();
        openDetailPopover(item, e.clientX, e.clientY);
      };
      if (focusId && item.id === focusId) {
        pin.classList.add('highlight');
        setTimeout(() => {
          if (pos.el) pos.el.scrollIntoView({ behavior: 'smooth', block: 'center' });
          setTimeout(() => {
            const p2 = resolvePinPosition(item);
            pin.style.left = p2.x + 'px';
            pin.style.top = p2.y + 'px';
            openDetailPopover(item, p2.x, p2.y);
          }, 260);
        }, 120);
      }
      pinsLayer.appendChild(pin);
    });
  }

  async function loadAnnotations(force, silentPoll) {
    const route = getRouteInfo();
    const key = route.route_path + route.route_query;
    if (!force && !silentPoll && key === state.currentKey) return;
    state.currentKey = key;
    try {
      const data = await api('/review-api/annotations');
      const all = data.items || [];
      const openCount = (data.summary && data.summary.open) || all.filter((x) => x.status !== 'resolved').length;

      // 检测是否有其他人提交了新标注并弹出提醒
      if (state.lastKnownCount >= 0 && all.length > state.lastKnownCount) {
        const newest = all[0];
        if (newest && (!state.user || newest.author_username !== state.user.username)) {
          showToast((newest.author_name || '同事') + ' 在「' + (newest.page_title || newest.route_path) + '」提交了新标注');
        }
      }
      state.lastKnownCount = all.length;
      state.allAnnotations = all;
      state.annotations = all.filter((it) => it.route_path === route.route_path);

      const badge = document.getElementById('psAllBadge');
      if (badge) {
        badge.textContent = String(openCount || all.length);
        badge.style.display = all.length > 0 ? 'inline-flex' : 'none';
      }
      if (state.drawerOpen) renderDrawer();

      const hashMatch = (window.location.hash || '').match(/review-pin=([A-Za-z0-9_-]+)/);
      renderPins(force && hashMatch ? hashMatch[1] : null);
    } catch (_) {}
  }

  async function initUser() {
    try {
      const data = await api('/review-api/me');
      state.user = data.user || null;
      state.authMode = data.auth_mode || 'dev';
      state.loginUrl = data.login_url || '/api/auth/cas/login';
      if (!state.user) {
        userChip.textContent = 'CAS 登录标注';
        userChip.classList.add('clickable');
        userChip.title = '点击使用 Srun CAS 登录后即可添加标注';
        userChip.onclick = redirectToCASLogin;
        toggleBtn.textContent = '登录后标注';
        return;
      }
      toggleBtn.textContent = state.annotating ? '退出标注' : '开始标注';
      const roleTag = state.user.is_admin ? '管理员' : '标注员';
      userChip.textContent = state.user.display_name + ' · ' + roleTag;
      if (state.authMode === 'dev') {
        userChip.classList.add('clickable');
        userChip.title = '本地调试模式：点击切换演示同事身份';
        userChip.onclick = async () => {
          const nextName = window.prompt('输入要模拟的同事姓名（如：李一线）', state.user.display_name);
          if (!nextName || !nextName.trim()) return;
          const isAdmin = window.confirm('是否给该模拟身份授予管理员权限？（确定=管理员，取消=普通同事）');
          try {
            await api('/review-api/dev-login', {
              method: 'POST',
              body: JSON.stringify({
                username: 'dev_' + Math.random().toString(36).slice(2, 6),
                display_name: nextName.trim(),
                is_admin: isAdmin,
              }),
            });
            showToast('已切换演示身份为：' + nextName.trim());
            await initUser();
          } catch (err) {
            showToast(err.message);
          }
        };
      }
    } catch (_) {
      state.user = null;
      userChip.textContent = 'CAS 登录标注';
      userChip.classList.add('clickable');
      userChip.onclick = redirectToCASLogin;
    }
  }

  // 监听 SPA 路由切换与窗口缩放
  const origPush = history.pushState;
  history.pushState = function () {
    const ret = origPush.apply(this, arguments);
    setTimeout(() => loadAnnotations(false), 180);
    return ret;
  };
  const origReplace = history.replaceState;
  history.replaceState = function () {
    const ret = origReplace.apply(this, arguments);
    setTimeout(() => loadAnnotations(false), 180);
    return ret;
  };
  window.addEventListener('popstate', () => setTimeout(() => loadAnnotations(true), 220));
  window.addEventListener('resize', () => renderPins());
  // 监听内部滚动容器（如 .app-content）与页面异步渲染完成，保证图钉紧跟元素不漂移
  document.addEventListener('scroll', () => {
    if (state.annotations.length > 0) renderPins();
  }, true);
  let domRepaintTimer = null;
  const mo = new MutationObserver(() => {
    if (state.annotations.length === 0) return;
    clearTimeout(domRepaintTimer);
    domRepaintTimer = setTimeout(() => renderPins(), 220);
  });
  mo.observe(document.body, { childList: true, subtree: true });

  setInterval(() => loadAnnotations(false, false), 1200);
  setInterval(() => loadAnnotations(false, true), 25000);

  void initUser().then(() => loadAnnotations(true));
})();
