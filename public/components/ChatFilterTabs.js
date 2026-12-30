import { clearEl, el } from './icons.js';

/**
 * Filter tabs row: All, Favorites, Unread (+ Groups only when group chats exist).
 * Features live numeric count pills and a smooth glowing purple active indicator bar.
 */
export function createChatFilterTabs({ container, onSelectTab }) {
  clearEl(container);
  container.className = 'chat-filter-tabs';
  container.setAttribute('role', 'tablist');
  container.setAttribute('aria-label', 'Filter conversations');

  const indicator = el('span', 'chat-filter-indicator');
  indicator.setAttribute('aria-hidden', 'true');
  container.appendChild(indicator);

  let currentTab = 'all';
  let tabButtons = new Map();
  let lastStructureKey = '';

  function syncIndicator(animate = true) {
    const activeBtn = tabButtons.get(currentTab);
    if (!activeBtn) {
      indicator.style.opacity = '0';
      return;
    }
    const offsetLeft = activeBtn.offsetLeft;
    const width = activeBtn.offsetWidth;
    if (!width) return;

    if (!animate) {
      const prevTransition = indicator.style.transition;
      indicator.style.transition = 'none';
      indicator.style.width = `${width}px`;
      indicator.style.transform = `translateX(${offsetLeft}px)`;
      indicator.style.opacity = '1';
      void indicator.offsetWidth;
      indicator.style.transition = prevTransition;
      return;
    }

    indicator.style.width = `${width}px`;
    indicator.style.transform = `translateX(${offsetLeft}px)`;
    indicator.style.opacity = '1';
  }

  function onKeyDown(e) {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight' && e.key !== 'Home' && e.key !== 'End') return;
    const btns = [...tabButtons.values()];
    const idx = btns.indexOf(document.activeElement);
    if (idx === -1) return;
    e.preventDefault();

    let nextIdx = idx;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % btns.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + btns.length) % btns.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = btns.length - 1;

    const nextBtn = btns[nextIdx];
    if (nextBtn) {
      nextBtn.focus();
      onSelectTab?.(nextBtn.dataset.tab);
    }
  }
  container.addEventListener('keydown', onKeyDown);

  const resizeObserver = typeof ResizeObserver !== 'undefined'
    ? new ResizeObserver(() => syncIndicator(false))
    : null;
  resizeObserver?.observe(container);

  function buildTabs(tabs) {
    const key = tabs.map((t) => t.id).join(',');
    if (key === lastStructureKey) return;
    lastStructureKey = key;

    for (const child of [...container.children]) {
      if (child !== indicator) child.remove();
    }
    tabButtons = new Map();

    for (const t of tabs) {
      const btn = el('button', 'chat-filter-tab');
      btn.type = 'button';
      btn.dataset.tab = t.id;
      btn.id = `chatTab-${t.id}`;
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-controls', 'chatTabPanel');

      const label = el('span', 'chat-filter-tab-label', t.label);
      const countPill = el('span', 'chat-filter-count tabular-nums', String(t.count));
      btn.appendChild(label);
      btn.appendChild(countPill);

      btn.addEventListener('click', () => onSelectTab?.(t.id));
      container.appendChild(btn);
      tabButtons.set(t.id, btn);
    }
  }

  return {
    update({ activeTab = 'all', counts = {}, viewArchived = false }) {
      container.classList.toggle('hidden', viewArchived);
      if (viewArchived) return;

      const tabs = [
        { id: 'all', label: 'All', count: counts.allCount ?? 0 },
        { id: 'favorites', label: 'Favorites', count: counts.favoritesCount ?? 0 },
        { id: 'unread', label: 'Unread', count: counts.unreadCount ?? 0 },
      ];
      if (counts.hasGroups) {
        tabs.push({ id: 'groups', label: 'Groups', count: counts.groupsCount ?? 0 });
      }

      const prevTab = currentTab;
      currentTab = tabs.some((t) => t.id === activeTab) ? activeTab : 'all';
      buildTabs(tabs);

      for (const t of tabs) {
        const btn = tabButtons.get(t.id);
        if (!btn) continue;
        const isActive = t.id === currentTab;
        btn.classList.toggle('active', isActive);
        btn.setAttribute('aria-selected', String(isActive));
        btn.tabIndex = isActive ? 0 : -1;
        const pill = btn.querySelector('.chat-filter-count');
        if (pill) pill.textContent = String(t.count);
      }

      const panel = document.getElementById('chatTabPanel');
      if (panel) {
        panel.setAttribute('aria-labelledby', `chatTab-${currentTab}`);
      }

      requestAnimationFrame(() => syncIndicator(prevTab !== currentTab));
    },
    destroy() {
      container.removeEventListener('keydown', onKeyDown);
      resizeObserver?.disconnect();
    },
  };
}
