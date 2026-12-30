import { el, icon } from './icons.js';

export const SORT_OPTIONS = [
  { id: 'newest', label: 'Newest' },
  { id: 'unread', label: 'Unread first' },
  { id: 'online', label: 'Online first' },
  { id: 'name', label: 'Name A–Z' },
];

/**
 * Interactive sort dropdown menu wired to reactive sortBy state.
 */
export function createSortDropdown({ initialSort = 'newest', onSelectSort, onMenuOpen }) {
  let currentSort = initialSort;
  let open = false;
  let presenceAvailable = false;

  const anchor = el('div', 'popover-anchor sort-anchor');
  const trigger = el('button', 'sort-trigger-btn');
  trigger.id = 'btnSortChats';
  trigger.type = 'button';
  trigger.setAttribute('aria-haspopup', 'menu');
  trigger.setAttribute('aria-expanded', 'false');
  trigger.setAttribute('aria-label', 'Sort conversations');
  trigger.appendChild(icon('sort', 'sort-ico'));
  const triggerLabel = el('span', 'sort-trigger-label', 'Sort by');
  trigger.appendChild(triggerLabel);
  const activeDot = el('span', 'sort-active-dot hidden');
  activeDot.setAttribute('aria-hidden', 'true');
  trigger.appendChild(activeDot);

  const menu = el('div', 'obsidian-popover sort-popover hidden');
  menu.id = 'sortDropdownMenu';
  menu.setAttribute('role', 'menu');
  menu.setAttribute('aria-label', 'Sort conversations by');

  const optionBtns = new Map();
  let onlineHintEl = null;

  for (const opt of SORT_OPTIONS) {
    const btn = el('button', 'popover-item');
    btn.type = 'button';
    btn.dataset.sort = opt.id;
    btn.setAttribute('role', 'menuitemradio');
    btn.setAttribute('aria-checked', String(opt.id === currentSort));

    const labelWrap = el('span', 'popover-item-label-stack');
    labelWrap.appendChild(el('span', 'popover-item-label', opt.label));
    if (opt.id === 'online') {
      onlineHintEl = el('small', 'popover-item-sub hidden', 'No live presence yet');
      labelWrap.appendChild(onlineHintEl);
    }

    const check = el('span', 'popover-check icon-xs');
    check.appendChild(icon('check'));
    btn.appendChild(labelWrap);
    btn.appendChild(check);

    btn.addEventListener('click', () => {
      currentSort = opt.id;
      syncUI();
      close();
      onSelectSort?.(opt.id);
    });

    menu.appendChild(btn);
    optionBtns.set(opt.id, btn);
  }

  function syncUI() {
    const activeOpt = SORT_OPTIONS.find((o) => o.id === currentSort) || SORT_OPTIONS[0];
    trigger.title = `Sort by: ${activeOpt.label}`;
    trigger.setAttribute('aria-label', `Sort conversations, currently ${activeOpt.label}`);
    activeDot.classList.toggle('hidden', currentSort === 'newest');
    if (onlineHintEl) {
      onlineHintEl.classList.toggle('hidden', presenceAvailable);
    }
    for (const [id, btn] of optionBtns.entries()) {
      const checked = id === currentSort;
      btn.classList.toggle('is-active', checked);
      btn.setAttribute('aria-checked', String(checked));
    }
  }

  function close({ restoreFocus = false } = {}) {
    if (!open) return;
    open = false;
    menu.classList.add('hidden');
    trigger.setAttribute('aria-expanded', 'false');
    if (restoreFocus) trigger.focus();
  }

  function openMenu() {
    onMenuOpen?.();
    open = true;
    menu.classList.remove('hidden');
    trigger.setAttribute('aria-expanded', 'true');
    const activeBtn = optionBtns.get(currentSort) || [...optionBtns.values()][0];
    activeBtn?.focus();
  }

  trigger.addEventListener('click', (e) => {
    e.stopPropagation();
    if (open) close();
    else openMenu();
  });

  const onDocClick = (e) => {
    if (open && !anchor.contains(e.target)) close();
  };
  document.addEventListener('click', onDocClick);

  const onKeyDown = (e) => {
    if (!open) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close({ restoreFocus: true });
      return;
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      const items = [...optionBtns.values()];
      const idx = items.indexOf(document.activeElement);
      if (idx === -1) return;
      e.preventDefault();
      const next = e.key === 'ArrowDown'
        ? (idx + 1) % items.length
        : (idx - 1 + items.length) % items.length;
      items[next]?.focus();
    }
  };
  document.addEventListener('keydown', onKeyDown);

  anchor.appendChild(trigger);
  anchor.appendChild(menu);
  syncUI();

  return {
    element: anchor,
    update(sortBy, { hasPresenceData = false } = {}) {
      currentSort = sortBy;
      presenceAvailable = Boolean(hasPresenceData);
      syncUI();
    },
    close,
    isOpen: () => open,
    destroy() {
      document.removeEventListener('click', onDocClick);
      document.removeEventListener('keydown', onKeyDown);
    },
  };
}
