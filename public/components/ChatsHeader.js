import { clearEl, createAvatarElement, el, icon } from './icons.js';

/**
 * Sticky glassmorphic top app bar for the Chats list.
 * Wires user profile avatar, search toggle, and overflow actions popover.
 */
export function createChatsHeader({
  container,
  onOpenProfile,
  onToggleSearch,
  onMarkAllRead,
  onManageFavorites,
  onToggleArchived,
  onMenuOpen,
}) {
  let menuOpen = false;

  clearEl(container);
  container.className = 'chats-app-bar';

  const left = el('div', 'chats-app-bar-left');
  const avatarBtn = el('button', 'app-bar-avatar-btn');
  avatarBtn.id = 'btnChatsProfileAvatar';
  avatarBtn.type = 'button';
  avatarBtn.title = 'Profile & Settings';
  avatarBtn.setAttribute('aria-label', 'Open profile and settings');
  const avatarSlot = el('span', 'app-bar-avatar-slot');
  avatarSlot.id = 'chatsHeaderUserAvatar';
  avatarSlot.appendChild(createAvatarElement({ name: '?', sizeClass: 'avatar-sm', colorClass: 'avatar-c2', initialsText: '?' }));
  avatarBtn.appendChild(avatarSlot);
  avatarBtn.addEventListener('click', () => {
    closeMenu();
    onOpenProfile?.();
  });
  left.appendChild(avatarBtn);

  const center = el('div', 'chats-app-bar-center');
  const title = el('h1', 'chats-app-bar-title', 'Chats');
  title.id = 'chatsHeaderTitle';
  center.appendChild(title);

  // Preserve exact DOM IDs expected by existing SSE connection status logic
  const connPill = el('span', 'connection-pill hidden');
  connPill.id = 'connectionStatus';
  connPill.setAttribute('aria-live', 'polite');
  connPill.appendChild(el('span', 'status-dot'));
  const connText = el('span', '', 'Reconnecting...');
  connText.id = 'connectionStatusText';
  connPill.appendChild(connText);
  center.appendChild(connPill);

  const right = el('div', 'chats-app-bar-right');

  const searchToggleBtn = el('button', 'app-bar-icon-btn');
  searchToggleBtn.id = 'btnToggleChatSearch';
  searchToggleBtn.type = 'button';
  searchToggleBtn.title = 'Toggle search';
  searchToggleBtn.setAttribute('aria-label', 'Toggle search bar');
  searchToggleBtn.setAttribute('aria-expanded', 'true');
  searchToggleBtn.setAttribute('aria-controls', 'chatSearchWrap');
  searchToggleBtn.appendChild(icon('search'));
  searchToggleBtn.addEventListener('click', () => {
    closeMenu();
    onToggleSearch?.();
  });
  right.appendChild(searchToggleBtn);

  const menuAnchor = el('div', 'popover-anchor');
  const overflowBtn = el('button', 'app-bar-icon-btn overflow-menu-btn');
  overflowBtn.id = 'btnChatsOverflowMenu';
  overflowBtn.type = 'button';
  overflowBtn.title = 'More options';
  overflowBtn.setAttribute('aria-label', 'More chat options');
  overflowBtn.setAttribute('aria-haspopup', 'menu');
  overflowBtn.setAttribute('aria-expanded', 'false');
  overflowBtn.appendChild(icon('more-horizontal'));
  const overflowDot = el('span', 'overflow-unread-dot hidden');
  overflowDot.setAttribute('aria-hidden', 'true');
  overflowBtn.appendChild(overflowDot);

  const menu = el('div', 'obsidian-popover hidden');
  menu.id = 'chatsOverflowMenu';
  menu.setAttribute('role', 'menu');
  menu.setAttribute('aria-label', 'Chat list options');

  const markReadBtn = el('button', 'popover-item');
  markReadBtn.id = 'menuMarkAllRead';
  markReadBtn.type = 'button';
  markReadBtn.setAttribute('role', 'menuitem');
  markReadBtn.appendChild(icon('check-circle'));
  const markReadLabel = el('span', 'popover-item-label', 'Mark all as read');
  markReadBtn.appendChild(markReadLabel);
  const markReadBadge = el('span', 'popover-item-meta tabular-nums hidden', '0');
  markReadBtn.appendChild(markReadBadge);
  markReadBtn.addEventListener('click', () => {
    closeMenu();
    onMarkAllRead?.();
  });

  const manageFavBtn = el('button', 'popover-item');
  manageFavBtn.id = 'menuManageFavorites';
  manageFavBtn.type = 'button';
  manageFavBtn.setAttribute('role', 'menuitem');
  manageFavBtn.appendChild(icon('star'));
  manageFavBtn.appendChild(el('span', 'popover-item-label', 'Manage favorites'));
  const favMeta = el('span', 'popover-item-meta tabular-nums hidden', '0');
  manageFavBtn.appendChild(favMeta);
  manageFavBtn.addEventListener('click', () => {
    closeMenu();
    onManageFavorites?.();
  });

  const divider = el('div', 'popover-divider');
  divider.setAttribute('role', 'separator');

  const archivedBtn = el('button', 'popover-item');
  archivedBtn.id = 'menuToggleArchived';
  archivedBtn.type = 'button';
  archivedBtn.setAttribute('role', 'menuitem');
  archivedBtn.appendChild(icon('archive'));
  const archivedLabel = el('span', 'popover-item-label', 'Archived');
  archivedBtn.appendChild(archivedLabel);
  const archivedMeta = el('span', 'popover-item-meta tabular-nums hidden', '0');
  archivedBtn.appendChild(archivedMeta);
  archivedBtn.addEventListener('click', () => {
    closeMenu();
    onToggleArchived?.();
  });

  menu.appendChild(markReadBtn);
  menu.appendChild(manageFavBtn);
  menu.appendChild(divider);
  menu.appendChild(archivedBtn);

  function closeMenu({ restoreFocus = false } = {}) {
    if (!menuOpen) return;
    menuOpen = false;
    menu.classList.add('hidden');
    overflowBtn.setAttribute('aria-expanded', 'false');
    if (restoreFocus) overflowBtn.focus();
  }

  function openMenu() {
    onMenuOpen?.();
    menuOpen = true;
    menu.classList.remove('hidden');
    overflowBtn.setAttribute('aria-expanded', 'true');
    const first = menu.querySelector('button:not([disabled])');
    first?.focus();
  }

  overflowBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (menuOpen) closeMenu();
    else openMenu();
  });

  menuAnchor.appendChild(overflowBtn);
  menuAnchor.appendChild(menu);
  right.appendChild(menuAnchor);

  container.appendChild(left);
  container.appendChild(center);
  container.appendChild(right);

  const onDocClick = (e) => {
    if (menuOpen && !menuAnchor.contains(e.target)) {
      closeMenu();
    }
  };
  document.addEventListener('click', onDocClick);

  const onKeyDown = (e) => {
    if (!menuOpen) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeMenu({ restoreFocus: true });
      return;
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      const items = [...menu.querySelectorAll('button:not([disabled])')];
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

  return {
    update({
      username = '',
      avatarUrl = null,
      colorClass = 'avatar-c2',
      initialsText = '?',
      searchExpanded = true,
      markReadCount = 0,
      favoritesCount = 0,
      archivedCount = 0,
      archivedUnreadCount = 0,
      viewArchived = false,
    }) {
      clearEl(avatarSlot);
      avatarSlot.appendChild(
        createAvatarElement({ name: username, avatarUrl, sizeClass: 'avatar-sm', colorClass, initialsText })
      );
      title.textContent = viewArchived ? 'Archived' : 'Chats';
      searchToggleBtn.setAttribute('aria-expanded', String(searchExpanded));
      searchToggleBtn.classList.toggle('is-active', searchExpanded);

      markReadBtn.disabled = markReadCount === 0;
      markReadBadge.textContent = markReadCount > 99 ? '99+' : String(markReadCount);
      markReadBadge.classList.toggle('hidden', markReadCount === 0);

      favMeta.textContent = String(favoritesCount);
      favMeta.classList.toggle('hidden', favoritesCount === 0);

      const showArchUnread = !viewArchived && archivedUnreadCount > 0;
      overflowDot.classList.toggle('hidden', !showArchUnread);
      overflowBtn.setAttribute(
        'aria-label',
        showArchUnread ? `More chat options (${archivedUnreadCount} unread in archived)` : 'More chat options'
      );

      archivedLabel.textContent = viewArchived ? 'Back to Chats' : 'Archived';
      if (showArchUnread) {
        archivedMeta.textContent = `${archivedUnreadCount} unread`;
        archivedMeta.classList.add('is-accent');
        archivedMeta.classList.remove('hidden');
      } else {
        archivedMeta.textContent = String(archivedCount);
        archivedMeta.classList.remove('is-accent');
        archivedMeta.classList.toggle('hidden', archivedCount === 0 || viewArchived);
      }
    },
    closeMenu,
    isMenuOpen: () => menuOpen,
    destroy() {
      document.removeEventListener('click', onDocClick);
      document.removeEventListener('keydown', onKeyDown);
    },
  };
}
