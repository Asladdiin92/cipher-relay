/**
 * Coordinates the fixed frosted dark bottom navigation bar active state and unread badge.
 */
export function createBottomNav({ container, onSelectNav }) {
  if (!container) {
    return {
      update() {},
    };
  }

  const buttons = [...container.querySelectorAll('.bottom-nav-btn')];
  for (const btn of buttons) {
    btn.addEventListener('click', () => onSelectNav?.(btn.dataset.nav));
  }

  const badgeEl = container.querySelector('#mobileUnreadBadge');

  return {
    update({ activeNav = 'chats', totalUnread = 0 }) {
      const isChatsNav = activeNav === 'chats' || activeNav === 'contact';
      const isSettingsNav = activeNav === 'settings' || activeNav === 'developer';

      for (const btn of buttons) {
        const active = (btn.dataset.nav === 'chats' && isChatsNav) ||
          (btn.dataset.nav === 'settings' && isSettingsNav);
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-current', active ? 'page' : 'false');
      }

      if (badgeEl) {
        badgeEl.textContent = totalUnread > 99 ? '99+' : String(totalUnread);
        badgeEl.classList.toggle('hidden', totalUnread === 0);
      }
    },
  };
}
