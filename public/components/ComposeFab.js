import { clearEl, icon } from './icons.js';

/**
 * Configures the floating compose action button (FAB) wired to the New Chat modal.
 */
export function wireComposeFab(buttonEl, { onCompose }) {
  if (!buttonEl) return;
  buttonEl.className = 'floating-compose-btn';
  buttonEl.title = 'New chat';
  buttonEl.setAttribute('aria-label', 'Start a new conversation');
  clearEl(buttonEl);
  buttonEl.appendChild(icon('edit', 'fab-ico', { strokeWidth: '2.1' }));
  buttonEl.addEventListener('click', () => onCompose?.());
}
