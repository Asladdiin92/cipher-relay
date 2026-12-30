import { createAvatarElement, crownBadgeIcon, el, icon, verifiedBadgeIcon } from './icons.js';
import { formatChatTimestamp, formatLastSeenBadge } from './chatAdapter.js';

/**
 * Rich dark obsidian chat list row with inset divider, status dot/badge,
 * optional VIP/pin crown badge, verified checkmark, conditional tags,
 * delivery checkmarks, unread gradient badge, favorite toggle, and long-press/context menu.
 */
export function renderChatListItem({
  chat,
  isActive = false,
  me = '',
  avatarColorClass = 'avatar-c0',
  initialsText = '?',
  onOpenChat,
  onToggleFavorite,
  onOpenContextMenu,
}) {
  const row = el(
    'div',
    `chat-item${isActive ? ' active' : ''}${chat.unreadCount > 0 ? ' has-unread' : ''}${chat.isFavorite ? ' is-favorite' : ''}`
  );
  row.setAttribute('role', 'listitem');
  row.dataset.peer = chat.peer;

  // Primary clickable area (valid HTML: favorite star button sits as sibling)
  const mainBtn = el('button', 'chat-item-trigger');
  mainBtn.type = 'button';
  const timeText = chat.lastTimestampIso ? formatChatTimestamp(chat.lastTimestampIso) : '';
  const unreadLabel = chat.unreadCount > 0 ? `, ${chat.unreadCount} unread` : '';
  mainBtn.setAttribute(
    'aria-label',
    `${chat.displayName}${unreadLabel}. ${chat.lastMessage || 'Start a conversation'}${timeText ? `, ${timeText}` : ''}`
  );

  // 1. Avatar Column (52x52)
  const avatarCol = el('div', 'chat-avatar-col');
  avatarCol.appendChild(
    createAvatarElement({
      name: chat.name,
      avatarUrl: chat.avatarUrl,
      sizeClass: 'avatar-chat',
      colorClass: avatarColorClass,
      initialsText,
    })
  );

  // Optional top-left VIP/Pinned micro-badge
  if (chat.isVip || chat.isPinned) {
    const cornerBadge = el('span', `avatar-corner-badge${chat.isVip ? ' is-vip' : ' is-pinned'}`);
    cornerBadge.title = chat.isVip ? 'VIP' : 'Pinned';
    cornerBadge.setAttribute('aria-hidden', 'true');
    if (chat.isVip) {
      cornerBadge.appendChild(crownBadgeIcon());
    } else {
      cornerBadge.appendChild(icon('pin', 'corner-pin-ico', { strokeWidth: '2.2' }));
    }
    avatarCol.appendChild(cornerBadge);
  }

  // Bottom-right presence indicator: green online dot OR compact dark lastSeen pill
  if (chat.isOnline) {
    const dot = el('span', 'avatar-online-dot');
    dot.title = 'Online';
    dot.setAttribute('aria-hidden', 'true');
    avatarCol.appendChild(dot);
  } else if (chat.lastSeen) {
    const seenLabel = formatLastSeenBadge(chat.lastSeen);
    if (seenLabel) {
      const seenPill = el('span', 'avatar-last-seen tabular-nums', seenLabel);
      seenPill.title = `Last seen ${seenLabel} ago`;
      seenPill.setAttribute('aria-hidden', 'true');
      avatarCol.appendChild(seenPill);
    }
  }

  // 2. Content Column (Center, flex-1, min-width: 0)
  const contentCol = el('div', 'chat-item-content');

  // Line 1: Name + optional age + verified checkmark + muted flag
  const line1 = el('div', 'chat-item-name-row');
  const titleText = chat.age !== null && chat.age !== undefined && chat.age !== ''
    ? `${chat.displayName}, ${chat.age}`
    : chat.displayName;
  line1.appendChild(el('span', 'chat-item-name', titleText));

  if (chat.isVerified) {
    const verified = el('span', 'chat-verified-badge');
    verified.title = 'Verified';
    verified.setAttribute('aria-label', 'Verified');
    verified.appendChild(verifiedBadgeIcon());
    line1.appendChild(verified);
  }

  if (chat.muted) {
    const muted = el('span', 'chat-muted-flag icon-xs');
    muted.title = 'Muted';
    muted.setAttribute('aria-label', 'Muted');
    muted.appendChild(icon('bell-off'));
    line1.appendChild(muted);
  }

  if (chat.isArchived) {
    const arch = el('span', 'chat-muted-flag icon-xs');
    arch.title = 'Archived';
    arch.setAttribute('aria-label', 'Archived');
    arch.appendChild(icon('archive'));
    line1.appendChild(arch);
  }

  contentCol.appendChild(line1);

  // Line 2: Single-line truncated message preview + outgoing delivery checkmarks
  const line2 = el('div', `chat-item-preview${chat.unreadCount > 0 ? ' is-unread' : ''}`);
  if (chat.last && chat.last.from === me) {
    const rSpan = el('span', `icon-xs receipt-icon${chat.last.readAt ? ' is-read' : ''}`);
    rSpan.title = chat.last.readAt ? 'Read' : 'Sent';
    rSpan.appendChild(icon(chat.last.readAt ? 'check-double' : 'check'));
    line2.appendChild(rSpan);
  }
  line2.appendChild(
    el('span', 'chat-item-preview-text', chat.lastMessage || 'Start a conversation')
  );
  contentCol.appendChild(line2);

  // Line 3 (optional): Compact dark tag pills
  if (chat.tags && chat.tags.length > 0) {
    const tagsRow = el('div', 'chat-item-tags');
    for (const t of chat.tags.slice(0, 4)) {
      const chip = el('span', 'chat-tag-chip');
      if (t.icon) {
        chip.appendChild(el('span', 'chat-tag-emoji', t.icon));
      }
      chip.appendChild(el('span', 'chat-tag-label', t.label));
      tagsRow.appendChild(chip);
    }
    contentCol.appendChild(tagsRow);
  }

  // 3. Meta Column (Right)
  const metaCol = el('div', 'chat-item-meta');
  metaCol.appendChild(
    el(
      'span',
      `chat-item-time tabular-nums${chat.unreadCount > 0 ? ' has-unread' : ''}`,
      timeText
    )
  );

  const metaBottom = el('div', 'chat-item-meta-bottom');
  if (chat.unreadCount > 0) {
    const badge = el(
      'span',
      'chat-item-badge tabular-nums',
      chat.unreadCount > 99 ? '99+' : String(chat.unreadCount)
    );
    metaBottom.appendChild(badge);
  }
  metaCol.appendChild(metaBottom);

  mainBtn.appendChild(avatarCol);
  mainBtn.appendChild(contentCol);
  mainBtn.appendChild(metaCol);
  let longPressTimer = null;
  let moved = false;
  let didLongPress = false;
  let startX = 0;
  let startY = 0;

  mainBtn.addEventListener('click', (e) => {
    if (didLongPress) {
      didLongPress = false;
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    onOpenChat?.(chat.peer);
  });

  // Favorite star toggle (sibling button for valid HTML & crisp hover/focus access)
  const favBtn = el('button', `chat-item-fav-btn${chat.isFavorite ? ' is-favorite' : ''}`);
  favBtn.type = 'button';
  favBtn.title = chat.isFavorite ? 'Remove from favorites' : 'Add to favorites';
  favBtn.setAttribute(
    'aria-label',
    chat.isFavorite ? `Remove ${chat.displayName} from favorites` : `Add ${chat.displayName} to favorites`
  );
  favBtn.setAttribute('aria-pressed', String(chat.isFavorite));
  favBtn.appendChild(icon('star', 'fav-star-ico', { filled: chat.isFavorite, strokeWidth: '1.9' }));
  favBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    onToggleFavorite?.(chat.peer);
  });

  // Right-click context menu & mobile long-press
  row.addEventListener('contextmenu', (e) => {
    if (!onOpenContextMenu) return;
    e.preventDefault();
    onOpenContextMenu(chat, { x: e.clientX, y: e.clientY, anchor: row, returnFocusEl: mainBtn });
  });

  mainBtn.addEventListener(
    'touchstart',
    (e) => {
      if (!onOpenContextMenu || e.touches.length !== 1) return;
      moved = false;
      didLongPress = false;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      longPressTimer = setTimeout(() => {
        if (!moved) {
          didLongPress = true;
          onOpenContextMenu(chat, { x: startX, y: startY, anchor: row, returnFocusEl: mainBtn });
        }
      }, 520);
    },
    { passive: true }
  );
  mainBtn.addEventListener(
    'touchmove',
    (e) => {
      if (!longPressTimer || e.touches.length !== 1) return;
      const dx = Math.abs(e.touches[0].clientX - startX);
      const dy = Math.abs(e.touches[0].clientY - startY);
      if (dx > 10 || dy > 10) {
        moved = true;
        clearTimeout(longPressTimer);
        longPressTimer = null;
      }
    },
    { passive: true }
  );
  const cancelLongPress = () => {
    if (longPressTimer) {
      clearTimeout(longPressTimer);
      longPressTimer = null;
    }
  };
  mainBtn.addEventListener('touchend', cancelLongPress, { passive: true });
  mainBtn.addEventListener('touchcancel', cancelLongPress, { passive: true });

  row.appendChild(mainBtn);
  row.appendChild(favBtn);
  return row;
}
