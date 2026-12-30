const TAG_EMOJI_HINTS = {
  reading: '📖',
  books: '📚',
  cycling: '🚲',
  bike: '🚲',
  gym: '🏋️',
  fitness: '💪',
  nature: '🌲',
  hiking: '🥾',
  music: '🎵',
  work: '💼',
  security: '🔒',
  crypto: '🔑',
  dev: '💻',
  design: '🎨',
  coffee: '☕',
  travel: '✈️',
  gaming: '🎮',
};

/**
 * Normalizes a thread + optional backend directory metadata into a unified view model.
 * Keeps existing CipherRelay schemas working with zero breaking changes.
 */
export function normalizeChatItem(raw, context = {}) {
  const {
    me = '',
    directoryEntry = null,
    favoritePeers = [],
    pinnedPeers = [],
    mutedPeers = [],
    archivedPeers = [],
    verifiedFingerprints = {},
    previewText = '',
    searchCorpus = '',
  } = context;

  const peer = raw.peer ?? raw.id ?? raw.username ?? '';
  const name = raw.name ?? raw.displayName ?? peer;
  const isSelf = Boolean(me && peer === me);
  const displayName = raw.displayName
    ? raw.displayName
    : isSelf
      ? `${name} (You)`
      : name;

  const fingerprint = raw.fingerprint ?? directoryEntry?.fingerprint ?? null;
  const savedVerifiedFp = verifiedFingerprints?.[peer] ?? null;
  const isCryptoVerified = Boolean(
    fingerprint && savedVerifiedFp && savedVerifiedFp === fingerprint
  );

  const rawTags = raw.tags ?? directoryEntry?.tags ?? [];
  const tags = Array.isArray(rawTags)
    ? rawTags
        .map((t) => {
          if (typeof t === 'string') {
            const label = t.trim();
            if (!label) return null;
            return { label, icon: TAG_EMOJI_HINTS[label.toLowerCase()] || '' };
          }
          if (t && typeof t === 'object' && t.label) {
            const label = String(t.label).trim();
            if (!label) return null;
            return {
              label,
              icon: t.icon ?? TAG_EMOJI_HINTS[label.toLowerCase()] ?? '',
            };
          }
          return null;
        })
        .filter(Boolean)
    : [];

  const last = raw.last ?? null;
  const lastTimestampIso = raw.lastMessageAt ?? last?.receivedAt ?? null;
  const sortTs = Number.isFinite(raw.sortTs)
    ? raw.sortTs
    : lastTimestampIso
      ? Date.parse(lastTimestampIso) || 0
      : 0;

  return {
    peer,
    name,
    displayName,
    isSelf,
    age: raw.age ?? directoryEntry?.age ?? null,
    subtitle: raw.subtitle ?? directoryEntry?.subtitle ?? null,
    avatarUrl: raw.avatarUrl ?? directoryEntry?.avatarUrl ?? null,
    messages: Array.isArray(raw.messages) ? raw.messages : [],
    last,
    lastMessage: raw.lastMessage ?? previewText ?? '',
    lastTimestampIso,
    sortTs,
    unreadCount: Number(raw.unreadCount ?? 0) || 0,
    isOnline: Boolean(raw.isOnline ?? directoryEntry?.isOnline ?? false),
    lastSeen: raw.lastSeen ?? directoryEntry?.lastSeen ?? null,
    isFavorite: Boolean(raw.isFavorite ?? favoritePeers.includes(peer)),
    isPinned: Boolean(raw.isPinned ?? raw.pinned ?? pinnedPeers.includes(peer)),
    isVip: Boolean(raw.isVip ?? directoryEntry?.isVip ?? false),
    isVerified: Boolean(raw.isVerified ?? directoryEntry?.isVerified ?? isCryptoVerified),
    isGroup: Boolean(raw.isGroup ?? directoryEntry?.isGroup ?? false),
    isArchived: Boolean(raw.isArchived ?? archivedPeers.includes(peer)),
    muted: Boolean(raw.muted ?? mutedPeers.includes(peer)),
    tags,
    searchCorpus: searchCorpus || '',
  };
}

/**
 * Computes live badge counts across active (non-archived) and archived conversations.
 */
export function computeChatCounts(chats) {
  let allCount = 0;
  let favoritesCount = 0;
  let unreadCount = 0;
  let groupsCount = 0;
  let archivedCount = 0;
  let archivedUnreadCount = 0;

  for (const chat of chats) {
    if (chat.isArchived) {
      archivedCount += 1;
      if (chat.unreadCount > 0) archivedUnreadCount += 1;
      continue;
    }
    allCount += 1;
    if (chat.isFavorite) favoritesCount += 1;
    if (chat.unreadCount > 0) unreadCount += 1;
    if (chat.isGroup) groupsCount += 1;
  }

  return {
    allCount,
    favoritesCount,
    unreadCount,
    groupsCount,
    archivedCount,
    archivedUnreadCount,
    hasGroups: groupsCount > 0,
  };
}

/**
 * Returns true when at least one chat includes live online status or lastSeen metadata.
 */
export function hasAnyPresenceData(chats) {
  return chats.some((chat) => chat.isOnline || Boolean(chat.lastSeen));
}

function getLastSeenTs(chat) {
  if (!chat.lastSeen) return 0;
  if (typeof chat.lastSeen === 'number') return chat.lastSeen;
  const parsed = Date.parse(chat.lastSeen);
  return Number.isNaN(parsed) ? 0 : parsed;
}

/**
 * Non-mutating filtering & sorting pipeline for normalized chat items.
 */
export function filterAndSortChats(
  chats,
  {
    activeTab = 'all',
    searchQuery = '',
    sortBy = 'newest',
    viewArchived = false,
  } = {}
) {
  const q = String(searchQuery || '').trim().toLowerCase();

  let result = chats.filter((chat) =>
    viewArchived ? chat.isArchived : !chat.isArchived
  );

  if (!viewArchived) {
    if (activeTab === 'favorites') {
      result = result.filter((chat) => chat.isFavorite);
    } else if (activeTab === 'unread') {
      result = result.filter((chat) => chat.unreadCount > 0);
    } else if (activeTab === 'groups') {
      result = result.filter((chat) => chat.isGroup);
    }
  }

  if (q) {
    result = result.filter((chat) => {
      if (chat.name.toLowerCase().includes(q)) return true;
      if (chat.displayName.toLowerCase().includes(q)) return true;
      if (chat.lastMessage.toLowerCase().includes(q)) return true;
      if (chat.tags.some((t) => t.label.toLowerCase().includes(q))) return true;
      if (chat.searchCorpus && chat.searchCorpus.includes(q)) return true;
      return false;
    });
  }

  return [...result].sort((a, b) => {
    if (sortBy === 'name') {
      return a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });
    }
    if (sortBy === 'unread') {
      if (b.unreadCount !== a.unreadCount) return b.unreadCount - a.unreadCount;
      if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
      if (b.sortTs !== a.sortTs) return b.sortTs - a.sortTs;
      return a.name.localeCompare(b.name);
    }
    if (sortBy === 'online') {
      if (a.isOnline !== b.isOnline) return a.isOnline ? -1 : 1;
      const seenDiff = getLastSeenTs(b) - getLastSeenTs(a);
      if (seenDiff !== 0) return seenDiff;
      if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
      if (b.sortTs !== a.sortTs) return b.sortTs - a.sortTs;
      return a.name.localeCompare(b.name);
    }
    // Default: 'newest' (keep pinned chats on top)
    if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
    if (b.sortTs !== a.sortTs) return b.sortTs - a.sortTs;
    return a.name.localeCompare(b.name);
  });
}

/**
 * Formats chat row timestamp matching the reference style ("Now", "12:20 AM", "Yesterday", "Dec 20", "Dec 20, 2025").
 */
export function formatChatTimestamp(iso, nowMs = Date.now()) {
  if (!iso) return '';
  const d = new Date(iso);
  const ts = d.getTime();
  if (Number.isNaN(ts)) return '';

  const diffMs = nowMs - ts;
  if (diffMs >= -5000 && diffMs < 60_000) return 'Now';

  const now = new Date(nowMs);
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', hour12: true });
  }
  const y = new Date(nowMs);
  y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  if (d.getFullYear() !== now.getFullYear()) {
    return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
  }
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

/**
 * Formats compact offline presence pill ("12m", "2h", "3d") when lastSeen is provided.
 */
export function formatLastSeenBadge(lastSeen, nowMs = Date.now()) {
  if (!lastSeen) return '';
  if (typeof lastSeen === 'string' && /^\d+[mhdw]$/.test(lastSeen.trim())) {
    return lastSeen.trim();
  }
  const ts = typeof lastSeen === 'number' ? lastSeen : Date.parse(lastSeen);
  if (Number.isNaN(ts)) return '';
  const mins = Math.max(1, Math.floor((nowMs - ts) / 60_000));
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h`;
  const days = Math.floor(hrs / 24);
  if (days < 7) return `${days}d`;
  return `${Math.floor(days / 7)}w`;
}
