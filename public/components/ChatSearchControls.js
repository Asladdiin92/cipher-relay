import { clearEl, el, icon } from './icons.js';
import { createSortDropdown } from './SortDropdown.js';

/**
 * Search pill bar (collapsible via header search toggle) + sub-header row ("Messages (N)" + SortDropdown).
 */
export function createChatSearchControls({
  container,
  initialSort = 'newest',
  onSearchChange,
  onClearSearch,
  onSelectSort,
  onSortMenuOpen,
  onExitArchived,
}) {
  clearEl(container);
  container.className = 'chat-search-controls';

  // Archived banner (shown only when viewing archived chats)
  const archivedBanner = el('div', 'archived-banner hidden');
  archivedBanner.id = 'archivedBanner';
  const archivedInfo = el('div', 'archived-banner-info');
  archivedInfo.appendChild(icon('archive', 'archived-banner-ico'));
  archivedInfo.appendChild(el('span', '', 'Viewing archived chats'));
  const backArchivedBtn = el('button', 'archived-back-btn', 'Back');
  backArchivedBtn.type = 'button';
  backArchivedBtn.addEventListener('click', () => onExitArchived?.());
  archivedBanner.appendChild(archivedInfo);
  archivedBanner.appendChild(backArchivedBtn);
  container.appendChild(archivedBanner);

  // Full-width pill search input
  const searchWrap = el('div', 'search-wrap obsidian-search-wrap');
  searchWrap.id = 'chatSearchWrap';

  const searchIcon = el('span', 'search-icon');
  searchIcon.appendChild(icon('search'));

  const input = document.createElement('input');
  input.id = 'chatSearchInput';
  input.type = 'search';
  input.placeholder = 'Search messages or people...';
  input.autocomplete = 'off';
  input.setAttribute('aria-label', 'Search messages or people');

  const clearBtn = el('button', 'search-clear hidden');
  clearBtn.id = 'btnClearSearch';
  clearBtn.type = 'button';
  clearBtn.title = 'Clear search';
  clearBtn.setAttribute('aria-label', 'Clear search');
  clearBtn.appendChild(icon('x'));

  input.addEventListener('input', (e) => {
    const val = e.target.value;
    clearBtn.classList.toggle('hidden', !val);
    onSearchChange?.(val);
  });

  clearBtn.addEventListener('click', () => {
    input.value = '';
    clearBtn.classList.add('hidden');
    onClearSearch?.();
    input.focus();
  });

  searchWrap.appendChild(searchIcon);
  searchWrap.appendChild(input);
  searchWrap.appendChild(clearBtn);
  container.appendChild(searchWrap);

  // Sub-header row: dynamic heading "Messages (N)" / "Results (N)" on left, Sort dropdown on right
  const subHeader = el('div', 'chat-list-subheader');
  const heading = el('h2', 'chat-list-heading tabular-nums', 'Messages (0)');
  heading.id = 'chatListHeading';

  const sortDropdown = createSortDropdown({
    initialSort,
    onSelectSort,
    onMenuOpen: onSortMenuOpen,
  });

  subHeader.appendChild(heading);
  subHeader.appendChild(sortDropdown.element);
  container.appendChild(subHeader);

  const sortHint = el('p', 'sort-presence-hint hidden', 'Presence status unavailable — showing newest order');
  sortHint.id = 'sortPresenceHint';
  container.appendChild(sortHint);

  return {
    update({
      count = 0,
      sortBy = 'newest',
      searchQuery = '',
      searchExpanded = true,
      viewArchived = false,
      activeTab = 'all',
      headingLabel = '',
      hasPresenceData = false,
    }) {
      archivedBanner.classList.toggle('hidden', !viewArchived);
      searchWrap.classList.toggle('is-collapsed', !searchExpanded);
      searchWrap.setAttribute('aria-hidden', String(!searchExpanded));
      input.tabIndex = searchExpanded ? 0 : -1;
      clearBtn.tabIndex = searchExpanded ? 0 : -1;
      if (input.value !== searchQuery) {
        input.value = searchQuery;
      }
      clearBtn.classList.toggle('hidden', !searchQuery);

      let label = headingLabel || 'Messages';
      if (!headingLabel) {
        if (viewArchived) label = 'Archived';
        else if (activeTab === 'favorites') label = 'Favorites';
        else if (activeTab === 'unread') label = 'Unread';
        else if (activeTab === 'groups') label = 'Groups';
      }

      heading.textContent = `${label} (${count})`;
      sortDropdown.update(sortBy, { hasPresenceData });
      sortHint.classList.toggle('hidden', !(sortBy === 'online' && !hasPresenceData && count > 0));
    },
    focusInput() {
      input.focus();
    },
    closeMenus: () => sortDropdown.close(),
    isSortOpen: () => sortDropdown.isOpen(),
    destroy: () => sortDropdown.destroy(),
  };
}
