const LIVE_FEED_JSON_URL =
  "https://raw.githubusercontent.com/yavuzuf/infrapulse-feed/main/data/news.json";
const LIVE_SUMMARY_JSON_URL =
  "https://raw.githubusercontent.com/yavuzuf/infrapulse-feed/main/data/summary.json";
const LIVE_FEED_COMMIT_API_URL =
  "https://api.github.com/repos/yavuzuf/infrapulse-feed/commits?path=data/news.json&per_page=1";

let newsData = [];
let isLoading = true;
let loadError = false;

const trustedSources = [
  {
    group: 'Databases & Data Platforms',
    items: [
      { name: 'Oracle Database Insider & Security Alerts', type: 'Vendor', url: 'https://blogs.oracle.com/database/' },
      { name: 'PostgreSQL Global News Archive', type: 'Vendor', url: 'https://www.postgresql.org/about/newsarchive/' },
      { name: 'Microsoft SQL Server Blog', type: 'Vendor', url: 'https://www.microsoft.com/en-us/sql-server/blog/' },
      { name: 'SAP HANA & Security Notes Portal', type: 'Vendor', url: 'https://community.sap.com/topics/hana' },
      { name: 'MongoDB & Cassandra Engineering Blogs', type: 'Vendor', url: 'https://www.mongodb.com/blog' }
    ]
  },
  {
    group: 'Cloud, Virtualization & FinOps',
    items: [
      { name: 'AWS News & Architecture Blog', type: 'Vendor', url: 'https://aws.amazon.com/blogs/aws/' },
      { name: 'Microsoft Azure Updates & MSRC', type: 'Vendor', url: 'https://azure.microsoft.com/en-us/updates/' },
      { name: 'Google Cloud Infrastructure Blog', type: 'Vendor', url: 'https://cloud.google.com/blog/' },
      { name: 'Broadcom VMware Cloud Foundation Blog', type: 'Vendor', url: 'https://blogs.vmware.com/cloud-foundation/' },
      { name: 'The Register (Cloud & Virtualization)', type: 'Independent', url: 'https://www.theregister.com/' }
    ]
  },
  {
    group: 'Containers, Kubernetes & Middleware',
    items: [
      { name: 'CNCF Official Blog', type: 'Vendor', url: 'https://www.cncf.io/blog/' },
      { name: 'Red Hat OpenShift & Hybrid Cloud Blog', type: 'Vendor', url: 'https://www.redhat.com/en/blog' },
      { name: 'The New Stack (Cloud-Native & K8s)', type: 'Independent', url: 'https://thenewstack.io/' },
      { name: 'F5 NGINX Engineering Blog', type: 'Vendor', url: 'https://www.f5.com/company/blog/nginx' },
      { name: 'Apache Kafka / Confluent Engineering', type: 'Vendor', url: 'https://www.confluent.io/blog/' }
    ]
  },
  {
    group: 'Operating Systems & Linux Kernel',
    items: [
      { name: 'Red Hat Enterprise Linux (RHEL) Blog', type: 'Vendor', url: 'https://www.redhat.com/en/blog/channel/red-hat-enterprise-linux' },
      { name: 'Linux Kernel Mailing List (LKML)', type: 'Vendor', url: 'https://lkml.org/' },
      { name: 'Ubuntu Server & Canonical Security', type: 'Vendor', url: 'https://ubuntu.com/blog/topics/server' },
      { name: 'Microsoft Windows Server Tech Community', type: 'Vendor', url: 'https://techcommunity.microsoft.com/category/windows-server' },
      { name: 'Proxmox VE Forum & Release Announcements', type: 'Vendor', url: 'https://forum.proxmox.com/forums/announcements.7/' }
    ]
  },
  {
    group: 'Security, CVEs (CVSS > 8.0) & Cryptography',
    items: [
      { name: 'CISA Known Exploited Vulnerabilities (KEV)', type: 'Vendor', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
      { name: 'NIST National Vulnerability Database (NVD)', type: 'Vendor', url: 'https://nvd.nist.gov/' },
      { name: 'BleepingComputer Security Desk', type: 'Independent', url: 'https://www.bleepingcomputer.com/news/security/' },
      { name: 'Krebs on Security', type: 'Independent', url: 'https://krebsonsecurity.com/' },
      { name: 'The Hacker News', type: 'Independent', url: 'https://thehackernews.com/' }
    ]
  },
  {
    group: 'Hardware, Silicon & AI Infrastructure',
    items: [
      { name: 'NVIDIA Technical & Data Center Blog', type: 'Vendor', url: 'https://developer.nvidia.com/blog/' },
      { name: 'SemiAnalysis (Silicon & AI Infra)', type: 'Independent', url: 'https://semianalysis.com/' },
      { name: 'ServeTheHome (Enterprise Server & CXL)', type: 'Independent', url: 'https://www.servethehome.com/' },
      { name: 'Ars Technica IT & Hardware', type: 'Independent', url: 'https://arstechnica.com/information-technology/' }
    ]
  },
  {
    group: 'Datacenter Facilities, Power & Cooling',
    items: [
      { name: 'Data Center Dynamics (DCD)', type: 'Independent', url: 'https://www.datacenterdynamics.com/' },
      { name: 'Uptime Institute Journal', type: 'Independent', url: 'https://journal.uptimeinstitute.com/' },
      { name: 'Data Center Frontier', type: 'Independent', url: 'https://www.datacenterfrontier.com/' },
      { name: 'CISA ICS / Facility Advisories', type: 'Vendor', url: 'https://www.cisa.gov/news-events/ics-advisories' }
    ]
  },
  {
    group: 'Enterprise Storage, SAN & Backup / DR',
    items: [
      { name: 'Blocks & Files (Storage & Backup)', type: 'Independent', url: 'https://blocksandfiles.com/' },
      { name: 'StorageNewsletter', type: 'Independent', url: 'https://www.storagenewsletter.com/' },
      { name: 'Veeam & Rubrik Security Advisories', type: 'Vendor', url: 'https://www.veeam.com/blog/' },
      { name: 'OpenZFS & Ceph Release Blogs', type: 'Vendor', url: 'https://ceph.io/en/news/blog/' }
    ]
  },
  {
    group: 'Networking, Observability & Automation / IaC',
    items: [
      { name: 'Cisco Security Advisories (PSIRT)', type: 'Vendor', url: 'https://sec.cloudapps.cisco.com/security/center/publicationListing.x' },
      { name: 'Packet Pushers & Network World', type: 'Independent', url: 'https://packetpushers.net/' },
      { name: 'OpenTelemetry & Prometheus Blogs', type: 'Vendor', url: 'https://opentelemetry.io/blog/' },
      { name: 'Grafana Labs Engineering Blog', type: 'Vendor', url: 'https://grafana.com/blog/' },
      { name: 'Red Hat Ansible & OpenTofu Blogs', type: 'Vendor', url: 'https://opentofu.org/blog/' }
    ]
  }
];

const categories = [
  'All', 'Databases', 'Cloud', 'Containers', 'Middleware', 'OS',
  'Security', 'Hardware', 'AI', 'Datacenter', 'Storage',
  'Networking', 'Observability', 'Backup/DR', 'Automation/IaC'
];

const quickTags = [
  'CVSS > 8.0', 'Oracle', 'PostgreSQL', 'MySQL', 'SAP HANA',
  'VMware', 'OpenShift', 'Kubernetes', 'NGINX', 'RHEL',
  'PQC', 'NVIDIA', 'MCP', 'Liquid Cooling',
  'NVMe-oF', 'BGP', 'OpenTelemetry', 'Backup', 'Ansible'
];

const categoryStyles = {
  'Databases':      { badge: 'bg-sky-500/15 text-sky-300 border-sky-500/30', icon: 'M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4' },
  'Cloud':          { badge: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30', icon: 'M3 15a4 4 0 004 4h9a5 5 0 10-.1-9.999 5.002 5.002 0 10-9.78 2.096A4.001 4.001 0 003 15z' },
  'Containers':     { badge: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30', icon: 'M20 7l-8-4-8 4m16 0l-8 4m8-4v10l-8 4m0-10L4 7m8 4v10M4 7v10l8 4' },
  'Middleware':     { badge: 'bg-violet-500/15 text-violet-300 border-violet-500/30', icon: 'M8 7h12m0 0l-4-4m4 4l-4 4m0 6H4m0 0l4 4m-4-4l4-4' },
  'OS':             { badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', icon: 'M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h-2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9V9z' },
  'Security':       { badge: 'bg-rose-500/15 text-rose-300 border-rose-500/30', icon: 'M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z' },
  'Hardware':       { badge: 'bg-amber-500/15 text-amber-300 border-amber-500/30', icon: 'M19 11H5m14 0a2 2 0 012 2v6a2 2 0 01-2 2H5a2 2 0 01-2-2v-6a2 2 0 012-2m14 0V9a2 2 0 00-2-2M5 11V9a2 2 0 012-2m0 0V5a2 2 0 012-2h6a2 2 0 012 2v2M7 7h10' },
  'AI':             { badge: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30', icon: 'M13 10V3L4 14h7v7l9-11h-7z' },
  'Datacenter':     { badge: 'bg-orange-500/15 text-orange-300 border-orange-500/30', icon: 'M19 21V5a2 2 0 00-2-2H7a2 2 0 00-2 2v16m14 0h2m-2 0h-5m-9 0H3m2 0h5M9 7h1m-1 4h1m4-4h1m-1 4h1m-5 10v-5a1 1 0 011-1h2a1 1 0 011 1v5m-4 0h4' },
  'Storage':        { badge: 'bg-teal-500/15 text-teal-300 border-teal-500/30', icon: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2' },
  'Networking':     { badge: 'bg-blue-500/15 text-blue-300 border-blue-500/30', icon: 'M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9' },
  'Observability':  { badge: 'bg-lime-500/15 text-lime-300 border-lime-500/30', icon: 'M7 12l3-3 3 3 4-4M8 21l4-4 4 4M3 4h18M4 4h16v12a1 1 0 01-1 1H5a1 1 0 01-1-1V4z' },
  'Backup/DR':      { badge: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/30', icon: 'M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15' },
  'Automation/IaC': { badge: 'bg-purple-500/15 text-purple-300 border-purple-500/30', icon: 'M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4' }
};

const severityStyles = {
  'Critical Patch': 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  'Major Release':  'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
  'Feature Update': 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  'Industry Trend': 'bg-slate-700/60 text-slate-300 border-slate-600'
};

const PAGE_SIZE = 24;
const EMBED_MODE = new URLSearchParams(window.location.search).get('embed') === '1';
if (EMBED_MODE) document.documentElement.classList.add('embed');

let lastFilterSignature = '';

// Sandboxed iframes (Google Sites embeds) throw SecurityError on any localStorage access.
// Storage is a convenience only: never let it stop the dashboard from loading.
const WATCHLIST_KEY = 'infrapulse_watchlist_v3';
function loadWatchlist() {
  try {
    const saved = JSON.parse(localStorage.getItem(WATCHLIST_KEY) || '[]');
    return Array.isArray(saved) ? saved : [];
  } catch (_) {
    return [];
  }
}
function saveWatchlist(list) {
  try {
    localStorage.setItem(WATCHLIST_KEY, JSON.stringify(list));
  } catch (_) { /* in-memory only for this session */ }
}

let state = {
  visible: PAGE_SIZE,
  category: 'All',
  search: '',
  severity: 'All',
  sourceType: 'All',
  dateRange: 'All',
  activeTag: '',
  cvssOnly: false,
  watchlistOnly: false,
  watchlist: loadWatchlist()
};

function renderCategoryTabs() {
  const container = document.getElementById('categoryTabs');
  container.innerHTML = categories.map(cat => {
    const count = cat === 'All'
      ? newsData.length
      : newsData.filter(item => item.category === cat).length;
    const active = state.category === cat;
    return `
      <button onclick="setCategory('${cat}')"
        class="px-3 py-1.5 rounded-lg text-xs font-medium transition flex items-center gap-1.5 ${
          active
            ? 'bg-sky-600 text-white shadow-sm shadow-sky-900/50'
            : 'bg-slate-950/80 text-slate-300 hover:bg-slate-800 border border-slate-800'
        }">
        <span>${cat}</span>
        <span class="text-[11px] font-mono ${active ? 'text-sky-100' : 'text-slate-400'}">${count}</span>
      </button>
    `;
  }).join('');
}

function renderTechPills() {
  const container = document.getElementById('techPills');
  container.innerHTML = quickTags.map(tag => {
    const isActive = (tag === 'CVSS > 8.0' && state.cvssOnly) || state.activeTag === tag;
    return `
      <button onclick="toggleTechTag('${tag}')"
        class="px-2.5 py-1 rounded-md text-[11px] font-mono transition border ${
          isActive
            ? 'bg-sky-500/20 text-sky-300 border-sky-500/50'
            : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700 hover:text-slate-200'
        }">
        #${tag}
      </button>
    `;
  }).join('');
}

function getFilteredItems(ignoreSeverity = false) {
  return newsData.filter(item => {
    if (item.cveId && !(typeof item.cvssScore === 'number' && item.cvssScore > 8.0)) {
      return false;
    }
    if (state.cvssOnly && !(item.cveId && item.cvssScore > 8.0)) return false;
    if (state.watchlistOnly && !state.watchlist.includes(item.id)) return false;
    if (state.category !== 'All' && item.category !== state.category) return false;
    if (!ignoreSeverity && state.severity !== 'All' && item.severity !== state.severity) return false;
    if (state.sourceType !== 'All' && item.sourceType !== state.sourceType) return false;

    if (state.dateRange !== 'All') {
      const days = Number(state.dateRange);
      const itemTime = new Date((item.date || '') + 'T00:00:00Z').getTime();
      const cutoffTime = Date.now() - days * 24 * 60 * 60 * 1000;
      if (!Number.isNaN(itemTime) && itemTime < cutoffTime) return false;
    }

    if (state.activeTag && state.activeTag !== 'CVSS > 8.0') {
      const tagHaystack = `${item.subTag || ''} ${item.headline || ''} ${item.summary || ''}`.toLowerCase();
      if (!tagHaystack.includes(state.activeTag.toLowerCase())) return false;
    }

    if (state.search.trim()) {
      const q = state.search.toLowerCase();
      const haystack = `${item.headline || ''} ${item.category || ''} ${item.subTag || ''} ${item.cveId || ''} ${item.cvssScore || ''} ${item.summary || ''} ${item.takeaway || ''} ${item.sourceName || ''}`.toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
}

// Feed content is third-party data: escape before inserting into HTML and only allow http(s) links.
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

function safeUrl(value) {
  try {
    const u = new URL(String(value ?? ''), window.location.href);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? esc(u.href) : '#';
  } catch (_) {
    return '#';
  }
}

const impactCardStyles = {
  'Critical Patch': { hint: 'CVSS > 8.0', text: 'text-rose-300', num: 'text-rose-400', border: 'border-rose-950/80', active: 'border-rose-400 ring-1 ring-rose-400/60 bg-rose-950/40' },
  'Major Release':  { hint: 'New versions', text: 'text-indigo-300', num: 'text-indigo-400', border: 'border-indigo-950/70', active: 'border-indigo-400 ring-1 ring-indigo-400/60 bg-indigo-950/40' },
  'Feature Update': { hint: 'New capabilities', text: 'text-emerald-300', num: 'text-emerald-400', border: 'border-emerald-950/70', active: 'border-emerald-400 ring-1 ring-emerald-400/60 bg-emerald-950/40' },
  'Industry Trend': { hint: 'Market signals', text: 'text-slate-300', num: 'text-slate-200', border: 'border-slate-800', active: 'border-slate-300 ring-1 ring-slate-300/50 bg-slate-800/60' }
};

// Counts honour every active filter except the impact level itself, so the cards show the full breakdown.
function renderImpactStrip() {
  const counts = {};
  getFilteredItems(true).forEach(i => { counts[i.severity] = (counts[i.severity] || 0) + 1; });
  document.getElementById('impactStrip').innerHTML = Object.entries(impactCardStyles).map(([key, st]) => {
    const isActive = state.severity === key;
    return `<button type="button" onclick="setSeverity('${key}')" aria-pressed="${isActive}"
      class="text-left rounded-xl border p-4 transition hover:bg-slate-800/70 ${isActive ? st.active : 'bg-slate-900/85 ' + st.border}">
      <p class="text-xs font-medium ${st.text} uppercase tracking-wider">${key}</p>
      <p class="text-2xl font-bold ${st.num} font-mono mt-1">${counts[key] || 0}</p>
      <p class="text-[11px] text-slate-400 mt-0.5">${st.hint}</p>
    </button>`;
  }).join('');
}

function setSeverity(sev) {
  state.severity = state.severity === sev ? 'All' : sev;
  document.getElementById('severityFilter').value = state.severity;
  renderDashboard();
}

// --- Shareable view: filters are mirrored into the URL hash (#cat=Security&sev=Critical%20Patch&range=7) ---
const HASH_KEYS = { category: 'cat', severity: 'sev', sourceType: 'src', dateRange: 'range', search: 'q', activeTag: 'tag' };

function writeHash() {
  const params = new URLSearchParams();
  Object.entries(HASH_KEYS).forEach(([field, key]) => {
    if (state[field] && state[field] !== 'All') params.set(key, state[field]);
  });
  if (state.cvssOnly) params.set('cvss', '1');
  if (state.watchlistOnly) params.set('wl', '1');
  const hash = params.toString();
  try {
    history.replaceState(null, '', hash ? `#${hash}` : window.location.pathname + window.location.search);
  } catch (_) { /* sandboxed embeds may forbid history changes */ }
}

function readHash() {
  const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  Object.entries(HASH_KEYS).forEach(([field, key]) => {
    if (params.has(key)) state[field] = params.get(key);
  });
  state.cvssOnly = params.get('cvss') === '1';
  state.watchlistOnly = params.get('wl') === '1';
  if (!categories.includes(state.category) && state.category !== 'All') state.category = 'All';
  document.getElementById('searchInput').value = state.search;
  document.getElementById('severityFilter').value = state.severity;
  document.getElementById('sourceTypeFilter').value = state.sourceType;
  document.getElementById('dateRangeFilter').value = state.dateRange;
}

function isNewItem(item) {
  const t = new Date((item.date || '') + 'T00:00:00Z').getTime();
  return Number.isFinite(t) && Date.now() - t <= 2 * 86400000;
}

function showMore() {
  state.visible += PAGE_SIZE;
  renderDashboard();
}

function debounce(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

function renderDashboard() {
  const loadingEl = document.getElementById('loadingState');
  const grid = document.getElementById('newsGrid');
  const empty = document.getElementById('emptyState');

  if (isLoading) {
    loadingEl.classList.remove('hidden');
    grid.classList.add('hidden');
    empty.classList.add('hidden');
    return;
  }
  loadingEl.classList.add('hidden');

  const filtered = getFilteredItems();

  // A changed filter starts again from the first page
  const signature = JSON.stringify([state.category, state.search, state.severity, state.sourceType, state.dateRange, state.activeTag, state.cvssOnly, state.watchlistOnly]);
  if (signature !== lastFilterSignature) {
    state.visible = PAGE_SIZE;
    lastFilterSignature = signature;
  }
  writeHash();
  document.getElementById('resultsStatus').textContent = `${filtered.length} advisories match the current filters.`;

  document.getElementById('metricTotal').textContent = filtered.length;
  document.getElementById('metricCritical').textContent = filtered.filter(i => i.cvssScore && i.cvssScore > 8.0).length;
  document.getElementById('metricKev').textContent = filtered.filter(i => i.isKev).length;
  document.getElementById('metricNew').textContent = filtered.filter(isNewItem).length;
  document.getElementById('watchlistCountBadge').textContent = state.watchlist.length;
  renderImpactStrip();

  const cvssBtn = document.getElementById('cvssOnlyBtn');
  cvssBtn.className = state.cvssOnly
    ? 'inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold bg-rose-600 text-white border border-rose-400 shadow-sm transition'
    : 'inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold bg-rose-950/50 hover:bg-rose-900/60 text-rose-300 border border-rose-500/40 transition';

  const wlBtn = document.getElementById('toggleWatchlistBtn');
  wlBtn.className = state.watchlistOnly
    ? 'inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold bg-amber-500/20 text-amber-200 border border-amber-500/50 transition'
    : 'inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition';

  const hasFilters = state.category !== 'All' || state.search || state.severity !== 'All' || state.sourceType !== 'All' || state.dateRange !== 'All' || state.activeTag || state.cvssOnly || state.watchlistOnly;
  document.getElementById('resetFiltersBtn').classList.toggle('hidden', !hasFilters);

  const banner = document.getElementById('activeStatusBanner');
  if (state.cvssOnly || state.watchlistOnly || state.dateRange !== 'All') {
    banner.classList.remove('hidden');
    const parts = [];
    if (state.cvssOnly) parts.push('CVSS > 8.0 CVEs Only');
    if (state.watchlistOnly) parts.push('Saved Ops Watchlist');
    if (state.dateRange !== 'All') parts.push(`Last ${state.dateRange} Day${state.dateRange === '1' ? '' : 's'}`);
    document.getElementById('activeStatusText').textContent = `Active View: ${parts.join(' · ')} (${filtered.length} matching advisories)`;
  } else {
    banner.classList.add('hidden');
  }

  if (filtered.length === 0) {
    grid.classList.add('hidden');
    grid.innerHTML = '';
    empty.classList.remove('hidden');

    if (loadError) {
      document.getElementById('emptyStateTitle').textContent = 'Could not load data/news.json from GitHub.';
      document.getElementById('emptyStateDesc').textContent = 'Verify that yavuzuf/infrapulse-feed is Public and that the Update InfraPulse Feed workflow has populated data/news.json.';
    } else if (newsData.length === 0) {
      document.getElementById('emptyStateTitle').textContent = 'data/news.json is currently empty.';
      document.getElementById('emptyStateDesc').textContent = 'Run the "Update InfraPulse Feed" workflow in GitHub Actions to populate data/news.json, then click Sync Feed Now.';
    } else {
      document.getElementById('emptyStateTitle').textContent = 'No infrastructure advisories match your active filters.';
      document.getElementById('emptyStateDesc').textContent = 'Try widening the date range (Last 30 Days / All Dates), clearing your keyword search, or resetting filters.';
    }
    return;
  }

  empty.classList.add('hidden');
  grid.classList.remove('hidden');

  const pageItems = filtered.slice(0, state.visible);
  const moreWrap = document.getElementById('loadMoreWrap');
  moreWrap.classList.toggle('hidden', filtered.length <= pageItems.length);
  document.getElementById('loadMoreLabel').textContent =
    `Showing ${pageItems.length} of ${filtered.length} · Show ${Math.min(PAGE_SIZE, filtered.length - pageItems.length)} more`;

  grid.innerHTML = pageItems.map(item => {
    const catMeta = categoryStyles[item.category] || categoryStyles['Databases'];
    const sevClass = severityStyles[item.severity] || severityStyles['Industry Trend'];
    const isSaved = state.watchlist.includes(item.id);

    const cvssBadge = item.cvssScore
      ? `<span class="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">CVSS ${Number(item.cvssScore).toFixed(1)} (${esc(item.cvssVersion || 'v3.1')})</span>`
      : '';
    const kevBadge = item.isKev
      ? `<span class="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">CISA KEV</span>`
      : '';
    const newBadge = isNewItem(item)
      ? `<span class="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-sky-500/20 text-sky-300 border border-sky-500/40">NEW</span>`
      : '';
    const alsoInBadge = Array.isArray(item.alsoIn) && item.alsoIn.length
      ? `<span class="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-950 text-slate-400 border border-slate-800" title="Also covered under these domains">also: ${esc(item.alsoIn.join(', '))}</span>`
      : '';
    const impactHint = item.cveId
      ? 'Impact level from CVSS score'
      : (item.impactAuto === false ? 'Impact level set manually' : 'Impact level auto-classified from the headline; may be imprecise');
    const takeawayBlock = item.takeaway
      ? `<div class="rounded-lg bg-slate-950/90 border border-slate-800/90 p-2.5">
            <p class="text-[11px] font-mono uppercase tracking-wider text-sky-400 mb-0.5">SRE Action Item</p>
            <p class="text-xs text-slate-200 leading-snug">${esc(item.takeaway)}</p>
          </div>`
      : '';

    return `
      <article class="group rounded-xl bg-slate-900/90 hover:bg-slate-900 border ${item.cvssScore ? 'border-rose-900/60 hover:border-rose-500/50' : 'border-slate-800 hover:border-slate-700'} p-5 flex flex-col justify-between transition shadow-sm">
        <div>
          <div class="flex items-start justify-between gap-2 mb-3">
            <div class="flex flex-wrap items-center gap-1.5">
              <span class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-[11px] font-semibold border ${catMeta.badge}">
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="${catMeta.icon}" />
                </svg>
                ${esc(item.category)}
              </span>
              <span class="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-950 text-slate-300 border border-slate-800">
                ${esc(item.subTag || item.category)}
              </span>
              ${cvssBadge}
              ${kevBadge}
              ${newBadge}
              ${alsoInBadge}
            </div>

            <button onclick="toggleBookmark('${esc(item.id)}')" aria-pressed="${isSaved}"
              aria-label="${isSaved ? 'Remove from Ops Watchlist' : 'Save to Ops Watchlist'}: ${esc(item.headline)}"
              class="p-1.5 rounded-lg border transition shrink-0 ${
                isSaved
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-400'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-amber-300 hover:border-slate-700'
              }"
              title="${isSaved ? 'Remove from Ops Watchlist' : 'Save to Ops Watchlist'}">
              <svg class="w-4 h-4" fill="${isSaved ? 'currentColor' : 'none'}" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11.049 2.927c.3-.921 1.603-.921 1.902 0l1.519 4.674a1 1 0 00.95.69h4.915c.969 0 1.371 1.24.588 1.81l-3.976 2.888a1 1 0 00-.363 1.118l1.518 4.674c.3.922-.755 1.688-1.538 1.118l-3.976-2.888a1 1 0 00-1.176 0l-3.976 2.888c-.783.57-1.838-.197-1.538-1.118l1.518-4.674a1 1 0 00-.363-1.118l-3.976-2.888c-.784-.57-.38-1.81.588-1.81h4.914a1 1 0 00.951-.69l1.519-4.674z" />
              </svg>
            </button>
          </div>

          <div class="flex items-center justify-between text-[11px] mb-2.5">
            <span class="px-2 py-0.5 rounded font-medium border ${sevClass}" title="${impactHint}">${esc(item.severity || 'Update')}${item.cveId || item.impactAuto === false ? '' : ' <span aria-hidden="true" class="opacity-70">≈</span>'}</span>
            <span class="font-mono text-slate-400">${esc(item.date || '')}</span>
          </div>

          <h3 class="text-base font-bold leading-snug mb-2.5">
            <a href="${safeUrl(item.sourceUrl)}" target="_blank" rel="noopener noreferrer"
              class="text-slate-100 hover:text-sky-400 transition inline-flex items-start gap-1.5 group/link">
              <span>${esc(item.headline)}</span>
              <svg class="w-3.5 h-3.5 mt-1 shrink-0 text-slate-400 group-hover/link:text-sky-400 transition" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
              </svg>
            </a>
          </h3>

          <p class="text-xs sm:text-[13px] text-slate-300 leading-relaxed mb-4">
            ${esc(item.summary)}
          </p>
        </div>

        <div class="space-y-3 pt-3 border-t border-slate-800/90">
          ${takeawayBlock}

          <div class="flex items-center justify-between text-[11px] text-slate-400">
            <span class="truncate pr-2">
              <strong class="text-slate-300 font-medium">${esc(item.sourceName)}</strong>
              <span class="text-slate-400"> · ${esc(item.sourceType)}</span>
            </span>
            <a href="${safeUrl(item.sourceUrl)}" target="_blank" rel="noopener noreferrer"
              class="shrink-0 font-mono font-medium text-sky-400 hover:text-sky-300 inline-flex items-center gap-1">
              <span>Read Source</span>
              <span>↗</span>
            </a>
          </div>
        </div>
      </article>
    `;
  }).join('');
}

function setCategory(cat) {
  state.category = cat;
  renderCategoryTabs();
  renderDashboard();
}

function toggleTechTag(tag) {
  if (tag === 'CVSS > 8.0') {
    toggleCvssOnly();
    return;
  }
  state.activeTag = state.activeTag === tag ? '' : tag;
  renderTechPills();
  renderDashboard();
}

function toggleCvssOnly() {
  state.cvssOnly = !state.cvssOnly;
  renderTechPills();
  renderDashboard();
}

function toggleWatchlistView() {
  state.watchlistOnly = !state.watchlistOnly;
  renderDashboard();
}

function toggleBookmark(id) {
  const idx = state.watchlist.indexOf(id);
  if (idx > -1) {
    state.watchlist.splice(idx, 1);
    showToast('Removed from Ops Watchlist');
  } else {
    state.watchlist.push(id);
    showToast('Saved to Ops Watchlist');
  }
  saveWatchlist(state.watchlist);
  renderDashboard();
}

function resetFilters() {
  state.category = 'All';
  state.search = '';
  state.severity = 'All';
  state.sourceType = 'All';
  state.dateRange = 'All';
  state.activeTag = '';
  state.cvssOnly = false;
  state.watchlistOnly = false;
  document.getElementById('searchInput').value = '';
  document.getElementById('severityFilter').value = 'All';
  document.getElementById('sourceTypeFilter').value = 'All';
  document.getElementById('dateRangeFilter').value = 'All';
  renderCategoryTabs();
  renderTechPills();
  renderDashboard();
}

function exportWatchlistMarkdown() {
  const itemsToExport = state.watchlist.length > 0
    ? newsData.filter(i => state.watchlist.includes(i.id))
    : getFilteredItems();

  if (itemsToExport.length === 0) {
    showToast('No advisories available to export.');
    return;
  }

  const title = state.watchlist.length > 0
    ? '# InfraPulse Ops Watchlist Briefing'
    : '# InfraPulse Filtered InfraOps Intelligence Briefing';

  const mdLines = [
    title,
    `Generated: ${new Date().toISOString().split('T')[0]} | Total Items: ${itemsToExport.length} | CVE Filter: CVSS > 8.0`,
    '',
    ...itemsToExport.map(item => {
      const cvssInfo = item.cvssScore ? ` | **CVSS ${Number(item.cvssScore).toFixed(1)} (${item.cvssVersion || 'v3.1'})**${item.isKev ? ' [CISA KEV]' : ''}` : '';
      return [
        `## [${item.headline}](${item.sourceUrl})`,
        `- **Domain:** ${item.category} (\`${item.subTag || item.category}\`) | **Impact:** ${item.severity}${cvssInfo} | **Date:** ${item.date}`,
        `- **Source:** [${item.sourceName}](${item.sourceUrl}) (${item.sourceType})`,
        `- **Operational Summary:** ${item.summary}`,
        ...(item.takeaway ? [`- **SRE Action Item:** ${item.takeaway}`] : []),
        ''
      ].join('\n');
    }),
    '---',
    'Prompted by Ufuk Yavuz'
  ];

  const blob = new Blob([mdLines.join('\n')], { type: 'text/markdown;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `infrapulse-ops-briefing-${new Date().toISOString().slice(0, 10)}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  showToast(`Exported ${itemsToExport.length} advisories to Markdown (.md)`);
}

function openSourcesModal() {
  const body = document.getElementById('sourcesModalBody');
  body.innerHTML = trustedSources.map(sec => `
    <div class="rounded-xl bg-slate-950/90 border border-slate-800 p-4">
      <h3 class="text-xs font-mono font-semibold uppercase tracking-wider text-sky-400 mb-3">${sec.group}</h3>
      <ul class="space-y-2">
        ${sec.items.map(src => `
          <li class="flex items-center justify-between gap-2 text-xs">
            <a href="${src.url}" target="_blank" rel="noopener noreferrer" class="text-slate-200 hover:text-sky-400 transition truncate">
              ${src.name} ↗
            </a>
            <span class="px-2 py-0.5 rounded text-[10px] font-mono shrink-0 ${
              src.type === 'Vendor'
                ? 'bg-indigo-500/15 text-indigo-300 border border-indigo-500/30'
                : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
            }">${src.type}</span>
          </li>
        `).join('')}
      </ul>
    </div>
  `).join('');
  document.getElementById('sourcesModal').classList.remove('hidden');
}

function closeSourcesModal() {
  document.getElementById('sourcesModal').classList.add('hidden');
}

function showToast(msg) {
  const toast = document.getElementById('toast');
  toast.textContent = msg;
  toast.classList.remove('hidden');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => toast.classList.add('hidden'), 2600);
}

function formatIstanbulDateTime(isoString) {
  const parsed = isoString ? new Date(isoString) : new Date();
  const targetDate = Number.isNaN(parsed.getTime()) ? new Date() : parsed;

  const datePart = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Europe/Istanbul',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).format(targetDate);

  const timePart = new Intl.DateTimeFormat('tr-TR', {
    timeZone: 'Europe/Istanbul',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  }).format(targetDate);

  return `${datePart} ${timePart} TRT`;
}

async function fetchLatestFeedCommitTimestamp() {
  try {
    const commitRes = await fetch(LIVE_FEED_COMMIT_API_URL, {
      headers: { 'Accept': 'application/vnd.github+json' }
    });
    if (!commitRes.ok) return null;
    const commits = await commitRes.json();
    const latestCommit = Array.isArray(commits) ? commits[0] : null;
    return (
      latestCommit?.commit?.committer?.date ||
      latestCommit?.commit?.author?.date ||
      null
    );
  } catch (commitErr) {
    console.warn('Could not fetch commit timestamp for data/news.json:', commitErr);
    return null;
  }
}

// LLM-written summary: every field is escaped, links come from the feed (never from the model).
async function loadExecSummary() {
  const box = document.getElementById('execSummary');
  try {
    const res = await fetch(LIVE_SUMMARY_JSON_URL + '?t=' + Date.now());
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    const items = Array.isArray(data.items) ? data.items.slice(0, 5) : [];
    if (!items.length) throw new Error('empty summary');

    document.getElementById('execSummaryList').innerHTML = items.map(it => `
      <li class="rounded-lg bg-slate-950/70 border border-slate-800 p-3.5 space-y-1.5">
        <div class="flex flex-wrap items-center gap-1.5 text-[11px] font-mono text-slate-400">
          <span>${esc(it.category)}</span>
          ${it.isKev ? '<span class="px-1.5 rounded bg-amber-500/20 text-amber-300">KEV</span>' : ''}
          ${it.cveId ? `<span class="text-rose-300">${esc(it.cveId)}</span>` : ''}
        </div>
        <p class="text-sm font-semibold text-slate-100">${esc(it.headline)}</p>
        <p class="text-xs text-slate-300"><span class="font-semibold text-slate-200">Why it matters:</span> ${esc(it.why)}</p>
        <p class="text-xs text-sky-300"><span class="font-semibold">Action:</span> ${esc(it.action)}</p>
        <a href="${safeUrl(it.sourceUrl)}" target="_blank" rel="noopener noreferrer" class="inline-block text-[11px] text-slate-400 hover:text-sky-300 underline">${esc(it.sourceName)} &rarr;</a>
      </li>`).join('');
    const when = data.generatedAt ? formatIstanbulDateTime(data.generatedAt) : '';
    document.getElementById('execSummaryMeta').textContent = `AI-generated${data.model ? ' · ' + data.model : ''}${when ? ' · ' + when : ''}`;
    box.classList.remove('hidden');
  } catch (err) {
    console.warn('Executive summary unavailable:', err);
    box.classList.add('hidden');
  }
}

async function loadDailyFeed(isManual = false) {
  const badge = document.getElementById('feedSyncBadge');
  const syncIcon = document.getElementById('syncIcon');
  if (syncIcon) syncIcon.classList.add('animate-spin');

  loadExecSummary();
  try {
    const [feedRes, commitIso] = await Promise.all([
      fetch(LIVE_FEED_JSON_URL + '?t=' + Date.now()),
      fetchLatestFeedCommitTimestamp()
    ]);

    if (!feedRes.ok) throw new Error('HTTP ' + feedRes.status);
    const freshItems = await feedRes.json();

    if (!Array.isArray(freshItems)) throw new Error('Invalid JSON feed format');

    newsData = freshItems.filter(item => !item.cveId || Number(item.cvssScore) > 8.0);
    loadError = false;
    isLoading = false;

    renderCategoryTabs();
    renderTechPills();
    renderDashboard();

    const stampLabel = commitIso
      ? formatIstanbulDateTime(commitIso)
      : `${newsData[0]?.date || formatIstanbulDateTime().slice(0, 10)} (sync)`;

    badge.textContent = `COMMIT · ${stampLabel} (${newsData.length})`;
    badge.className = 'inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono bg-sky-500/15 text-sky-300 border border-sky-500/40';
    if (isManual) showToast(`Synced ${newsData.length} advisories · ${stampLabel}`);
  } catch (err) {
    console.error('Failed to load remote news.json:', err);
    loadError = true;
    isLoading = false;
    renderCategoryTabs();
    renderTechPills();
    renderDashboard();

    badge.textContent = 'SYNC ERROR';
    badge.className = 'inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono bg-rose-500/15 text-rose-300 border border-rose-500/40';
    if (isManual) showToast('Failed to fetch data/news.json from GitHub.');
  } finally {
    if (syncIcon) syncIcon.classList.remove('animate-spin');
  }
}

document.addEventListener('click', function (e) {
  const link = e.target.closest('a[href^="http"]');
  if (!link) return;

  e.preventDefault();
  const url = link.href;
  // No "noopener" feature here: it makes window.open() return null even on success, which used to
  // trigger the fallback below and navigate the whole page as well. Sever the opener manually instead.
  let win = null;
  try {
    win = window.open(url, '_blank');
    if (win) win.opener = null;
  } catch (_) { /* fall through to the fallback */ }
  if (!win) {
    try { window.top.location.href = url; } catch (_) { window.location.href = url; }
  }
});

const applySearch = debounce(value => {
  state.search = value;
  renderDashboard();
}, 150);
document.getElementById('searchInput').addEventListener('input', e => applySearch(e.target.value));
document.getElementById('severityFilter').addEventListener('change', e => {
  state.severity = e.target.value;
  renderDashboard();
});
document.getElementById('sourceTypeFilter').addEventListener('change', e => {
  state.sourceType = e.target.value;
  renderDashboard();
});
document.getElementById('dateRangeFilter').addEventListener('change', e => {
  state.dateRange = e.target.value;
  renderDashboard();
});
document.getElementById('sourcesModal').addEventListener('click', e => {
  if (e.target.id === 'sourcesModal') closeSourcesModal();
});

readHash();
renderCategoryTabs();
renderTechPills();
renderDashboard();
loadDailyFeed(false);
