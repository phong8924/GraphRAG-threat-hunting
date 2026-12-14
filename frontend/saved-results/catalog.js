const stateKey = 'soc-benchmark-v15-catalog';
const query = document.getElementById('query');
const groups = [...document.querySelectorAll('details[data-group]')];
const rows = [...document.querySelectorAll('[data-question]')];
const normalize = value => value.toLocaleLowerCase('vi').normalize('NFD')
  .replace(/\p{M}/gu, '').replaceAll('đ', 'd');
const indexed = rows.map(row => [row, normalize(row.querySelector('span').textContent + ' ' + row.dataset.question)]);
const loadState = () => {
  try { return JSON.parse(sessionStorage.getItem(stateKey) || 'null'); }
  catch { return null; }
};
const saved = loadState();
const openGroups = new Set(Array.isArray(saved?.open) ? saved.open : ['PS']);
const searchGroups = new Map(Array.isArray(saved?.searchGroups) ? saved.searchGroups : []);
query.value = typeof saved?.query === 'string' ? saved.query : '';

function persist() {
  try { sessionStorage.setItem(stateKey, JSON.stringify({ query: query.value, open: [...openGroups], searchGroups: [...searchGroups] })); }
  catch { /* Native details and search remain usable with storage disabled. */ }
}

function filterCatalog() {
  const terms = normalize(query.value).trim().split(/\s+/).filter(Boolean);
  let count = 0;
  for (const [row, text] of indexed) {
    row.hidden = !terms.every(term => text.includes(term));
    if (!row.hidden) count++;
  }
  for (const group of groups) {
    group.hidden = !group.querySelector('[data-question]:not([hidden])');
    group.open = terms.length
      ? !group.hidden && (searchGroups.get(group.dataset.group) ?? true)
      : openGroups.has(group.dataset.group);
  }
  document.getElementById('match-count').textContent = `${count}/210 câu`;
  document.getElementById('no-matches').hidden = count !== 0;
  persist();
}

for (const group of groups) {
  group.querySelector('summary').addEventListener('click', () => {
    if (query.value.trim()) searchGroups.set(group.dataset.group, !group.open);
    else if (group.open) openGroups.delete(group.dataset.group);
    else openGroups.add(group.dataset.group);
    persist();
  });
}
query.addEventListener('input', () => { searchGroups.clear(); filterCatalog(); });
filterCatalog();

function theme(value) {
  document.documentElement.dataset.theme = value === 'light' ? 'light' : 'dark';
  try { localStorage.setItem('soc_theme', document.documentElement.dataset.theme); } catch {}
}
try { theme(localStorage.getItem('soc_theme')); } catch { theme('dark'); }
document.getElementById('theme').addEventListener('click', () => {
  theme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
});
