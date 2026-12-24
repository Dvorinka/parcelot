{
const $ = (s, r = document) => r.querySelector(s), root = document.documentElement;
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const { pk, pr, dp, eco, sprawl, names } = DATA;
const ECO = { gem: 'RubyGems', npm: 'npm', pypi: 'PyPI', cargo: 'Cargo', golang: 'Go', githubactions: 'GitHub Actions', docker: 'Docker' };
const SEV = ['Unknown', 'Low', 'Medium', 'High', 'Critical'];
const total = pk.reduce((a, p) => a + p.c, 0), fixable = pk.reduce((a, p) => a + p.fx, 0);
const repo = n => pr.find(r => r.n === n), find = id => pk[id];
pk.forEach((p, i) => p.id = i);
const st = { view: 'overview', arg: 0, mark: 'b', look: 'dark', sev: new Set([4, 3, 2, 1, 0]), q: '', eco: '', repo: '', n: 25, tab: 'Fixes', set: 'Policy', pf: 'All', scan: 2, tray: [], risk: [], skip: [], focus: '', sel: null, lens: 'severity', mode: 'list', job: 0,
  plans: [{ id: 4, s: 'wait' }, { id: pk.findIndex(p => p.n === 'lodash'), s: 'wait' }, { id: pk.findIndex(p => p.n === 'ejs'), s: 'ok' }], jobRetried: 0, feeds: {}, tg: {} };

/* marks */
const PARCELS = [[0, 0, 68, 100, -40, -30], [0, 108, 68, 54, -50, 0], [0, 0, 0, 0, 0, -60], [154, 98, 90, 44, 70, 0], [154, 0, 90, 90, 50, -40], [0, 170, 104, 42, -20, 40], [112, 170, 34, 42, 0, 50], [154, 150, 24, 62, 0, 60], [186, 150, 60, 62, 50, 40]];
const SILH = 'M100 16L114 36L130 10L150 42C192 58 214 104 212 204H68C68 168 92 152 118 122L88 134L68 154L44 152L24 130L32 104L74 60L94 40Z';
document.body.insertAdjacentHTML('afterbegin', `<svg width="0" height="0" style="position:absolute" aria-hidden="true"><clipPath id="kn"><path d="${SILH}"/></clipPath></svg>`);
const knightB = (w, red, cls) => {
  const small = w && w < 24;
  const body = small
    ? `<path class="kp" fill-rule="evenodd" d="M0 0H144V212H0Z M84 74L118 62L113 90Z"/><path class="kp" d="M158 0H240V84H158ZM158 158H240V212H158Z"/><path class="${red ? 'kr' : 'kp'}" d="M158 96H240V146H158Z"/>`
    : PARCELS.map((p, i) => i === 2
      ? `<path class="kp" style="--i:${i};--dx:0px;--dy:-60px" fill-rule="evenodd" d="M76 0H146V162H76Z M88 74L116 66L112 86Z"/>`
      : `<rect class="${i === 3 && red ? 'kr' : 'kp'}" style="--i:${i === 3 ? 10 : i};--dx:${p[4]}px;--dy:${p[5]}px" x="${p[0]}" y="${p[1]}" width="${p[2]}" height="${p[3]}"/>`).join('');
  return `<svg class="${cls || ''}" ${w ? `width="${w}" height="${w}"` : ''} viewBox="16 6 212 228" role="img" aria-label="Parcelot"><g clip-path="url(#kn)">${body}</g><rect class="kp" style="--i:0;--dx:0px;--dy:30px" x="52" y="214" width="172" height="18"/></svg>`;
};
const knight = (w, red = 1, cls) => knightB(w, red, cls);
const lockup = (w = 30) => `<span class="lock">${knight(w)}<span class="word">Parcelot</span></span>`;

/* icons, cut from the same blocks as the mark */
const IC = {
  overview: [[1, 1, 8, 8], [10, 1, 5, 5], [10, 7, 5, 8], [1, 10, 8, 5]], projects: [[1, 2, 6, 3], [1, 6, 14, 8]], vulnerabilities: [[6, 1, 4, 9], [6, 11, 4, 4]],
  intelligence: [[1, 10, 4, 5], [6, 6, 4, 9], [11, 1, 4, 14]], dependencies: [[5, 1, 6, 5], [7, 7, 2, 2], [1, 10, 6, 5], [9, 10, 6, 5]],
  scans: [[1, 1, 5, 2], [1, 3, 2, 3], [10, 1, 5, 2], [13, 3, 2, 3], [1, 13, 5, 2], [1, 10, 2, 3], [10, 13, 5, 2], [13, 10, 2, 3], [5, 7, 6, 2]],
  sbom: [[1, 1, 9, 2.5], [1, 5, 14, 2.5], [1, 9, 6, 2.5], [8, 9, 7, 2.5], [1, 13, 11, 2]], updates: [[7, 1, 2, 2], [5, 3, 6, 2], [3, 5, 10, 2], [6, 8, 4, 7]],
  agents: [[7, 1, 2, 2], [2, 4, 12, 3], [2, 7, 3, 3], [7, 7, 2, 3], [11, 7, 3, 3], [2, 10, 12, 4]], jobs: [[1, 2, 3, 3], [5, 2, 10, 3], [1, 6.5, 3, 3], [5, 6.5, 10, 3], [1, 11, 3, 3], [5, 11, 6, 3]],
  integrations: [[4, 1, 2, 4], [10, 1, 2, 4], [2, 6, 12, 4], [6, 11, 4, 4]], notifications: [[6, 1, 4, 2], [4, 4, 8, 6], [2, 11, 12, 2], [6, 14, 4, 1.5]], settings: [[1, 3, 8, 2], [10, 1, 3, 6], [14, 3, 1, 2], [1, 11, 2, 2], [4, 9, 3, 6], [8, 11, 7, 2]]
};
const icon = (n, s = 16) => `<svg width="${s}" height="${s}" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">${IC[n].map(r => `<rect x="${r[0]}" y="${r[1]}" width="${r[2]}" height="${r[3]}"/>`).join('')}</svg>`;

/* shared pieces */
const sev = w => `<span class="sev"><span class="q" aria-hidden="true">${[3, 4, 1, 2].map(i => `<u class="${w >= i ? 'on' : ''}"></u>`).join('')}</span>${SEV[w]}</span>`;
const bar = (s, max) => `<div class="bar" style="width:${Math.max(2, s.reduce((a, b) => a + b, 0) / max * 100)}%">${s.map((n, i) => n ? `<u style="flex:${n};background:var(--s${4 - i})" title="${n} ${SEV[4 - i].toLowerCase()}"></u>` : '').join('')}</div>`;
const sevText = s => s.map((n, i) => n ? `${n} ${SEV[4 - i].toLowerCase()}` : '').filter(Boolean).join(', ');
const plan = id => st.plans.find(p => p.id === id);
const queue = pk.filter(p => p.fx).sort((a, b) => b.fx - a.fx || b.w - a.w);
const open = p => p.to && !plan(p.id) && !st.tray.includes(p.id) && !st.risk.includes(p.id);
const next = r => queue.find(p => open(p) && (!r || p.r === r));
const major = p => p.z === 'major';
const effort = p => ({ none: 'No fix published yet', major: 'Major version, read the changelog', minor: 'Same major version', patch: 'Patch release' })[p.z];
const ver = p => `<span class="ver"><em>${esc(p.v)} to</em> ${esc(p.to || 'no fix yet')}</span>`;
const head = (h, p, acts = '') => `<div class="head"><div><h1>${h}</h1><p>${p}</p></div>${acts ? `<div class="acts">${acts}</div>` : ''}</div>`;
const go = (v, a, l, c = 'btn') => `<button class="${c}" data-go="${v}" data-arg="${a ?? ''}">${l}</button>`;
const act = (a, id, l, c = 'btn') => `<button class="${c}" data-act="${a}" data-id="${id ?? ''}">${l}</button>`;
const tile = (h, sub, body, right = '') => `<section class="t fl"><div class="th"><div><h2>${h}</h2>${sub ? `<p class="mu">${sub}</p>` : ''}</div>${right}</div>${body}</section>`;

/* treemap: squarified, two levels when it covers several repositories */
const squarify = (items, x, y, w, h) => {
  const out = [], sum = items.reduce((a, i) => a + i.z, 0), k = w * h / sum; let rest = items.map(i => ({ ...i, a: i.z * k }));
  while (rest.length) {
    const side = Math.min(w, h); let row = [], s = 0, best = 1e9;
    for (const it of rest) {
      const t = s + it.a, all = [...row, it], worst = Math.max(...all.map(r => Math.max(side * side * r.a / (t * t), t * t / (side * side * r.a))));
      if (worst > best) break; best = worst; row = all; s = t;
    }
    const d = s / side; let o = 0;
    for (const r of row) { const l = r.a / d; out.push(w >= h ? { ...r, x, y: y + o, w: d, h: l } : { ...r, x: x + o, y, w: l, h: d }); o += l; }
    if (w >= h) { x += d; w -= d; } else { y += d; h -= d; }
    rest = rest.slice(row.length);
  }
  return out;
};
const cell = (c, hot) => {
  const p = c.p, g = 2, w = c.w - g * 2, h = c.h - g * 2, x = p.id === hot && w > 120 && h > 80;
  const txt = w > 44 && h > 26 ? `<b>${esc(p.n)}</b>${h > 46 ? `<span class="num">${x ? `${p.c} advisories` : p.c}</span>` : ''}${x && h > 110 ? `<span>Fix this first</span>` : ''}` : '';
  return `<button class="cell w${p.w} ${p.id === hot ? 'go' : ''} ${x ? 'x' : ''} ${st.sev.has(p.w) ? '' : 'dim'}" style="left:${c.x + g}px;top:${c.y + g}px;width:${Math.max(2, w)}px;height:${Math.max(2, h)}px${txt ? '' : ';padding:0'}" data-pkg="${p.id}" title="${esc(p.n)} ${esc(p.v)}: ${p.c} ${p.c > 1 ? 'advisories' : 'advisory'}, worst is ${SEV[p.w].toLowerCase()}" aria-label="${esc(p.n)}, ${p.c} advisories">${txt}</button>`;
};
const drawMap = el => {
  const W = el.clientWidth; if (!W) return;
  const list = el.dataset.repo ? pk.filter(p => p.r === el.dataset.repo) : pk, hot = el.dataset.repo ? (next(el.dataset.repo) || {}).id : next()?.id;
  const H = +el.dataset.h * (W < 560 ? 1.35 : 1); let html = '';
  el.style.height = H + 'px';
  if (el.dataset.repo) html = squarify(list.map(p => ({ z: p.c, p })).sort((a, b) => b.z - a.z), -2, -2, W + 4, H + 4).map(c => cell(c, hot)).join('');
  else for (const r of squarify(pr.filter(r => r.f).map(r => ({ z: Math.max(r.f, 14), r })), -5, -5, W + 10, H + 10)) {
    const x = r.x + 5, y = r.y + 5, w = r.w - 10, h = r.h - 10;
    html += `<button class="rl" data-go="project" data-arg="${esc(r.r.n)}" style="left:${x}px;top:${y}px;width:${w}px">${esc(w < 190 ? r.r.n.split('/')[1] : r.r.n)} ${r.r.f}</button>`;
    html += squarify(pk.filter(p => p.r === r.r.n).map(p => ({ z: p.c, p })).sort((a, b) => b.z - a.z), x - 2, y + 20, w + 4, h - 18).map(c => cell(c, hot)).join('');
  }
  el.innerHTML = html;
};
const map = (h, one = '') => `<div class="map" data-h="${h}" data-repo="${esc(one)}"></div>`;
const key = () => { const c = [0, 0, 0, 0, 0]; pr.forEach(r => r.s.forEach((n, i) => c[4 - i] += n)); return `<div class="key" role="group" aria-label="Severity filter">${[4, 3, 2, 1].map(w => `<button data-act="sev" data-id="${w}" aria-pressed="${st.sev.has(w)}"><u class="sw w${w}"></u>${SEV[w]} <span class="mu num">${c[w]}</span></button>`).join('')}</div>`; };

/* rows */
const vrow = (p, hot) => `<button class="row v ${hot ? 'hot' : ''}" data-pkg="${p.id}"><span><b>${esc(p.n)}</b><small>${esc(p.r)}, ${esc(p.q)}</small></span>${ver(p)}${sev(p.w)}<span class="num">${p.c}<span class="mu"> cleared</span></span><span class="r">${plan(p.id) || st.tray.includes(p.id) ? '<span class="mu">Planned</span>' : p.to ? '<span class="lnk">Review fix</span>' : '<span class="mu">No fix yet</span>'}</span></button>`;
const filtered = () => { const q = st.q.toLowerCase(); return pk.filter(p => st.sev.has(p.w) && (!st.eco || p.e === st.eco) && (!q || (p.n + p.r + p.a.map(a => a[0]).join()).toLowerCase().includes(q))); };
const vlist = () => { const l = filtered(), hot = next()?.id; return `<div class="row hd v"><span>Package</span><span>Version</span><span>Worst</span><span>Advisories</span><span></span></div>${l.slice(0, st.n).map(p => vrow(p, p.id === hot)).join('') || `<div class="empty">${knight(92, 0)}<h2>Nothing matches</h2><p>Clear the search or turn a severity back on.</p>${act('clear', '', 'Clear filters')}</div>`}${l.length > st.n ? `<div style="padding:14px 20px">${act('more', '', `Show 25 more of ${l.length - st.n}`)}</div>` : ''}`; };
const dlist = () => { const q = st.q.toLowerCase(); return dp.filter(d => (!st.eco || d.e === st.eco) && d.n.toLowerCase().includes(q)).slice(0, 24).map(d => `<div class="row dp h"><span><b>${esc(d.n)}</b><small>${ECO[d.e]}</small></span><span class="bar" style="height:30px;gap:3px">${d.v.map(v => `<u class="${v[2] ? 'w4' : 'w1'}" style="flex:${v[1].length};text-decoration:none;font:400 13px/30px Plex,monospace;padding:0 9px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(v[0])} in ${esc(v[1].join(', '))}${v[2] ? `, ${v[2]} advisories` : ''}">${esc(v[0].length > 24 ? v[0].slice(0, 7) : v[0])}${v[2] ? ` (${v[2]})` : ''}</u>`).join('')}</span><span class="r mu">${d.v.length} version${d.v.length > 1 ? 's' : ''}</span></div>`).join('') || `<div class="empty">${knight(92, 0)}<h2>No package with that name</h2></div>`; };

const field = (id, ph) => `<label class="fld"><input id="${id}" value="${esc(st.q)}" placeholder="${ph}" aria-label="${ph}" autocomplete="off"></label>`;
const jobRow = (n, s, d, w, hot, btn) => `<div class="row jb ${hot ? 'hot' : ''}"><span><b>${n}</b><small>${s}</small></span><span>${w}</span><span class="mu">${d}</span><span class="r">${btn || ''}</span></div>`;

const P = {
  overview() {
    return `<div class="head bh"><div><h1 id="bt"></h1><p id="bp"></p></div></div>
    <div class="board"><div><div class="btop"><div class="crumb" id="cr"></div><div class="lens" role="group" aria-label="Colour the board by">${LENS.map(l => `<button data-act="lens" data-id="${l[0]}" aria-pressed="${st.lens === l[0]}">${l[1]}</button>`).join('')}</div></div><div id="bm" role="group" aria-label="Map of affected packages. Use the arrow keys to move."></div><div id="lg"></div></div><aside id="ins" aria-live="polite"></aside></div>
    <div class="dock" id="dock"></div>
    <div class="g g3 needs">${[['updates', () => { const w = st.plans.filter(p => p.s === 'wait').length; return [w ? `${w} update${w > 1 ? 's' : ''} to approve` : 'No updates to approve', 'Nothing is written to a repository until you say so.']; }], ['jobs', () => st.jobRetried ? ['All jobs healthy', 'The failed sync is queued again.'] : ['1 job failed', 'juice-shop did not sync. It is safe to run again.']], ['scans', () => ['2 scans are partial', 'express and juice-shop have no lockfile to read.']]].map(x => { const t = x[1](); return `<button class="t" data-go="${x[0]}">${icon(x[0], 20)}<h2>${t[0]}</h2><p class="mu">${t[1]}</p></button>`; }).join('')}</div>`;
  },
  projects() {
    const l = pr.filter(r => st.pf === 'All' || (st.pf === 'Clean') === !r.f).filter(r => r.n.toLowerCase().includes(st.q.toLowerCase()));
    return head('5 of 6 repositories need work.', 'Each tile is that repository\'s own map. The red block is its best next upgrade.', `${act('toast', 'Six scans queued', 'Scan all')}${go('integrations', '', 'Connect a repository', 'btn p')}`)
      + `<div class="bars">${field('pq', 'Find a repository')}<div class="tabs">${['All', 'Need work', 'Clean'].map(x => `<button data-act="pf" data-id="${x}" aria-selected="${st.pf === x}">${x}</button>`).join('')}</div></div>`
      + (l.length ? `<div class="pgrid">${l.map(r => `<button class="ptile ${r.f > 200 && l.length > 3 ? 'xl' : ''}" data-go="project" data-arg="${esc(r.n)}"><span class="pth">${r.f ? thumb(r.n) : knight(0, 0)}</span><span class="pin"><b>${esc(r.n)}</b><span class="mu">${r.f ? `${r.f} advisories in ${r.p} packages` : `${r.p} packages, all clean`}</span></span></button>`).join('')}</div>` : `<section class="t"><div class="empty">${knight(92, 0)}<h2>No repository with that name</h2></div></section>`);
  },
  project() {
    const r = repo(st.arg) || pr[0], l = pk.filter(p => p.r === r.n), hot = next(r.n), fx = l.reduce((a, p) => a + p.fx, 0), noLock = r.n.includes('express') || r.n.includes('juice');
    const tabs = {
      Fixes: () => l.length ? `<section class="t fl"><div class="row hd v"><span>Package</span><span>Version</span><span>Worst</span><span>Advisories</span><span></span></div>${l.slice(0, 12).map(p => vrow(p, p === hot)).join('')}</section>` : `<section class="t"><div class="empty">${knight(110, 0)}<h2>Nothing to fix</h2><p>All ${r.p} packages were checked and none has a known advisory.</p></div></section>`,
      Files: () => tile('What was read', `${r.p} packages from ${r.i.length} files`, r.i.map(f => `<div class="row fx"><span><code>${esc(f[0])}</code></span><span class="bar"><u style="width:${f[1] / r.i[0][1] * 100}%;background:var(--s3)"></u></span><span class="r num">${f[1]}</span></div>`).join('')),
      Scans: () => tile('Scan history', 'Sample history', jobRow('Quick scan', `commit ${r.k}`, 'Today', `${r.f} found`) + jobRow('Scheduled scan', `commit ${r.k}`, 'Yesterday', `${r.f} found, no change`)),
      Automation: () => `<div class="g g2">${setting('auto1', 'Scan every night', 'Runs at 02:00 and when a lockfile changes on the default branch.', 1)}${setting('auto2', 'Open fix pull requests', 'Only after someone approves the update in Parcelot.', 1)}${setting('auto3', 'Block pull requests that add a critical', 'Publishes a check on the pull request.', 0)}${setting('auto4', 'Wait 7 days before taking a new release', 'Gives a hijacked release time to be noticed.', 1)}</div>`
    };
    return head(esc(r.n), r.f ? `${r.f} advisories across ${l.length} packages. ${fx} have a fixed version.${hot ? ` ${esc(hot.n)} alone accounts for ${hot.c}.` : ''}` : `${r.p} packages, no known advisories.`, `${act('focus', esc(r.n), 'Plan on the board', 'btn p')}${act('toast', `Scan of ${esc(r.n)} queued`, 'Scan now')}`)
      + `<div class="g g53"><div>${r.f ? map(360, r.n) : `<div class="t" style="display:grid;place-items:center;height:100%;min-height:300px">${knight(230, 0, 'as')}</div>`}</div><section class="t"><h2>Latest scan</h2><dl style="margin-top:8px">${[['Commit', `<code>${r.k}</code>`], ['Packages', r.p], ['Coverage', noLock ? 'Partial, no lockfile' : 'Complete'], ['Critical', r.s[0]], ['High', r.s[1]], ['Policy', r.s[0] ? 'Fails: critical present' : 'Passes']].map(x => `<div><dt>${x[0]}</dt><dd class="num">${x[1]}</dd></div>`).join('')}</dl></section></div>
      <div class="tabs" role="tablist" style="margin-top:10px">${Object.keys(tabs).map(t => `<button role="tab" data-act="tab" data-id="${t}" aria-selected="${st.tab === t}">${t}</button>`).join('')}</div>` + (tabs[st.tab] || tabs.Fixes)();
  },
  vulnerabilities() {
    const sw = `<div class="lens">${[['list', 'List'], ['one', 'One at a time']].map(x => `<button data-act="mode" data-id="${x[0]}" aria-pressed="${st.mode === x[0]}">${x[1]}</button>`).join('')}</div>`;
    if (st.mode === 'one') return head('Decide one package at a time.', 'Plan it, accept the risk, or come back later. Use the keys and your hands never leave the keyboard.', sw) + `<div id="tri">${triage()}</div>`;
    return head(`${pk.length} packages need attention. ${pk.filter(p => p.to).length} have a fix.`, `They carry ${total} advisories. ${pk.filter(p => p.to && !major(p)).length} of the fixes stay on the same major version.`, sw)
      + `<div class="bars">${field('vq', 'Search package, repository or GHSA id')}<div class="tabs">${['', 'gem', 'npm', 'pypi', 'cargo'].map(e => `<button data-act="eco" data-id="${e}" aria-selected="${st.eco === e}">${e ? ECO[e] : 'All'}</button>`).join('')}</div></div>${key()}<section class="t fl" id="vl">${vlist()}</section>`;
  },
  intelligence() {
    const feeds = [['kev', 'CISA KEV', 'Which advisories are being exploited right now'], ['epss', 'FIRST EPSS', 'How likely each one is to be exploited in 30 days'], ['osv', 'Local OSV mirror', 'Match advisories without calling out, for closed networks'], ['mal', 'OpenSSF malicious packages', 'Packages published to steal or damage']];
    const f0 = feeds.find(f => !st.feeds[f[0]]);
    return head(`Nobody knows yet which of the ${total} are being exploited.`, 'Parcelot needs an exploit feed for that. Feeds are copied to your server and matched there, so your package list never leaves it.')
      + `<div class="g g4">${feeds.map(f => `<section class="t ${f === f0 ? 'cc' : ''}" style="display:flex;flex-direction:column;gap:6px;min-height:190px"><h2>${f[1]}</h2><p class="mu">${f[2]}</p><div style="margin-top:auto">${st.feeds[f[0]] ? '<b>Sync queued</b>' : act('feed', f[0], 'Sync feed', f === f0 ? 'btn k' : 'btn')}</div></section>`).join('')}</div>`
      + tile('Critical advisories you have today', '32 in total; the worst one per package is shown', pk.filter(p => p.w === 4).slice(0, 12).map(p => `<button class="row" style="grid-template-columns:minmax(0,3fr) minmax(0,1.3fr)" data-pkg="${p.id}"><span><b style="font-weight:600">${esc(p.a[0][1])}</b><small><code>${p.a[0][0]}</code></small></span><span class="r">${esc(p.n)}<small>${esc(p.r)}</small></span></button>`).join(''));
  },
  dependencies() {
    const sum = Object.values(eco).reduce((a, b) => a + b, 0);
    return head(`${names.toLocaleString('en')} packages in use, ${sprawl} of them in more than one version.`, 'Each block is a version. Strong blocks have known advisories, with the count in brackets.')
      + `<div class="bar" style="height:84px;gap:var(--gap)">${Object.entries(eco).sort((a, b) => b[1] - a[1]).map(([e, n], i) => `<button data-act="eco" data-id="${st.eco === e ? '' : e}" aria-pressed="${st.eco === e}" class="${st.eco && st.eco !== e ? 'dim ' : ''}${i === 0 ? 'w4' : i < 3 ? 'w3' : 'w1'}" style="flex:${n / sum * 100 + 5};padding:10px 12px;border-radius:2px;overflow:hidden;white-space:nowrap" title="${ECO[e]}: ${n}"><b style="display:block;overflow:hidden;text-overflow:ellipsis">${n / sum > .04 ? ECO[e] : ''}</b><div class="num">${n}</div></button>`).join('')}</div>`
      + `<div class="bars" style="margin-top:8px">${field('dq', 'Find a package')}</div><section class="t fl" id="dl">${dlist()}</section>`;
  },
  scans() {
    const r = pr[st.scan], part = /express|juice/.test(r.n), files = r.i.filter(f => !/github/.test(f[0]));
    return head('Six repositories scanned, two only partly.', 'express and juice-shop ship no lockfile, so Parcelot reads version ranges and says so instead of guessing.', act('toast', 'Six scans queued', 'Scan all', 'btn p'))
      + `<div class="g g35"><section class="t fl">${pr.map((x, i) => `<button class="row ${/expressjs/.test(x.n) ? 'hot' : ''}" data-act="scan" data-id="${i}" aria-pressed="${i === st.scan}" style="grid-template-columns:minmax(0,1fr) auto${i === st.scan ? ';box-shadow:inset 6px 0 var(--ink)' : ''}"><span><b>${esc(x.n)}</b><small>${/express|juice/.test(x.n) ? 'Partial, no lockfile' : 'Complete'}</small></span><span class="num">${x.f} found</span></button>`).join('')}</section>
      <section class="t"><h2 style="font-size:26px;letter-spacing:-.03em;margin-bottom:18px">${esc(r.n)}</h2><div class="story">
      <i></i><div><h2>Read ${r.p} packages</h2>${files.slice(0, 4).map(f => `<p class="mu"><code>${esc(f[0])}</code> gave ${f[1]}</p>`).join('')}</div>
      <i class="${part ? 'f' : ''}"></i><div><h2>${part ? 'Could not pin exact versions' : 'Nothing was skipped'}</h2><p class="mu">${part ? 'There is no lockfile. Results use the lowest version each range allows, so some may not apply.' : 'Every dependency file was read and every version is exact.'}</p></div>
      <i></i><div><h2>${r.f ? `Found ${r.f} advisories` : 'Found nothing known'}</h2><p class="mu">${sevText(r.s) || 'All packages checked against OSV.'}</p><div style="margin-top:10px">${r.f ? bar(r.s, r.f) : ''}</div></div>
      <i></i><div><h2>Nothing changed since the last scan</h2><p class="mu">Commit <code>${r.k}</code></p></div></div>${go('project', esc(r.n), 'Open project')}</section></div>`;
  },
  sbom() {
    return head('A bill of materials for all six repositories.', 'Each one is built from a verified scan. The same scan always gives the same file, so auditors can compare them.', act('toast', 'Import is part of the real app', 'Import an SBOM', 'btn p'))
      + tile('Latest SBOMs', '', pr.map(r => `<div class="row jb"><span><b>${esc(r.n)}</b><small>commit <code>${r.k}</code></small></span><span class="num">${r.p} components</span><span></span><span class="acts" style="justify-content:flex-end;gap:4px 14px">${act('toast', `${esc(r.n)} exported as CycloneDX 1.6`, 'CycloneDX', 'lnk')}${act('toast', `${esc(r.n)} exported as SPDX 2.3`, 'SPDX', 'lnk')}</span></div>`).join(''))
      + `<div class="g g3">${[['cra', 'EU Cyber Resilience Act'], ['nis2', 'NIS2'], ['soc2', 'SOC 2']].map(x => `<section class="t"><h2>${x[1]}</h2><p class="mu" style="margin-bottom:14px">Collect the scans, SBOMs and approvals this standard asks for.</p>${act('toast', `${x[1]} evidence pack queued`, 'Build evidence pack')}</section>`).join('')}</div>`;
  },
  updates() {
    const w = st.plans.filter(p => p.s === 'wait'), d = st.plans.filter(p => p.s !== 'wait');
    return head(w.length ? `${w.length} update${w.length > 1 ? 's' : ''} wait${w.length > 1 ? '' : 's'} for you.` : 'Nothing is waiting for you.', w.length ? 'Read the change, then approve it. Approving opens a pull request. Merging stays with you.' : 'Plan an update from any fix and it will appear here.', go('vulnerabilities', '', 'Find more fixes'))
      + (w.length ? w.map((x, i) => { const p = find(x.id), maj = p.v.split('.')[0] !== p.to.split('.')[0]; return `<section class="t"><div style="display:flex;flex-wrap:wrap;gap:14px;justify-content:space-between;align-items:flex-start"><div style="flex:1 1 300px"><h2 style="font-size:24px;letter-spacing:-.03em">${esc(p.n)} ${esc(p.v)} to ${esc(p.to)}</h2><p class="mu">${esc(p.r)}. Clears ${p.c} advisories. ${maj ? 'Major version, so expect breaking changes.' : 'Same major version.'}</p></div><div class="acts">${act('reject', p.id, 'Reject')}${act('approve', p.id, 'Approve', i ? 'btn p' : 'btn c')}</div></div><div class="diff"><div class="mu">${esc(p.q)}</div><div class="d">- ${esc(p.n)} ${esc(p.v)}</div><div class="a">+ ${esc(p.n)} ${esc(p.to)}</div></div></section>`; }).join('') : `<section class="t"><div class="empty">${knight(120, 0, 'as')}<h2>All clear</h2><p>Every planned update has been decided.</p></div></section>`)
      + (d.length ? tile('Decided', '', d.map(x => { const p = find(x.id); return jobRow(esc(p.n), esc(p.r), x.s === 'ok' ? 'Approved' : 'Rejected', ver(p)); }).join('')) : '');
  },
  agents() {
    const S = [['Read', 'ejs 2.6.1 is used in 3 example apps'], ['Plan', 'Move to 3.1.10, rename one option'], ['Edit', '4 files changed'], ['Test', '1,142 tests pass'], ['Propose', 'Waiting for you']];
    return head('An agent has a change ready to read.', 'Agents work on a sealed copy of the repository. They can propose a change. Only you can apply it.', act('toast', 'The task form is part of the real app', 'New task', 'btn p'))
      + `<section class="t"><div class="th" style="padding:0 0 16px"><div><h2 style="font-size:26px;letter-spacing:-.03em">Move express off ejs 2</h2><p class="mu">expressjs/express, sample task, 6 minutes</p></div></div><ol class="steps">${S.map((x, i) => `<li class="${i === 4 ? 'hot' : ''}"><b>${x[0]}</b><span>${x[1]}</span></li>`).join('')}</ol>
      <div class="diff"><div class="mu">package.json</div><div class="d">-     "ejs": "2.6.1",</div><div class="a">+     "ejs": "3.1.10",</div></div><div class="acts" style="margin-top:16px">${act('toast', 'Applied on a new branch', 'Apply on a branch', 'btn c')}${act('toast', 'Sent back to the agent', 'Ask for changes')}${act('toast', 'Discarded', 'Discard')}</div></section>
      <div class="g g53">${tile('Other tasks', 'Sample tasks', `${jobRow('Replace jsonwebtoken 0.4.0', 'juice-shop/juice-shop', '2 min', 'Running tests')}${jobRow('Find callers of lodash.template', 'rails/rails', '3 min', 'Done, no change needed')}${jobRow('Update urllib3 to 2.8.0', 'psf/requests', '11 min', 'Stopped by you')}`)}
      <section class="t"><h2>What an agent can touch</h2><dl style="margin-top:8px">${[['Repository', 'A read-only copy'], ['Network', 'Package registries'], ['Secrets', 'None'], ['Applies changes', 'Never by itself']].map(x => `<div><dt>${x[0]}</dt><dd>${x[1]}</dd></div>`).join('')}</dl></section></div>`;
  },
  jobs() {
    const f = !st.jobRetried, L = LANES(), j = L.flatMap(l => l[1])[st.job];
    return head(f ? 'One job failed. The rest are fine.' : 'Everything is running.', f ? 'The sync of juice-shop hit a rate limit at GitHub.' : 'The failed sync is queued for another try.')
      + `<section class="t lanes"><div class="ax">${['60 min ago', '45', '30', '15', 'Now'].map(x => `<span>${x}</span>`).join('')}</div>${(() => { let i = 0; return L.map(l => `<div class="lane"><b>${l[0]}</b><div>${l[1].map(b => { const k = i++; return `<button class="${b[4] || ''}" data-act="job" data-id="${k}" aria-pressed="${k === st.job}" style="left:${b[0]}%;width:${b[1]}%" aria-label="${b[2]}"><span>${b[2]}</span></button>`; }).join('')}</div></div>`).join(''); })()}</section>
      <div class="g g53"><section class="t ${f && st.job === 0 ? 'cc' : ''}"><h2 style="font-size:26px;letter-spacing:-.03em">${j[2]}</h2><p class="mu" style="margin:6px 0 18px">${j[3]}</p>${f && st.job === 0 ? act('retry', '', 'Run it again', 'btn k') : ''}</section><section class="t"><h2>Workers</h2><dl style="margin-top:8px">${[['Scan', '2 of 2 online'], ['Update', 'Online, idle'], ['Agent', 'Online, 1 task']].map(x => `<div><dt>${x[0]}</dt><dd>${x[1]}</dd></div>`).join('')}</dl></section></div><p class="mu" style="padding:10px 6px">Sample activity</p>`;
  },
  integrations() {
    return head('Connected to GitHub.', 'Six repositories sync from it. Add another host, or let your editor ask Parcelot questions over MCP.')
      + `<div class="g g35"><section class="t pp" style="display:flex;flex-direction:column;gap:8px;min-height:230px"><h2 style="font-size:28px;letter-spacing:-.035em">GitHub</h2><p class="mu">6 repositories, webhooks verified</p><div class="acts" style="margin-top:auto">${act('toast', 'Sync queued', 'Sync now', 'btn k')}</div></section>
      <div class="g g3">${['GitLab', 'Gitea', 'Forgejo', 'Bitbucket', 'Azure DevOps', 'Any git URL'].map(x => `<button class="t" data-act="toast" data-id="${x} setup is part of the real app"><h2>${x}</h2><p class="mu">Connect</p></button>`).join('')}</div></div>
      <div class="g g2"><section class="t"><h2>Check pull requests in CI</h2><p class="mu">Fails the build when a change adds a critical advisory.</p><div class="diff"><div>parcelot ci scan . --fail-on critical</div></div></section><section class="t"><h2>Ask from your editor</h2><p class="mu">52 MCP tools. The 7 that write are off until you turn them on.</p><div class="diff"><div>parcelot-mcp</div></div></section></div>`;
  },
  notifications() {
    return head('Who hears about what.', 'Each rule is one sentence. Turn it off to stop it.')
      + `<div class="g">${[['r1', 'When a new critical appears, post to Slack', 'Sample destination: #security', 1], ['r2', 'When a scan fails twice, email the owner', 'At most once a day per repository', 1], ['r3', 'Every Monday, email a summary', 'What was fixed, what is new, what is waiting', 1], ['r4', 'When an advisory you have is exploited, page on-call', 'Needs the CISA KEV feed', 0]].map(x => setting(...x)).join('')}</div>`
      + tile('Destinations', 'Sample destinations', ['Slack', 'Email', 'Webhook'].map((x, i) => jobRow(x, ['Last message delivered', 'Last digest delivered', 'No messages yet'][i], '', '', 0, act('toast', `Test sent to ${x}`, 'Send test'))).join(''));
  },
  settings() {
    const S = {
      Policy: () => `<div class="g">${setting('p1', 'Fail when a critical is present', 'Used by pull request checks and the project verdict.', 1)}${setting('p2', 'Accepting a risk needs two people', 'The second person must have the owner role.', 1)}${setting('p3', 'Require a fix within 30 days for high', 'Late fixes show up in reports.', 0)}</div>`,
      Members: () => tile('Members', 'Sample members', jobRow('Owner', 'owner@example.test', '', 'All repositories') + jobRow('Security team', '4 people, synced by SCIM', '', 'All repositories') + jobRow('Rails team', '9 people, synced by SCIM', '', 'rails/rails')),
      'Sign-in': () => `<div class="g">${setting('s1', 'Sign in with OpenID Connect', 'Uses your identity provider.', 1)}${setting('s2', 'Sign in with SAML', 'For providers without OpenID Connect.', 0)}${setting('s3', 'Allow email and password', 'Keep one way in if the provider is down.', 1)}</div>`,
      'API tokens': () => tile('API tokens', 'Sample tokens', jobRow('ci-upload', 'Can upload scans', 'Used today', 'Expires in 60 days') + jobRow('editor-mcp', 'Can read', 'Used today', 'Expires in 12 days'), act('toast', 'Token form is part of the real app', 'New token', 'btn p')),
      Workers: () => tile('Workers', 'They hold no database password and pull work over HTTPS', jobRow('Scan pool', '2 workers, bubblewrap sandbox', '', 'Online') + jobRow('Update pool', '1 worker, writing is off', '', 'Online') + jobRow('Agent pool', '1 worker, propose only', '', 'Online')),
      Appearance: () => `<section class="t"><h2>Theme</h2><p class="mu" style="margin-bottom:14px">Charcoal is the default.</p><div class="tabs">${[['dark', 'Charcoal'], ['light', 'Paper']].map(x => `<button data-act="look" data-id="${x[0]}" aria-selected="${st.look === x[0]}">${x[1]}</button>`).join('')}</div></section>`,
      'Design system': brand
    };
    return head(st.set, 'One topic per page. Changes save as you make them.') + `<div class="set"><nav aria-label="Settings">${Object.keys(S).map(s => `<button class="nav" data-act="set" data-id="${s}" ${st.set === s ? 'aria-current="page"' : ''}><span style="display:inline">${s}</span></button>`).join('')}</nav><div>${S[st.set]()}</div></div>`;
  }
};
const LANES = () => [['Control', [[58, 7, 'Sync juice-shop', st.jobRetried ? 'Queued for a second attempt.' : 'GitHub answered 403, rate limit. The next window has opened, so it is safe to run again.', st.jobRetried ? '' : 'bad'], [6, 14, 'Sync six repositories', 'Six repositories, no changes to their lockfiles.'], [38, 10, 'Weekly digest', 'Sent to one recipient.']]],
  ['Scan 1', [[21, 34, 'rails/rails', '680 packages, 326 advisories.'], [72, 28, 'juice-shop', 'Running now. 262 packages to check.', 'run']]], ['Scan 2', [[21, 11, 'psf/requests', '63 packages, 83 advisories.'], [33, 9, 'express', '48 packages, 25 advisories. No lockfile, so partial.'], [43, 16, 'ripgrep', '116 packages, 8 advisories.'], [60, 6, 'gin', '9 packages, clean.']]], ['Update', [[66, 12, 'Plan lodash', 'Prepared the change to 4.18.0 for approval.']]], ['Agent', [[70, 30, 'Replace jsonwebtoken', 'Running tests in the sandbox.', 'run']]]];
const prow = r => `<button class="row pj" data-go="project" data-arg="${esc(r.n)}"><span><b>${esc(r.n)}</b><small>${r.p} packages</small></span><span>${r.f ? bar(r.s, 326) : '<span class="mu">Clean</span>'}</span><span class="num"><b>${r.f}</b></span><span class="mu"><code>${r.k}</code></span><span class="r lnk">Open</span></button>`;
const setting = (id, h, p, on) => { const v = st.tg[id] ?? !!on; return `<section class="t" style="display:flex;gap:18px;align-items:center;justify-content:space-between"><div><h2>${h}</h2><p class="mu">${p}</p></div><button class="tog" role="switch" aria-checked="${v}" aria-label="${h}" data-act="tg" data-id="${id}" data-on="${v ? 1 : ''}"></button></section>`; };

const NAV = [['overview', 'Board'], ['projects', 'Projects', 6], ['vulnerabilities', 'Vulnerabilities', 126], ['intelligence', 'Intelligence'], ['dependencies', 'Dependencies'], 0, ['scans', 'Scans'], ['sbom', 'SBOM'], ['updates', 'Updates', 'u'], ['agents', 'Agents'], ['jobs', 'Jobs'], 1, ['integrations', 'Integrations'], ['notifications', 'Notifications'], ['settings', 'Settings']];
const shell = v => {
  const w = st.plans.filter(p => p.s === 'wait').length, cur = v === 'project' ? 'projects' : v;
  return `<div class="app"><nav class="side" aria-label="Main"><button data-go="overview" aria-label="Parcelot, the board">${lockup(34)}</button><button class="nav jump" data-act="pal" title="Jump to anything"><svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M1 1h10v10H1zM3.500 3.500v5h5v-5zM10 12l2-2 3.500 3.500-2 2z" fill-rule="evenodd"/></svg><span>Jump to</span><i>Ctrl K</i></button><div class="brk"></div>${NAV.map(n => Array.isArray(n) ? `<button class="nav" data-go="${n[0]}" title="${n[1]}" aria-label="${n[1]}" ${cur === n[0] ? 'aria-current="page"' : ''}>${icon(n[0])}<span>${n[1]}</span>${n[2] ? n[2] === 'u' ? (w ? `<i class="hot">${w}</i>` : '') : `<i>${n[2]}</i>` : ''}</button>` : `<div class="${n ? 'push' : 'brk'}"></div>`).join('')}
  <div class="me"><span class="who">owner@example.test</span><button data-act="look" data-id="${st.look === 'dark' ? 'light' : 'dark'}" title="Switch to ${st.look === 'dark' ? 'paper' : 'charcoal'}" aria-label="Switch theme"><svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><path d="M1 1h14v14H1z" fill="currentColor" opacity=".35"/><path d="M1 1h7v14H1z" fill="currentColor"/></svg></button><button data-go="login" title="Sign out" aria-label="Sign out"><svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M1 1h8v2H3v10h6v2H1zM6 7h6V4l4 4-4 4V9H6z"/></svg></button></div></nav>
  <main class="main">${P[v]()}</main></div>`;
};
const login = () => `<div class="login"><div class="f"><button data-go="site">${lockup(32)}</button><form><h1 style="font-size:44px;margin-bottom:12px">Sign in</h1><button type="button" class="btn p" data-go="overview">Continue with single sign-on</button><p class="mu" style="margin:8px 0 2px">or use your email</p><label>Email<span class="fld"><input id="em" value="owner@example.test" readonly></span></label><button type="button" class="btn" data-go="overview">Continue</button></form><p class="mu">Parcelot 1.0.3 on your server</p></div><div class="a">${knight(0, 1, 'as')}</div></div>`;
function brand() {
  return `<div class="g"><div class="g g53"><div class="t" style="display:grid;place-items:center;padding:40px">${knight(270, 1, 'as')}</div><div class="g"><div class="t pp" style="display:grid;place-items:center"><span class="lock" style="font-size:38px;gap:12px">${knight(52)}<span class="word">Parcelot</span></span></div><div class="t cc" style="display:grid;place-items:center">${knight(104, 0)}</div></div></div>
  <div class="pal2"><div style="background:#1C1E22;color:#EDEEF0;box-shadow:inset 0 0 0 1px var(--line)">Charcoal, the ground<br><code>#1C1E22</code></div><div style="background:#EDEEF0;color:#1C1E22">Paper, what matters<br><code>#EDEEF0</code></div><div style="background:#FF5A50;color:#1C1E22">Coral<br><code>#FF5A50</code></div></div>
  <div class="g g2"><section class="t cc"><h2 class="mid">Coral means do this next</h2><p style="margin-top:8px">It marks one recommended action per screen. If two things are coral, neither stands out.</p></section><section class="t"><h2 class="mid">Severity is contrast</h2><p class="mu" style="margin:8px 0 16px">Four blocks for critical, one for low. It works in grey, in print and for colour-blind readers.</p><div class="acts" style="gap:12px 22px">${[4, 3, 2, 1].map(sev).join('')}</div></section></div>
  <section class="t"><h2 class="mid">Icons are cut from the same blocks</h2><div class="ig" style="margin-top:14px">${Object.keys(IC).map(k => `<div>${icon(k, 32)}${k[0].toUpperCase() + k.slice(1)}</div>`).join('')}</div></section>
  <section class="t"><div style="font-size:clamp(40px,6.4vw,92px);font-weight:680;letter-spacing:-.055em;line-height:.95">Instrument Sans</div><p class="mu" style="margin-top:12px">Every word in the product. <code>IBM Plex Mono</code> appears only in versions, paths and commands.</p></section>
  <section class="t"><h2 class="mid">Buttons</h2><div class="acts" style="margin-top:14px"><button class="btn c">The next thing</button><button class="btn p">Main action</button><button class="btn">Other action</button><button class="btn" disabled>Not available</button></div></section></div>`;
}

/* ---- the board ---- */
const LENS = [['severity', 'Severity'], ['effort', 'Upgrade size'], ['scope', 'Where it runs']];
const tone = p => st.lens === 'severity' ? p.w || 1 : st.lens === 'effort' ? { patch: 4, minor: 3, major: 2, none: 1 }[p.z] : p.g.includes('runtime') ? 4 : 1;
const legend = () => st.lens === 'severity' ? key() : `<div class="key static">${(st.lens === 'effort' ? [[4, 'Patch', 'patch'], [3, 'Minor', 'minor'], [2, 'Major', 'major'], [1, 'No fix yet', 'none']].map(x => [x[0], x[1], pk.filter(p => p.z === x[2]).length]) : [[4, 'Ships to production', pk.filter(p => p.g.includes('runtime')).length], [1, 'Development only', pk.filter(p => !p.g.includes('runtime')).length]]).map(x => `<span><u class="sw w${x[0]}"></u>${x[1]} <span class="mu num">${x[2]}</span></span>`).join('')}</div>`;
const thumb = r => squarify(pk.filter(p => p.r === r).map(p => ({ z: p.c, p })).sort((a, b) => b.z - a.z), 0, 0, 160, 100).map(c => `<u class="w${c.p.w} ${c.p === next(r) ? 'go' : ''}" style="left:${c.x / 1.6}%;top:${c.y}%;width:calc(${c.w / 1.6}% - 2px);height:calc(${c.h}% - 2px)"></u>`).join('');
const sum = ids => ids.reduce((a, i) => a + pk[i].fx, 0);
let cells = [];
const boardStart = () => {
  const el = $('#bm'); el.innerHTML = pr.filter(r => r.f).map(r => `<button class="rl" data-act="focus" data-id="${esc(r.n)}"></button>`).join('') + pk.map(p => `<button class="cell" data-act="pick" data-id="${p.id}" tabindex="-1"></button>`).join('');
  cells = [...el.querySelectorAll('.cell')]; el.classList.add('still'); boardDraw(); void el.offsetWidth; el.classList.remove('still');
  ro?.disconnect(); let w = el.clientWidth; ro = new ResizeObserver(() => { if (el.isConnected && el.clientWidth !== w) { w = el.clientWidth; el.classList.add('still'); boardDraw(); void el.offsetWidth; el.classList.remove('still'); } }); ro.observe(el);
};
const boardDraw = () => {
  const el = $('#bm'), W = el.clientWidth, H = W < 560 ? 560 : solo ? Math.min(820, Math.max(400, innerHeight - 366)) : 500, f = st.focus, pos = new Map(), lab = new Map();
  el.style.height = H + 'px'; const nx = next(f);
  const inside = (r, x, y, w, h) => squarify(pk.filter(p => p.r === r).map(p => ({ z: p.c, p })).sort((a, b) => b.z - a.z), x - 2, y - 2, w + 4, h + 4).forEach(c => pos.set(c.p.id, c));
  if (f) inside(f, 0, 0, W, H);
  else squarify(pr.filter(r => r.f).map(r => ({ z: Math.max(r.f, 16), r })), -5, -5, W + 10, H + 10).forEach(r => { const x = r.x + 5, y = r.y + 5, w = r.w - 10, h = r.h - 10; lab.set(r.r.n, [x, y, w]); inside(r.r.n, x, y + 24, w, h - 24); });
  el.querySelectorAll('.rl').forEach(b => { const l = lab.get(b.dataset.id); b.classList.toggle('out', !l); b.tabIndex = l ? 0 : -1; if (l) { b.style.cssText = `left:${l[0]}px;top:${l[1]}px;width:${l[2]}px`; const r = repo(b.dataset.id); b.innerHTML = `${esc(l[2] < 200 ? r.n.split('/')[1] : r.n)} <span class="mu">${r.f}</span>`; b.title = `Zoom into ${r.n}`; } });
  const cur = st.sel ?? nx?.id;
  cells.forEach((b, i) => {
    const p = pk[i], c = pos.get(i); b.classList.toggle('out', !c); if (!c) { b.tabIndex = -1; return; }
    const w = Math.max(2, c.w - 4), h = Math.max(2, c.h - 4), hot = p === nx, big = w > 130 && h > 84, tr = st.tray.includes(i), pl = plan(i);
    Object.assign(b.style, { left: c.x + 2 + 'px', top: c.y + 2 + 'px', width: w + 'px', height: h + 'px' });
    b.className = `cell w${tone(p)} ${hot ? 'go' : ''} ${tr ? 'tr' : ''} ${pl && pl.s !== 'no' ? 'pl' : ''} ${big && (hot || f) ? 'x' : ''} ${i === cur ? 'on' : ''} ${st.lens === 'severity' && !st.sev.has(p.w) ? 'dim' : ''} ${w < 46 || h < 27 ? 'tiny' : ''}`;
    b.tabIndex = i === cur ? 0 : -1; b.title = `${p.n} ${p.v}, ${p.c} ${p.c > 1 ? 'advisories' : 'advisory'}`; b.setAttribute('aria-label', b.title + (tr ? ', on your plan' : '')); b.setAttribute('aria-pressed', i === cur);
    b.innerHTML = w < 46 || h < 27 ? '' : `<b>${esc(p.n)}</b>${h > 47 ? `<span>${tr ? 'On your plan' : pl && pl.s !== 'no' ? 'In updates' : big && (hot || f) ? `${p.c} ${p.c > 1 ? 'advisories' : 'advisory'}` : p.c}</span>` : ''}`;
  });
  /* words around the map */
  const t = sum(st.tray), left = f ? repo(f).f : total;
  $('#bt').textContent = st.tray.length ? `Your plan clears ${Math.round(t / total * 100)}% of the problem.` : nx ? `${left} known vulnerabilities. Start with ${nx.n}.` : 'Every available fix is planned.';
  $('#bp').textContent = { severity: `Bigger blocks carry more advisories. ${st.look === 'dark' ? 'Brighter' : 'Darker'} blocks are worse.`, effort: 'The strongest blocks are the smallest upgrades. The faintest have no fix yet.', scope: 'Strong blocks ship to production. Faint ones are only used while developing.' }[st.lens];
  $('#cr').innerHTML = f ? `<button data-act="focus" data-id="">All repositories</button><b>${esc(f)}</b>${go('project', esc(f), 'Open project', 'lnk')}` : `<b>All repositories</b><span class="mu">Click a repository name to zoom in</span>`;
  $('#lg').innerHTML = legend(); $('#ins').innerHTML = inspector(pk[cur]); $('#dock').innerHTML = dock();
};
const planBtn = p => plan(p.id) && plan(p.id).s !== 'no' ? go('updates', '', 'See it in Updates', 'btn w') : st.tray.includes(p.id) ? act('drop', p.id, 'Take off the plan', 'btn w') : p.to ? act('add', p.id, 'Add to plan', `btn w ${p === next(st.focus) ? 'c' : 'p'}`) : act('toast', 'The risk form is part of the real app', 'Accept the risk', 'btn w');
const inspector = p => p ? `<div class="ih"><h2>${esc(p.n)}</h2><p class="mu">${esc(p.r)}</p></div>
  <div class="mv"><div><span class="mu">Now</span><b>${esc(p.v)}</b></div><div>Move to<b>${esc(p.to || 'No fix')}</b></div></div>
  <div class="ic"><span class="big num">${p.fx || p.c}</span><span>${p.fx ? `of ${p.c} ${p.c > 1 ? 'advisories' : 'advisory'} cleared` : 'with no fix yet'}</span></div>${bar(p.s, p.c)}
  <ul class="facts"><li>${sevText(p.s)}</li><li>${effort(p)}</li><li>${p.g.includes('runtime') ? 'Ships to production' : 'Used in development only'}</li></ul>
  <div class="ia">${planBtn(p)}<button class="btn w" data-pkg="${p.id}">Read the advisories</button></div>` : `<div class="empty">${knight(120, 0)}<h2>Nothing left to plan</h2></div>`;
const dock = () => {
  const n = st.tray.length, t = sum(st.tray), inUp = st.plans.filter(p => p.s !== 'no').map(p => p.id), nx = next(st.focus);
  return `<div class="meter" role="img" aria-label="${t} of ${total} advisories cleared by your plan">${inUp.map(i => `<u class="mu1" style="flex:${pk[i].fx} 0 0" title="${esc(pk[i].n)}, in updates"></u>`).join('')}${st.tray.map(i => `<button class="mt" data-act="drop" data-id="${i}" style="flex:${pk[i].fx} 0 0" title="Take ${esc(pk[i].n)} off the plan">${pk[i].fx > 11 ? esc(pk[i].n) : ''}</button>`).join('')}<u style="flex:${total - t - sum(inUp)} 0 0;background:none"></u></div>
  <div class="dk"><p>${n ? `<b>${n} upgrade${n > 1 ? 's' : ''} on your plan</b> ${t} of ${total} advisories, ${st.tray.filter(i => major(pk[i])).length} major` : `<b>Your plan is empty</b> Add blocks from the map, or start with the ten that clear the most.`}</p><div class="acts">${n ? act('empty', '', 'Clear') : ''}${n < 10 && nx ? act('ten', '', n ? 'Fill up to ten' : 'Pick the best ten') : ''}${act('send', '', n ? `Create ${n} update${n > 1 ? 's' : ''}` : 'Create updates', 'btn p').replace('<button', n ? '<button' : '<button disabled')}</div></div>`;
};
/* ---- one at a time ---- */
const triQ = () => queue.filter(p => open(p) && !st.skip.includes(p.id));
const triage = () => {
  const q = triQ(), p = q[0], done = queue.length - q.length;
  if (!p) return `<section class="t"><div class="empty">${knight(150, 0, 'as')}<h2 class="mid">That was the last one</h2><p>${st.tray.length} on your plan, ${st.risk.length} accepted, ${st.skip.length} for later.</p><div class="acts">${st.skip.length ? act('unskip', '', 'Go through the skipped ones') : ''}${go('overview', '', 'Back to the board', 'btn p')}</div></div></section>`;
  return `<div class="tric"><div class="deck"><section class="t trc" data-id="${p.id}"><div class="trt"><span class="mu">${esc(p.r)}, ${esc(p.q)}</span><h2>${esc(p.n)}</h2><div class="trv">${esc(p.v)}<span class="mu">to</span>${esc(p.to)}</div></div>
    <div>${p.a.slice(0, 2).map(a => `<div class="adv"><b style="font-weight:600">${esc(a[1])}${a[1].length > 87 ? '...' : ''}</b><div style="display:flex;flex-wrap:wrap;gap:4px 18px;margin-top:6px">${sev(a[2])}<code>${a[0]}</code></div></div>`).join('')}</div></section><i></i><i></i></div>
  <aside class="t"><div class="ic"><span class="big num">${p.fx}</span><span>of ${p.c} cleared</span></div>${bar(p.s, p.c)}<ul class="facts"><li>${sevText(p.s)}</li><li>${effort(p)}</li><li>${p.g.includes('runtime') ? 'Ships to production' : 'Used in development only'}</li></ul>
  <div class="ia keys">${act('tri', 'a', 'Add to plan<kbd>A</kbd>', 'btn c w')}${act('tri', 'r', 'Accept the risk<kbd>R</kbd>', 'btn w')}${act('tri', 's', 'Later<kbd>S</kbd>', 'btn w')}</div></aside></div>
  <div class="trp"><div class="bar" style="height:10px"><u style="flex:${done};background:var(--s4)"></u><u style="flex:${q.length};background:var(--tile2)"></u></div><p class="mu">${done} decided, ${q.length} to go. ${q[1] ? `${esc(q[1].n)} is next.` : ''}</p></div>`;
};
const triGo = k => { const p = triQ()[0]; if (!p) return; const c = $('.trc'); const end = () => { (k === 'a' ? st.tray : k === 'r' ? st.risk : st.skip).push(p.id); $('#tri').innerHTML = triage(); }; if (c.classList.contains('by')) return; if (calm) return end(); c.classList.add('by', 'by' + k); setTimeout(end, 230); };

/* render */
const solo = root.classList.contains('solo'), calm = matchMedia('(prefers-reduced-motion:reduce)').matches;
const views = { login }, stage = $('#stage');
let ro, timer;
const size = () => solo && root.style.setProperty('--h', innerHeight + 'px'); size(); addEventListener('resize', size);
const draw = () => {
  root.dataset.look = st.look;
  stage.innerHTML = (views[st.view] || (() => shell(st.view)))();
  const sd = $('.side'), on = sd?.querySelector('[aria-current]'); if (sd && innerWidth <= 640) sd.scrollLeft = on && on.offsetLeft + on.offsetWidth > innerWidth ? on.offsetLeft - 70 : 0;
  if (st.view === 'overview') return boardStart();
  ro?.disconnect(); const m = $('.map', stage); if (m) { let w = 0; ro = new ResizeObserver(() => { if (m.clientWidth !== w) { w = m.clientWidth; drawMap(m); } }); ro.observe(m); drawMap(m); w = m.clientWidth; }
};
const nav = (v, a) => { st.view = v; if (a) st.arg = a; st.q = ''; st.n = 25; st.eco = ''; st.pf = 'All'; if (v !== 'overview') { st.focus = ''; st.sel = null; } if (v === 'project') st.tab = 'Fixes'; close(); draw(); try { history.replaceState(null, '', '#' + v); } catch { } scrollTo(0, 0); };
const toast = t => { $('.toast')?.remove(); stage.insertAdjacentHTML('beforeend', `<div class="toast" role="status">${esc(t)}</div>`); clearTimeout(timer); timer = setTimeout(() => $('.toast')?.remove(), 2600); };
let back;
const close = () => { $('.scrim')?.remove(); back?.isConnected && back.focus(); back = null; };
/* inside an auto-height frame the panel opens level with the click */
const offset = e => { const y = (e?.clientY || 0) + 0; return innerHeight > 1300 ? Math.max(0, y - 260) : Math.max(0, scrollY - stage.offsetTop); };
const drawer = (id, e) => {
  const p = find(id), done = plan(id); close(); back = e?.target.closest('button');
  stage.insertAdjacentHTML('beforeend', `<div class="scrim" data-close="1"><aside class="dr" role="dialog" aria-modal="true" aria-label="${esc(p.n)}" style="padding-top:${offset(e) + 24}px"><div style="display:flex;gap:14px;justify-content:space-between"><div><h2>${esc(p.n)}</h2><p class="mu">${esc(p.r)}, ${esc(p.q)}</p></div><button class="cx" data-close="1" aria-label="Close">×</button></div>
  <div class="mv"><div><span class="mu">Now</span><b>${esc(p.v)}</b></div><div>Move to<b>${esc(p.to || 'No fix yet')}</b></div></div>
  <p style="font-size:17px">${p.to ? `This upgrade clears <b>${p.fx} of ${p.c}</b> ${p.c > 1 ? 'advisories' : 'advisory'}.` : 'No fixed version has been published. You can record why this risk is acceptable for now.'}</p><div style="margin:14px 0">${bar(p.s, p.c)}<p class="mu" style="margin-top:6px">${sevText(p.s)}</p></div>
  <div class="acts" style="margin:18px 0 24px">${done ? go('updates', '', 'See it in Updates', 'btn p') : p.to ? st.tray.includes(id) ? act('drop', id, 'Take off the plan') : act('plan', id, 'Add to plan', 'btn c') : act('toast', 'Risk form is part of the real app', 'Accept the risk', 'btn p')}${go('project', esc(p.r), 'Open project')}</div>
  <h2 style="font-size:18px;letter-spacing:-.015em;margin-bottom:8px">${p.c > p.a.length ? `Worst ${p.a.length} of ${p.c}` : 'Advisories'}</h2>${p.a.map(a => `<div class="adv"><b style="font-weight:600">${esc(a[1])}${a[1].length > 87 ? '...' : ''}</b><div style="display:flex;flex-wrap:wrap;gap:4px 18px;margin-top:6px">${sev(a[2])}<code>${a[0]}</code></div></div>`).join('')}</aside></div>`);
  $('.dr .cx').focus({ preventScroll: true });
};
const palRows = q => [...NAV.filter(Boolean).filter(n => n[1]).map(n => [n[1], 'Page', `data-go="${n[0]}"`, icon(n[0])]), ...pr.map(r => [r.n, `${r.f} found`, `data-go="project" data-arg="${esc(r.n)}"`, icon('projects')]), ...pk.map(p => [p.n, `${p.r}, ${p.c}`, `data-pkg="${p.id}"`, icon('dependencies')])].filter(x => x[0].toLowerCase().includes(q.toLowerCase())).slice(0, 9).map((x, i) => `<button class="${i ? '' : 'on'}" ${x[2]}>${x[3]}${esc(x[0])}<span>${esc(x[1])}</span></button>`).join('') || '<p class="mu" style="padding:12px">Nothing by that name</p>';
const palette = e => { close(); back = e?.target?.closest?.('button'); stage.insertAdjacentHTML('beforeend', `<div class="scrim" data-close="1"><div class="pal" role="dialog" aria-label="Jump to" style="margin-top:${(innerHeight > 1300 ? 0 : Math.max(0, scrollY - stage.offsetTop)) + 80}px"><label class="fld" style="margin-bottom:6px"><input id="pl" placeholder="Page, repository or package" aria-label="Page, repository or package" autocomplete="off"></label><div id="pr">${palRows('')}</div></div></div>`); $('#pl').focus({ preventScroll: true }); };

const upd = () => st.view === 'overview' ? boardDraw() : draw();
const acts = {
  lens: v => { st.lens = v; document.querySelectorAll('.lens button').forEach(b => b.setAttribute('aria-pressed', b.dataset.id === v)); boardDraw(); }, focus: v => { if (st.view !== 'overview') nav('overview'); st.focus = v; st.sel = null; boardDraw(); },
  pick: v => { st.sel = +v; boardDraw(); }, add: v => { if (!st.tray.includes(+v)) st.tray.push(+v); st.sel = null; upd(); }, drop: v => { st.tray = st.tray.filter(i => i !== +v); upd(); }, empty: () => { st.tray = []; boardDraw(); },
  ten: () => { const step = () => { const p = next(st.focus); if (p && st.tray.length < 10 && st.view === 'overview') { st.tray.push(p.id); st.sel = null; boardDraw(); calm ? step() : setTimeout(step, 130); } }; step(); },
  send: () => { const n = st.tray.length; if (!n) return; st.plans = [...st.tray.map(id => ({ id, s: 'wait' })), ...st.plans.filter(p => !st.tray.includes(p.id))]; st.tray = []; nav('updates'); toast(`${n} update${n > 1 ? 's' : ''} created, nothing written yet`); },
  mode: v => { st.mode = v; draw(); }, tri: v => triGo(v), unskip: () => { st.skip = []; draw(); }, job: v => { st.job = +v; draw(); },
   look: v => { st.look = v; draw(); }, sev: v => { const n = +v; st.sev.has(n) ? st.sev.delete(n) : st.sev.add(n); upd(); }, eco: v => { st.eco = v; st.n = 25; draw(); }, more: () => { st.n += 25; $('#vl').innerHTML = vlist(); },
  clear: () => { st.q = ''; st.eco = ''; st.sev = new Set([4, 3, 2, 1, 0]); draw(); }, pf: v => { st.pf = v; draw(); }, tab: v => { st.tab = v; draw(); }, set: v => { st.set = v; draw(); }, scan: v => { st.scan = +v; draw(); },
  tg: (v, b) => { st.tg[v] = !b.dataset.on; draw(); toast('Saved'); }, feed: v => { st.feeds[v] = 1; draw(); toast('Sync queued'); }, retry: () => { st.job = 0; st.jobRetried = 1; draw(); toast('Sync queued again'); },
  plan: v => { if (!st.tray.includes(+v)) st.tray.push(+v); st.sel = null; close(); upd(); toast(`${find(+v).n} is on your plan`); }, approve: v => { plan(+v).s = 'ok'; draw(); toast('Approved. The pull request is on its way.'); }, reject: v => { plan(+v).s = 'no'; draw(); toast('Rejected'); },
  toast: v => toast(v), how: () => $('#how')?.scrollIntoView({ behavior: 'smooth' }), pal: (v, b, e) => palette(e)
};
document.addEventListener('click', e => {
  const b = e.target.closest('[data-pkg],[data-go],[data-act],button[data-close]');
  if (b) { if (b.dataset.pkg) drawer(+b.dataset.pkg, e); else if (b.dataset.go) nav(b.dataset.go, b.dataset.arg); else if (b.dataset.act) acts[b.dataset.act](b.dataset.id, b, e); else close(); }
  else if (e.target.matches('.scrim')) close();
});
document.addEventListener('input', e => { const v = e.target.value; ({ vq: () => { st.q = v; st.n = 25; $('#vl').innerHTML = vlist(); }, dq: () => { st.q = v; $('#dl').innerHTML = dlist(); }, pq: () => { st.q = v; draw(); const i = $('#pq'); i.focus(); i.setSelectionRange(v.length, v.length); }, pl: () => { $('#pr').innerHTML = palRows(v); } })[e.target.id]?.(); });
document.addEventListener('submit', e => e.preventDefault());
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); $('.pal') ? close() : palette(e); }
  else if (e.key === 'Escape') close(); else if (e.key === 'Enter' && e.target.id === 'pl') { e.preventDefault(); $('#pr button')?.click(); }
  else if (e.key === 'Tab' && $('.scrim')) { const f = [...$('.scrim').querySelectorAll('button,input')], a = document.activeElement; if (e.shiftKey ? a === f[0] : a === f.at(-1)) { e.preventDefault(); (e.shiftKey ? f.at(-1) : f[0]).focus(); } }
});
document.addEventListener('keydown', e => {
  if (e.ctrlKey || e.metaKey || e.altKey || /INPUT/.test(e.target.tagName) || $('.scrim')) return;
  if (st.view === 'vulnerabilities' && st.mode === 'one' && /^[ars]$/i.test(e.key)) triGo(e.key.toLowerCase());
  const a = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
  if (a && e.target.matches('#bm .cell')) { e.preventDefault(); const o = e.target.getBoundingClientRect(), cx = r => [r.x + r.width / 2, r.y + r.height / 2], c = cx(o); let b, m = 1e9; cells.forEach(k => { if (k === e.target || k.matches('.out')) return; const q = cx(k.getBoundingClientRect()), d = (q[0] - c[0]) * a[0] + (q[1] - c[1]) * a[1], s = Math.abs((q[0] - c[0]) * a[1]) + Math.abs((q[1] - c[1]) * a[0]); if (d > 3 && d + s * 2 < m) { m = d + s * 2; b = k; } }); if (b) { acts.pick(b.dataset.id); b.focus(); } }
  if (e.key === 'Escape' && st.view === 'overview' && st.focus) acts.focus('');
});
let rh = innerHeight; addEventListener('resize', () => { if (solo && st.view === 'overview' && innerWidth > 1040 && innerHeight !== rh) { rh = innerHeight; boardDraw(); } });
const h = location.hash.slice(1); if (views[h] || P[h]) st.view = h;
addEventListener('hashchange', () => { const v = location.hash.slice(1); if (views[v] || P[v]) nav(v); });
draw();
}
