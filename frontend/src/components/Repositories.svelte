<script>
  import { onMount } from 'svelte';
  import { toast, ask } from '../lib/store.svelte.js';
  import { api } from '../lib/api.js';
  import { PLATFORMS, platformLabel, repoName } from '../lib/platforms.js';
  import Icon from './Icon.svelte';
  import RepoRow from './RepoRow.svelte';
  import RoutingDialog from './RoutingDialog.svelte';

  let repos = $state([]);
  let loading = $state(true);
  let error = $state('');
  let routingRepo = $state(null);

  // add form
  let url = $state('');
  let platform = $state('auto');
  let adding = $state(false);
  const placeholder = $derived(PLATFORMS.find((p) => p.id === platform)?.placeholder ?? 'Paste a repository URL');

  // list controls
  let q = $state('');
  let sortBy = $state('added');
  let asc = $state(false);
  let only = $state('all');

  async function load(silent = false) {
    try {
      error = '';
      repos = await api.get('/api/repositories');
    } catch (e) {
      error = e.message;
      if (!silent) toast(e.message, 'error');
    } finally {
      loading = false;
    }
  }
  onMount(() => {
    load();
    const timer = setInterval(() => load(true), 60000);
    return () => clearInterval(timer);
  });

  async function add(e) {
    e.preventDefault();
    if (!url.trim()) return;
    adding = true;
    try {
      await api.post('/api/repositories', { repo_url: url.trim(), platform: platform === 'auto' ? undefined : platform });
      toast('Repository added.', 'success');
      url = '';
      await load();
    } catch (err) { toast(err.message, 'error'); }
    finally { adding = false; }
  }

  async function remove(r) {
    const ok = await ask({ title: `Remove ${repoName(r)}?`, message: 'Hubrise will stop tracking its releases and notifications for it will stop.', confirmLabel: 'Remove', danger: true });
    if (!ok) return;
    try { await api.del(`/api/repositories/${r.id}`); repos = repos.filter((x) => x.id !== r.id); toast('Repository removed.', 'success'); }
    catch (e) { toast(e.message, 'error'); }
  }

  const present = $derived(PLATFORMS.filter((p) => repos.some((r) => r.platform === p.id)));
  const time = (v) => (v ? new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(v) ? v : v + 'Z').getTime() : 0);

  const shown = $derived.by(() => {
    const s = q.trim().toLowerCase();
    const list = repos.filter((r) =>
      (only === 'all' || r.platform === only) &&
      (!s || repoName(r).toLowerCase().includes(s) || r.latest_release?.toLowerCase().includes(s)));
    const cmp = {
      name: (a, b) => repoName(a).toLowerCase().localeCompare(repoName(b).toLowerCase()),
      release: (a, b) => (a.latest_release && b.latest_release ? a.latest_release.localeCompare(b.latest_release, undefined, { numeric: true }) : a.latest_release ? 1 : b.latest_release ? -1 : 0),
      checked: (a, b) => time(a.last_checked) - time(b.last_checked),
      added: (a, b) => time(a.added_at) - time(b.added_at)
    }[sortBy];
    list.sort((a, b) => (asc ? cmp(a, b) : cmp(b, a)));
    return list;
  });

  function patch(id, v) { const r = repos.find((x) => x.id === id); if (r) r.notify_pre_releases = v; }
  function patchRouting(id, mode, ids) {
    const r = repos.find((x) => x.id === id);
    if (r) { r.notify_mode = mode; r.routing_count = mode === 'selected' ? ids.length : null; }
  }
</script>

<section>
  <h1 class="title">Repositories</h1>
  <p class="lede">
    {#if loading}Loading…{:else if repos.length}Tracking {repos.length} {repos.length === 1 ? 'repository' : 'repositories'}.{:else}Add a repository and Hubrise will tell you when it ships a release.{/if}
  </p>

  <form class="add" onsubmit={add}>
    <select class="select plat" bind:value={platform} aria-label="Platform">
      <option value="auto">Auto-detect</option>
      {#each PLATFORMS as p}<option value={p.id}>{p.label}</option>{/each}
    </select>
    <input class="input url mono" bind:value={url} {placeholder} aria-label="Repository URL" autocapitalize="none" spellcheck="false" />
    <button class="btn primary" disabled={adding || !url.trim()}><Icon name="plus" size={16} />{adding ? 'Adding…' : 'Add'}</button>
  </form>
  <p class="hint addhint">Codeberg works from its URL. For self-hosted Gitea or Forgejo, choose the platform and paste the full URL of your instance.</p>

  {#if repos.length > 1 || q}
    <div class="bar">
      <div class="search">
        <Icon name="search" size={16} />
        <input class="input" bind:value={q} placeholder="Filter repositories" aria-label="Filter repositories" />
      </div>
      <select class="select sort" bind:value={sortBy} aria-label="Sort by">
        <option value="added">Date added</option>
        <option value="name">Name</option>
        <option value="release">Version</option>
        <option value="checked">Last checked</option>
      </select>
      <button class="btn icon" onclick={() => (asc = !asc)} aria-label={asc ? 'Ascending' : 'Descending'} title={asc ? 'Ascending' : 'Descending'}>
        <Icon name={asc ? 'arrowUp' : 'arrowDown'} size={16} />
      </button>
    </div>
    {#if present.length > 1 || only !== 'all'}
      <div class="chips" role="group" aria-label="Filter by platform">
        <button class="chip" class:on={only === 'all'} onclick={() => (only = 'all')}>All</button>
        {#each present as p}<button class="chip" class:on={only === p.id} onclick={() => (only = p.id)}>{p.label}</button>{/each}
      </div>
    {/if}
  {/if}

  {#if loading}
    <ul class="list" aria-hidden="true">{#each [0,1,2] as i}<li class="sk"><span></span><i></i></li>{/each}</ul>
  {:else if error && repos.length}
    <div class="inlineerr" role="alert"><Icon name="alert" size={15} /> {error} <button class="btn sm" onclick={() => load()}>Retry</button></div>
  {/if}
  {#if !loading}
  {#if error && !repos.length}
    <div class="empty">
      <div class="ico"><Icon name="alert" size={22} /></div>
      <h2>Could not load repositories</h2>
      <p>{error}</p>
      <button class="btn sm" onclick={() => load()}>Retry</button>
    </div>
  {:else if !repos.length}
    <div class="empty">
      <div class="ico"><Icon name="git" size={22} /></div>
      <h2>Nothing tracked yet</h2>
      <p>Paste a repository URL above. Hubrise checks for new releases on a schedule and sends them to your notification endpoints.</p>
    </div>
  {:else if !shown.length}
    <div class="empty small"><p>No repositories match {q ? `“${q}”` : `the ${only} filter`}.</p><button class="btn sm" onclick={() => { q = ''; only = 'all'; }}>Clear filters</button></div>
  {:else}
    <div class="colhead repo-cols" aria-hidden="true">
      <span>Repository</span><span>Latest version</span><span>Checked</span><span></span>
    </div>
    <ul class="list">
      {#each shown as r (r.id)}<RepoRow repo={r} ondelete={remove} onchange={patch} onroute={(repo) => (routingRepo = repo)} />{/each}
    </ul>
  {/if}
  {/if}

  {#if routingRepo}
    <RoutingDialog
      repo={routingRepo}
      onclose={() => (routingRepo = null)}
      onsaved={(mode, ids) => patchRouting(routingRepo.id, mode, ids)}
    />
  {/if}
</section>

<style>
  .title { font-size: 26px; font-weight: 600; letter-spacing: -.03em; line-height: 1.15; }
  .lede { color: var(--text-2); margin: 6px 0 24px; }
  .add { display: flex; gap: 8px; padding: 6px; border: 1px solid var(--line-strong); border-radius: 10px; background: var(--surface); transition: border-color .12s, box-shadow .12s; }
  .add:focus-within { border-color: var(--text); box-shadow: 0 0 0 3px color-mix(in srgb, var(--text) 10%, transparent); }
  .add .input, .add .select { border-color: transparent; background-color: transparent; box-shadow: none; }
  .add .select { width: 140px; flex-shrink: 0; border-right: 1px solid var(--line); border-radius: 0; }
  .add .input:hover, .add .select:hover { border-color: transparent; }
  .add .input:focus, .add .select:focus { border-color: transparent; box-shadow: none; }
  .url { flex: 1; min-width: 0; font-size: 13.5px; }
  .addhint { margin: 8px 4px 28px; }

  .bar { display: flex; gap: 8px; margin-bottom: 12px; }
  .search { position: relative; flex: 1; min-width: 0; }
  .search :global(svg) { position: absolute; left: 12px; top: 11px; color: var(--text-3); pointer-events: none; }
  .search .input { padding-left: 36px; }
  .sort { width: 150px; flex-shrink: 0; }
  .chips { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px; }
  .inlineerr { display: flex; align-items: center; gap: 8px; padding: 9px 11px; margin: 8px 0; border: 1.5px dashed var(--text); border-radius: var(--radius-sm); font-size: 13px; }
  .chip { height: 28px; padding: 0 12px; border: 1px solid var(--line-strong); border-radius: 999px; background: none; color: var(--text-2); font-size: 13px; font-weight: 500; cursor: pointer; }
  .chip:hover { background: var(--hover); }
  .chip.on { background: var(--ink); color: var(--on-ink); border-color: var(--ink); }

  .colhead { padding: 10px 4px; margin-top: 8px; font-size: 12.5px; font-weight: 500; color: var(--text-3); border-bottom: 1px solid var(--line-strong); }
  .list { margin: 0; padding: 0; }
  .sk { list-style: none; display: grid; grid-template-columns: 110px 1fr; gap: 18px; padding: 22px 4px; border-bottom: 1px solid var(--line); }
  .sk span, .sk i { display: block; height: 22px; border-radius: 5px; background: var(--sunken); animation: pulse 1.4s ease-in-out infinite; }
  .sk i { width: 55%; }
  @keyframes pulse { 50% { opacity: .5; } }

  .empty { margin-top: 12px; padding: 56px 24px; text-align: center; border: 1px dashed var(--line-strong); border-radius: 12px; display: grid; justify-items: center; gap: 8px; }
  .empty .ico { width: 44px; height: 44px; border-radius: 10px; display: grid; place-items: center; border: 1px solid var(--line-strong); color: var(--text-2); margin-bottom: 6px; }
  .empty h2 { font-size: 17px; font-weight: 600; }
  .empty p { color: var(--text-2); max-width: 44ch; font-size: 14px; }
  .empty.small { padding: 32px 24px; }

  @media (max-width: 1100px) { .colhead { display: none; } }
  @media (max-width: 760px) {
    .add { flex-wrap: wrap; }
    .add .select { width: 100%; border-right: 0; border-bottom: 1px solid var(--line); }
    .url { flex-basis: 100%; }
    .add .btn { width: 100%; }
    .sort { width: 120px; }
  }
</style>
