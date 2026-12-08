<script>
  import { onMount } from 'svelte';
  import { session, prefs, toast, ask } from '../lib/store.svelte.js';
  import { api } from '../lib/api.js';
  import { fullDate } from '../lib/time.js';
  import { PLATFORMS, platformLabel } from '../lib/platforms.js';
  import Icon from './Icon.svelte';
  import Toggle from './Toggle.svelte';

  let interval = $state(60);
  let regs = $state(true);
  let tokens = $state([]);
  let users = $state([]);
  let loading = $state(true);
  let loadError = $state('');
  let polling = $state(false);
  let regsBusy = $state(false);
  let pollRuns = $state([]);
  let pollCurrent = $state(null);

  let nu = $state(''), np = $state(''), na = $state(false);
  let tp = $state('github'), tl = $state(''), ti = $state(''), tt = $state('');

  const needsInstance = $derived(tp === 'gitea' || tp === 'forgejo');
  const showsInstance = $derived(tp === 'gitlab' || needsInstance);
  const tokenHints = { github: 'ghp_…', gitlab: 'glpat-…', codeberg: 'Codeberg access token', gitea: 'Gitea access token', forgejo: 'Forgejo access token' };

  async function load() {
    try {
      loadError = '';
      const c = await api.get('/api/admin/config');
      interval = c.polling_interval; regs = c.registrations_enabled; tokens = c.tokens;
      users = await api.get('/api/admin/users');
    } catch (e) { loadError = e.message; toast(e.message, 'error'); }
    finally { loading = false; }
  }
  async function loadPollStatus() {
    try {
      const data = await api.get('/api/admin/poll-status');
      pollRuns = data.runs || [];
      pollCurrent = data.current;
    } catch { /* polling status is supplementary */ }
  }
  onMount(() => {
    load();
    loadPollStatus();
    const timer = setInterval(loadPollStatus, 5000);
    return () => clearInterval(timer);
  });

  async function saveInterval(e) {
    e.preventDefault();
    const n = parseInt(interval);
    if (isNaN(n) || n < 1) return toast('Polling interval must be at least 1 minute.', 'error');
    try { await api.post('/api/admin/config', { polling_interval: n }); toast('Polling interval saved.', 'success'); }
    catch (e) { toast(e.message, 'error'); }
  }
  async function pollNow() {
    polling = true;
    try { const d = await api.post('/api/admin/poll-now'); toast(d.message, 'success'); await loadPollStatus(); }
    catch (e) { toast(e.message, 'error'); }
    finally { polling = false; }
  }
  async function saveRegs(v) {
    regsBusy = true;
    try { await api.post('/api/admin/config', { registrations_enabled: v }); toast(v ? 'Registration is open.' : 'Registration is closed.', 'success'); }
    catch (e) { regs = !v; toast(e.message, 'error'); }
    finally { regsBusy = false; }
  }

  async function createUser(e) {
    e.preventDefault();
    try {
      await api.post('/api/admin/users', { username: nu.trim(), password: np, is_admin: na });
      toast('User created.', 'success'); nu = np = ''; na = false; await load();
    } catch (err) { toast(err.message, 'error'); }
  }
  async function setAdmin(u, v) {
    if (!(await ask({ title: v ? `Make ${u.username} an admin?` : `Remove admin from ${u.username}?`, confirmLabel: v ? 'Make admin' : 'Remove admin' }))) return;
    try { await api.put(`/api/admin/users/${u.id}`, { is_admin: v }); toast('User updated.', 'success'); await load(); }
    catch (e) { toast(e.message, 'error'); }
  }
  async function resetPassword(u) {
    const p = await ask({ title: `New password for ${u.username}`, confirmLabel: 'Change password', input: { type: 'password', placeholder: 'New password' } });
    if (!p) return;
    try { await api.put(`/api/admin/users/${u.id}`, { password: p }); toast('Password changed.', 'success'); }
    catch (e) { toast(e.message, 'error'); }
  }
  async function removeUser(u) {
    if (!(await ask({ title: `Delete ${u.username}?`, message: 'Their repositories and notification endpoints are deleted too. This cannot be undone.', confirmLabel: 'Delete user', danger: true }))) return;
    try { await api.del(`/api/admin/users/${u.id}`); toast('User deleted.', 'success'); await load(); }
    catch (e) { toast(e.message, 'error'); }
  }

  async function addToken(e) {
    e.preventDefault();
    if (needsInstance && !ti.trim()) return toast('Enter the instance URL for this token.', 'error');
    const payload = { token: tt.trim(), platform: tp, label: tl.trim() };
    if (showsInstance && ti.trim()) payload.instance_url = ti.trim();
    try {
      await api.post('/api/admin/tokens', payload);
      toast('Token added.', 'success'); tt = tl = ti = ''; await load();
    } catch (err) { toast(err.message, 'error'); }
  }
  async function removeToken(t) {
    if (!(await ask({ title: 'Delete this token?', message: `${platformLabel(t.platform)} requests for ${t.instance_url || 'the public instance'} will fall back to unauthenticated limits if no other token is set.`, confirmLabel: 'Delete token', danger: true }))) return;
    try { await api.del('/api/admin/tokens', { id: t.id }); toast('Token deleted.', 'success'); await load(); }
    catch (e) { toast(e.message, 'error'); }
  }
</script>

<section>
  <h1 class="title">Admin</h1>
  <p class="lede">Instance-wide settings. Only administrators see this page.</p>
  {#if loadError}<div class="loaderr" role="alert"><Icon name="alert" size={15} /> {loadError} <button class="btn sm" onclick={load}>Retry</button></div>{/if}

  <div class="stack">
    <div class="panel block">
      <div class="head"><h2>Polling</h2><p class="hint">How often Hubrise checks every repository for new releases.</p></div>
      <form class="inline" onsubmit={saveInterval}>
        <div class="field grow"><label for="iv">Interval in minutes</label><input id="iv" class="input" type="number" min="1" step="1" bind:value={interval} /></div>
        <button class="btn primary">Save</button>
        <button type="button" class="btn" onclick={pollNow} disabled={polling || !!pollCurrent}><Icon name="refresh" size={15} />{polling || pollCurrent ? 'Checking…' : 'Check now'}</button>
      </form>
      {#if pollCurrent}
        <p class="pollstate">A check is running now.</p>
      {:else if pollRuns.length}
        {@const run = pollRuns[0]}
        <div class="pollstate">
          <span class="tag">{run.status}</span>
          <span>{run.repos_checked} checked{run.releases_found ? ` · ${run.releases_found} new` : ''}{run.notifications_queued ? ` · ${run.notifications_queued} queued` : ''}</span>
          <span class="muted">{fullDate(run.finished_at || run.started_at, prefs.hour24)}</span>
          {#if run.error}<span class="pollerror" title={run.error}>{run.error}</span>{/if}
        </div>
      {/if}
    </div>

    <div class="panel block">
      <div class="head row">
        <div><h2>Open registration</h2><p class="hint">When off, only administrators can create accounts.</p></div>
        <Toggle bind:checked={regs} onchange={saveRegs} disabled={regsBusy} label="Allow new registrations" />
      </div>
    </div>

    <div class="panel block">
      <div class="head"><h2>Users</h2><p class="hint">{users.length} {users.length === 1 ? 'account' : 'accounts'} on this instance.</p></div>
      <form class="uform" onsubmit={createUser}>
        <div class="field"><label for="nu">Username</label><input id="nu" class="input" bind:value={nu} autocomplete="off" required /></div>
        <div class="field"><label for="np">Password</label><input id="np" class="input" type="password" bind:value={np} autocomplete="new-password" minlength="8" required /></div>
        <div class="chk"><Toggle bind:checked={na} label="Administrator" /><span>Administrator</span></div>
        <button class="btn primary"><Icon name="plus" size={16} />Create user</button>
      </form>
      <ul class="list">
        {#each users as u (u.id)}
          <li>
            <div class="info">
              <div class="nm"><strong>{u.username}</strong>{#if u.is_admin}<span class="tag solid">Admin</span>{/if}{#if u.username === session.user?.username}<span class="tag">You</span>{/if}</div>
              <div class="det">{u.repo_count} repositories · {u.endpoint_count} endpoints · joined {fullDate(u.created_at, prefs.hour24)}</div>
            </div>
            <div class="acts">
              <button class="btn sm" onclick={() => setAdmin(u, !u.is_admin)}>{u.is_admin ? 'Remove admin' : 'Make admin'}</button>
              <button class="btn sm" onclick={() => resetPassword(u)}><Icon name="key" size={14} />Password</button>
              <button class="btn sm danger" onclick={() => removeUser(u)}>Delete</button>
            </div>
          </li>
        {/each}
      </ul>
    </div>

    <div class="panel block">
      <div class="head"><h2>Access tokens</h2><p class="hint">Tokens raise API rate limits and unlock private repositories. Hubrise rotates through them when one runs low, and only sends a token to the instance it was added for.</p></div>
      <form class="tform" onsubmit={addToken}>
        <div class="field"><label for="tp">Platform</label>
          <select id="tp" class="select" bind:value={tp} onchange={() => (ti = '')}>{#each PLATFORMS as p}<option value={p.id}>{p.label}</option>{/each}</select></div>
        <div class="field"><label for="tl">Label <span class="muted">(optional)</span></label><input id="tl" class="input" bind:value={tl} placeholder="CI token" /></div>
        {#if showsInstance}
          <div class="field wide"><label for="ti">Instance {#if needsInstance}<span class="muted">(required)</span>{:else}<span class="muted">(optional, defaults to gitlab.com)</span>{/if}</label><input id="ti" class="input mono" bind:value={ti} placeholder="git.example.com" autocapitalize="none" spellcheck="false" required={needsInstance} /></div>
        {/if}
        <div class="field wide"><label for="tt">Token</label><input id="tt" class="input mono" type="password" bind:value={tt} placeholder={tokenHints[tp]} autocomplete="off" required /></div>
        <div class="wide"><button class="btn primary"><Icon name="plus" size={16} />Add token</button></div>
      </form>
      {#if tokens.length}
        <ul class="list">
          {#each tokens as t (t.id)}
            <li>
              <div class="info">
                <div class="nm"><span class="mono">{t.token}</span><span class="tag">{platformLabel(t.platform)}</span></div>
                <div class="det">{t.label || 'Unlabelled'}{t.instance_url ? ` · ${t.instance_url}` : ''} · {t.rate_limit_remaining} requests left</div>
              </div>
              <button class="btn sm icon ghost" aria-label="Delete token" title="Delete" onclick={() => removeToken(t)}><Icon name="trash" size={15} /></button>
            </li>
          {/each}
        </ul>
      {:else if !loading}
        <p class="hint none">No tokens yet. Public repositories work without one, within lower rate limits.</p>
      {/if}
    </div>
  </div>
</section>

<style>
  section { max-width: 960px; }
  .title { font-size: 26px; font-weight: 600; letter-spacing: -.03em; line-height: 1.15; }
  .lede { color: var(--text-2); margin: 6px 0 24px; }
  .stack { display: grid; gap: 16px; }
  .block { padding: 20px; display: grid; gap: 16px; }
  .head h2 { font-size: 15px; font-weight: 600; }
  .head .hint { margin-top: 2px; }
  .head.row { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
  .inline { display: flex; gap: 8px; align-items: end; flex-wrap: wrap; }
  .pollstate { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; color: var(--text-2); font-size: 12.5px; }
  .pollerror { color: var(--text); border-bottom: 1px dashed var(--text-3); max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .loaderr { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border: 1.5px dashed var(--text); border-radius: var(--radius-sm); font-size: 13px; margin-bottom: 16px; }
  .grow { flex: 1; min-width: 160px; max-width: 240px; }
  .uform { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; align-items: end; }
  .uform .chk { display: flex; align-items: center; gap: 10px; font-size: 14px; height: 38px; }
  .tform { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .tform .wide { grid-column: 1 / -1; }
  .list { margin: 0; padding: 0; border-top: 1px solid var(--line); }
  li { list-style: none; display: flex; align-items: center; justify-content: space-between; gap: 14px; padding: 12px 2px; border-bottom: 1px solid var(--line); }
  li:last-child { border-bottom: 0; padding-bottom: 0; }
  .info { min-width: 0; }
  .nm { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .det { color: var(--text-3); font-size: 13px; margin-top: 2px; }
  .acts { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .none { padding-top: 4px; }
  @media (max-width: 760px) {
    .uform, .tform { grid-template-columns: 1fr; }
    li { flex-direction: column; align-items: stretch; }
    .acts { justify-content: flex-start; }
    .grow { max-width: none; }
  }
</style>
