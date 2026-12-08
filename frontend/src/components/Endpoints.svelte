<script>
  import { onMount } from 'svelte';
  import { session, toast, ask } from '../lib/store.svelte.js';
  import { prefs } from '../lib/store.svelte.js';
  import { api } from '../lib/api.js';
  import { fullDate } from '../lib/time.js';
  import Icon from './Icon.svelte';

  let endpoints = $state([]);
  let deliveries = $state([]);
  let deliveryTotal = $state(0);
  let deliveryCounts = $state({});
  let loading = $state(true);
  let loadError = $state('');
  let deliveryLoading = $state(true);
  let kind = $state('custom');          // custom | telegram
  let name = $state('');
  let url = $state('');
  let chatId = $state('');
  let saving = $state(false);
  let testing = $state(null);

  const tg = $derived(session.user?.telegram_bot_configured);
  const botName = $derived(session.user?.telegram_bot_username || 'hubrise_bot');

  async function load() {
    try { loadError = ''; endpoints = await api.get('/api/apprise-endpoints'); }
    catch (e) { loadError = e.message; toast(e.message, 'error'); }
    finally { loading = false; }
  }
  async function loadDeliveries() {
    try {
      const data = await api.get('/api/notifications/deliveries?limit=25');
      deliveries = data.deliveries;
      deliveryTotal = data.total;
      deliveryCounts = data.counts || {};
    } catch { /* the page still works without the outbox view */ }
    finally { deliveryLoading = false; }
  }
  onMount(() => {
    load();
    loadDeliveries();
    const timer = setInterval(loadDeliveries, 15000);
    const endpointsTimer = setInterval(load, 60000);
    return () => { clearInterval(timer); clearInterval(endpointsTimer); };
  });

  const describe = (e) => e.endpoint.startsWith('telegram-shared://')
    ? { kind: 'Telegram', detail: `Chat ID ${e.endpoint.split('telegram-shared://')[1]}` }
    : { kind: e.endpoint.split('://')[0] || 'Custom', detail: e.endpoint };

  async function add(e) {
    e.preventDefault();
    let endpoint, label = name.trim();
    if (kind === 'telegram') {
      if (!chatId.trim()) return toast('Enter your Telegram chat ID.', 'error');
      endpoint = 'telegram-shared://' + chatId.trim();
      label ||= `Telegram (${chatId.trim()})`;
    } else {
      if (!url.trim()) return toast('Enter an Apprise URL.', 'error');
      endpoint = url.trim();
    }
    saving = true;
    try {
      await api.post('/api/apprise-endpoints', { name: label, endpoint });
      toast('Endpoint added.', 'success');
      name = url = chatId = '';
      await load();
    } catch (err) { toast(err.message, 'error'); }
    finally { saving = false; }
  }

  async function test(ep) {
    testing = ep.id;
    try { const d = await api.post(`/api/apprise-endpoints/${ep.id}/test`); toast(d.message, 'success'); }
    catch (e) { toast(e.message, 'error'); }
    finally { testing = null; }
  }

  async function remove(ep) {
    if (!(await ask({ title: `Remove “${ep.name}”?`, message: 'You will stop receiving release notifications here.', confirmLabel: 'Remove', danger: true }))) return;
    try { await api.del(`/api/apprise-endpoints/${ep.id}`); endpoints = endpoints.filter((x) => x.id !== ep.id); toast('Endpoint removed.', 'success'); }
    catch (e) { toast(e.message, 'error'); }
  }

  async function retry(d) {
    try {
      await api.post(`/api/notifications/deliveries/${d.id}/retry`);
      toast('Delivery queued for retry.', 'success');
      await loadDeliveries();
    } catch (e) { toast(e.message, 'error'); }
  }

  const statusLabel = (s) => ({ sent: 'Delivered', pending: 'Queued', failed: 'Failed' }[s] || s);
</script>

<section>
  <h1 class="title">Notifications</h1>
  <p class="lede">Where Hubrise sends a message when a tracked repository ships a new release.</p>

  <form class="panel form" onsubmit={add}>
    <h2>Add an endpoint</h2>
    {#if tg}
      <div class="seg" role="radiogroup" aria-label="Endpoint type">
        <button type="button" role="radio" aria-checked={kind === 'custom'} class:on={kind === 'custom'} onclick={() => (kind = 'custom')}>Custom URL</button>
        <button type="button" role="radio" aria-checked={kind === 'telegram'} class:on={kind === 'telegram'} onclick={() => (kind = 'telegram')}>Hubrise Telegram bot</button>
      </div>
    {/if}

    <div class="field">
      <label for="en">Name <span class="muted">(optional)</span></label>
      <input id="en" class="input" bind:value={name} placeholder="Team Discord" />
    </div>

    {#if kind === 'custom' || !tg}
      <div class="field">
        <label for="eu">Apprise URL</label>
        <input id="eu" class="input mono" bind:value={url} placeholder="discord://webhook_id/webhook_token" autocapitalize="none" spellcheck="false" />
        <span class="hint">Works with any <a href="https://github.com/caronc/apprise/wiki" target="_blank" rel="noopener">Apprise service</a>: discord://, slack://, mailto://, tgram://, and more.</span>
      </div>
    {:else}
      <div class="field">
        <label for="ec">Telegram chat ID</label>
        <input id="ec" class="input mono" bind:value={chatId} placeholder="123456789" inputmode="numeric" />
        <span class="hint">Send /start to <a href={`https://t.me/${botName}`} target="_blank" rel="noopener">@{botName}</a> first. Don’t know your ID? Ask <a href="https://t.me/userinfobot" target="_blank" rel="noopener">@userinfobot</a>.</span>
      </div>
    {/if}
    <div><button class="btn primary" disabled={saving}><Icon name="plus" size={16} />{saving ? 'Adding…' : 'Add endpoint'}</button></div>
  </form>

  <h2 class="sec">Your endpoints</h2>
  {#if loading}
    <ul class="list" aria-hidden="true"><li class="sk"><i></i></li><li class="sk"><i></i></li></ul>
  {:else if loadError && !endpoints.length}
    <div class="empty"><div class="ico"><Icon name="alert" size={22} /></div><h3>Could not load endpoints</h3><p>{loadError}</p><button class="btn sm" onclick={load}>Retry</button></div>
  {:else if !endpoints.length}
    <div class="empty"><div class="ico"><Icon name="bell" size={22} /></div><h3>No endpoints yet</h3><p>Add one above, then use Test to confirm messages arrive.</p></div>
  {:else}
    <ul class="list">
      {#each endpoints as ep (ep.id)}
        {@const d = describe(ep)}
        <li>
          <div class="info">
            <div class="nm"><strong>{ep.name}</strong><span class="tag">{d.kind}</span></div>
            <div class="det mono">{d.detail}</div>
          </div>
          <div class="acts">
            <button class="btn sm" onclick={() => test(ep)} disabled={testing === ep.id}><Icon name="send" size={14} />{testing === ep.id ? 'Sending…' : 'Test'}</button>
            <button class="btn sm icon ghost" aria-label="Remove {ep.name}" title="Remove" onclick={() => remove(ep)}><Icon name="trash" size={15} /></button>
          </div>
        </li>
      {/each}
    </ul>
  {/if}

  <div class="secrow">
    <h2 class="sec">Recent deliveries</h2>
    {#if deliveryTotal}<span class="muted small">{deliveryCounts.sent || 0} delivered · {deliveryCounts.pending || 0} queued · {deliveryCounts.failed || 0} failed</span>{/if}
  </div>
  {#if deliveryLoading}
    <p class="muted small">Loading deliveries…</p>
  {:else if !deliveries.length}
    <div class="empty small"><p>Nothing has been delivered yet. New releases will appear here with retry status.</p></div>
  {:else}
    <ul class="dlist">
      {#each deliveries as d (d.id)}
        <li>
          <div class="dinfo">
            <div class="dtop"><strong>{d.repo_name}</strong>{#if d.release_tag}<span class="tag">{d.release_tag}</span>{/if}<span class="dstatus {d.status}">{statusLabel(d.status)}</span></div>
            <div class="det">{d.endpoint_name || 'Deleted endpoint'}{#if d.attempts} · {d.attempts} attempt{d.attempts === 1 ? '' : 's'}{/if} · {fullDate(d.sent_at || d.created_at, prefs.hour24)}</div>
            {#if d.last_error}<div class="derr" title={d.last_error}>{d.last_error}</div>{/if}
          </div>
          {#if d.status === 'failed'}
            <button class="btn sm" onclick={() => retry(d)}>Retry</button>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
</section>

<style>
  section { max-width: 900px; }
  .title { font-size: 26px; font-weight: 600; letter-spacing: -.03em; line-height: 1.15; }
  .lede { color: var(--text-2); margin: 6px 0 24px; }
  .form { padding: 20px; display: grid; gap: 16px; max-width: 560px; }
  .form h2 { font-size: 15px; font-weight: 600; }
  .seg { display: inline-flex; justify-self: start; padding: 3px; border-radius: var(--radius); background: var(--sunken); border: 1px solid var(--line); }
  .seg button { height: 28px; padding: 0 12px; border: 0; border-radius: 5px; background: none; color: var(--text-2); font-size: 13px; font-weight: 500; cursor: pointer; }
  .seg button.on { background: var(--surface); color: var(--text); box-shadow: 0 0 0 1px var(--line-strong); }
  .sec { font-size: 15px; font-weight: 600; margin: 36px 0 10px; }
  .secrow { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .secrow .sec { margin-bottom: 8px; }
  .small { font-size: 12.5px; }
  .dlist { margin: 0; padding: 0; border-top: 1px solid var(--line); }
  .dlist li { align-items: flex-start; }
  .dinfo { min-width: 0; flex: 1; }
  .dtop { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
  .dtop strong { font-size: 13.5px; overflow-wrap: anywhere; }
  .dstatus { font-size: 11px; font-weight: 600; letter-spacing: .02em; text-transform: uppercase; border: 1px solid var(--line-strong); border-radius: 999px; padding: 1px 7px; color: var(--text-2); }
  .dstatus.sent { border-color: var(--text); color: var(--text); }
  .dstatus.failed { border-style: dashed; }
  .derr { color: var(--text-3); font-size: 12px; margin-top: 4px; overflow-wrap: anywhere; display: -webkit-box; -webkit-line-clamp: 2; line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .list { margin: 0; padding: 0; border-top: 1px solid var(--line); }
  li { list-style: none; display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 14px 4px; border-bottom: 1px solid var(--line); }
  .info { min-width: 0; }
  .nm { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .det { color: var(--text-3); font-size: 12.5px; margin-top: 3px; overflow-wrap: anywhere; }
  .acts { display: flex; gap: 6px; flex-shrink: 0; }
  .sk { display: block; padding: 22px 4px; } .sk i { display: block; height: 18px; width: 50%; border-radius: 5px; background: var(--sunken); animation: pulse 1.4s infinite; }
  @keyframes pulse { 50% { opacity: .5; } }
  .empty { padding: 40px 24px; text-align: center; border: 1px dashed var(--line-strong); border-radius: 12px; display: grid; justify-items: center; gap: 6px; }
  .empty .ico { width: 44px; height: 44px; display: grid; place-items: center; border: 1px solid var(--line-strong); border-radius: 10px; color: var(--text-2); margin-bottom: 6px; }
  .empty h3 { font-size: 16px; font-weight: 600; } .empty p { color: var(--text-2); font-size: 14px; }
  @media (max-width: 760px) { li { flex-direction: column; align-items: stretch; } .acts { justify-content: flex-end; } }
</style>
