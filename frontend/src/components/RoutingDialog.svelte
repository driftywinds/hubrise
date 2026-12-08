<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';
  import { toast } from '../lib/store.svelte.js';
  import Icon from './Icon.svelte';

  let { repo, onclose, onsaved } = $props();
  let loading = $state(true);
  let saving = $state(false);
  let mode = $state('all');
  let selected = $state([]);
  let interval = $state('');
  let available = $state([]);
  let error = $state('');
  let box = $state();

  onMount(() => {
    const previous = document.activeElement;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    (async () => {
      try {
        const data = await api.get(`/api/repositories/${repo.id}/routing`);
        mode = data.mode || 'all';
        selected = data.endpoint_ids || [];
        interval = data.check_interval_minutes ?? '';
        available = data.available_endpoints || [];
      } catch (e) {
        error = e.message;
      } finally {
        loading = false;
        queueMicrotask(() => box?.querySelector('input')?.focus());
      }
    })();
    return () => {
      document.body.style.overflow = overflow;
      previous?.focus?.();
    };
  });

  const toggle = (id) => {
    selected = selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id];
  };

  async function save() {
    if (mode === 'selected' && selected.length === 0) {
      error = 'Choose at least one endpoint, or use “No notifications”.';
      return;
    }
    const intervalValue = interval === '' ? null : Number(interval);
    if (intervalValue !== null && (!Number.isFinite(intervalValue) || intervalValue < 1 || intervalValue > 10080)) {
      error = 'Check interval must be between 1 and 10080 minutes.';
      return;
    }
    saving = true;
    error = '';
    try {
      await api.put(`/api/repositories/${repo.id}/routing`, { mode, endpoint_ids: selected, check_interval_minutes: intervalValue });
      toast('Notification routing saved.', 'success');
      onsaved?.(mode, selected, intervalValue);
      onclose?.();
    } catch (e) {
      error = e.message;
    } finally {
      saving = false;
    }
  }

  function key(e) {
    if (e.key === 'Escape') onclose?.();
    if (e.key !== 'Tab' || !box) return;
    const nodes = [...box.querySelectorAll('button, input, [href]')].filter((el) => !el.disabled && el.getClientRects().length > 0);
    if (!nodes.length) return;
    const first = nodes[0], last = nodes[nodes.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
</script>

<svelte:window onkeydown={key} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="scrim" onclick={(e) => e.target === e.currentTarget && onclose?.()}>
  <div class="box" bind:this={box} role="dialog" aria-modal="true" aria-labelledby="route-title">
    <div class="head">
      <div>
        <h2 id="route-title">Notification routing</h2>
        <p class="sub">{repo.repo_owner}/{repo.repo_name} · {repo.latest_release || 'No release yet'}</p>
      </div>
      <button class="btn ghost icon sm" aria-label="Close" onclick={onclose}><Icon name="x" /></button>
    </div>

    {#if loading}
      <p class="muted">Loading endpoints…</p>
    {:else}
      {#if error}<div class="err" role="alert"><Icon name="alert" size={15} /> {error}</div>{/if}

      <div class="choices">
        <label class="choice" class:on={mode === 'all'}>
          <input type="radio" name="mode" value="all" bind:group={mode} />
          <span><strong>All endpoints</strong><small>Notify every endpoint you own, including ones you add later.</small></span>
        </label>
        <label class="choice" class:on={mode === 'selected'}>
          <input type="radio" name="mode" value="selected" bind:group={mode} />
          <span><strong>Selected endpoints</strong><small>Only the channels below receive this repository's releases.</small></span>
        </label>
        <label class="choice" class:on={mode === 'none'}>
          <input type="radio" name="mode" value="none" bind:group={mode} />
          <span><strong>No notifications</strong><small>Keep tracking releases without sending anything.</small></span>
        </label>
      </div>

      {#if mode === 'selected'}
        {#if available.length}
          <ul class="eps">
            {#each available as ep (ep.id)}
              <li>
                <label>
                  <input type="checkbox" checked={selected.includes(ep.id)} onchange={() => toggle(ep.id)} />
                  <span class="nm">{ep.name}</span>
                  <span class="det mono">{ep.endpoint_masked}</span>
                </label>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="empty">No endpoints yet. Add one on the Notifications page first.</p>
        {/if}
      {/if}

      <div class="field interval">
        <label for="ri">Check interval <span class="muted">(optional, minutes)</span></label>
        <input id="ri" class="input" type="number" min="1" max="10080" bind:value={interval} placeholder="Use the global interval" />
        <span class="hint">Leave blank to follow the instance polling interval.</span>
      </div>
    {/if}

    <div class="actions">
      <button class="btn" onclick={onclose}>Cancel</button>
      <button class="btn primary" disabled={saving || loading} onclick={save}>{saving ? 'Saving…' : 'Save routing'}</button>
    </div>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 80; display: grid; place-items: center; padding: 16px; background: var(--scrim); backdrop-filter: blur(3px); animation: fade .15s; }
  .box { width: min(560px, 100%); max-height: min(720px, calc(100dvh - 32px)); overflow: auto; background: var(--surface); border: 1px solid var(--line-strong); border-radius: 12px; padding: 22px; box-shadow: var(--shadow); display: grid; gap: 16px; animation: pop .2s cubic-bezier(.2,.9,.3,1); }
  .head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
  h2 { font-size: 18px; font-weight: 600; letter-spacing: -.02em; }
  .sub { color: var(--text-3); font-size: 13px; margin-top: 3px; overflow-wrap: anywhere; }
  .choices { display: grid; gap: 8px; }
  .choice { display: flex; gap: 11px; align-items: flex-start; padding: 12px; border: 1px solid var(--line); border-radius: var(--radius); cursor: pointer; }
  .choice.on { border-color: var(--text); background: var(--sunken); }
  .choice input { margin-top: 3px; accent-color: var(--text); }
  .choice span { display: grid; gap: 2px; }
  .choice strong { font-size: 14px; font-weight: 600; }
  .choice small { color: var(--text-3); font-size: 12.5px; line-height: 1.4; }
  .eps { margin: 0; padding: 0; border-top: 1px solid var(--line); max-height: 240px; overflow: auto; }
  .eps li { list-style: none; border-bottom: 1px solid var(--line); }
  .eps label { display: grid; grid-template-columns: auto 1fr; gap: 3px 10px; align-items: center; padding: 10px 2px; cursor: pointer; }
  .eps input { grid-row: span 2; accent-color: var(--text); }
  .nm { font-size: 13.5px; font-weight: 500; overflow-wrap: anywhere; }
  .det { color: var(--text-3); font-size: 11.5px; overflow-wrap: anywhere; }
  .empty { color: var(--text-3); font-size: 13px; padding: 10px 0; }
  .interval { padding-top: 2px; }
  .err { display: flex; gap: 7px; align-items: center; padding: 9px 11px; border: 1.5px solid var(--text); border-radius: var(--radius-sm); font-size: 13px; }
  .muted { color: var(--text-3); font-size: 13px; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; padding-top: 2px; }
  @keyframes fade { from { opacity: 0; } }
  @keyframes pop { from { opacity: 0; transform: translateY(6px) scale(.98); } }
</style>
