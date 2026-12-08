<script>
  import { onMount } from 'svelte';
  import { prefs, toast } from '../lib/store.svelte.js';
  import { api } from '../lib/api.js';
  import { ago, fullDate } from '../lib/time.js';
  import { renderMarkdown } from '../lib/markdown.js';
  import { platformLabel, repoName } from '../lib/platforms.js';
  import Icon from './Icon.svelte';
  import Toggle from './Toggle.svelte';

  let { repo, ondelete, onchange, onroute } = $props();
  let open = $state(false);
  let notes = $state('');
  let loaded = $state(false);
  let loading = $state(false);
  let preBusy = $state(false);
  let tick = $state(Date.now());
  let notesTag = $state();
  let html = $derived(open && loaded ? renderMarkdown(notes) : '');
  let hasNotes = $derived(repo.has_notes ?? !!repo.latest_release_body);
  // svelte-ignore state_referenced_locally
  let pre = $state(repo.notify_pre_releases);   // local copy so the switch responds instantly
  $effect(() => { pre = repo.notify_pre_releases; });
  $effect(() => {
    if (notesTag === undefined) { notesTag = repo.latest_release; return; }
    if (repo.latest_release !== notesTag) {
      notesTag = repo.latest_release;
      notes = '';
      loaded = false;
      open = false;
    }
  });
  onMount(() => {
    const timer = setInterval(() => (tick = Date.now()), 30000);
    return () => clearInterval(timer);
  });

  async function togglePre(v) {
    preBusy = true;
    try { await api.put(`/api/repositories/${repo.id}/pre-releases`, { enabled: v }); onchange?.(repo.id, v); }
    catch (e) { pre = !v; toast(e.message, 'error'); }
    finally { preBusy = false; }
  }

  async function toggleNotes() {
    if (open) { open = false; return; }
    if (loading) return;
    open = true;
    loading = true;
    try {
      const detail = await api.get(`/api/repositories/${repo.id}`);
      notes = detail.latest_release_body || '';
      loaded = true;
    } catch (e) {
      open = false;
      toast(e.message, 'error');
    } finally {
      loading = false;
    }
  }
</script>

<li class="item">
  <div class="line repo-cols">
    <div class="name">
      <div class="top">
        <span class="n">{repoName(repo)}</span>
        <span class="tag">{platformLabel(repo.platform)}</span>
      </div>
      <div class="meta">
        {#if repo.latest_release_url}
          <a href={repo.latest_release_url} target="_blank" rel="noopener noreferrer">Open release <Icon name="ext" size={12} /></a>
        {/if}
        <span class="chk-inline" title={fullDate(repo.last_checked, prefs.hour24)}>
          {#if repo.latest_release_url}<span class="dot">•</span>{/if}Checked {ago(repo.last_checked, tick)}
        </span>
        {#if repo.last_check_ok === false}
          <span class="checkfail" title={repo.last_error || 'The last check failed.'}>Check failed</span>
        {/if}
        {#if repo.notify_mode === 'none'}
          <span class="routeflag">Notifications off</span>
        {:else if repo.notify_mode === 'selected'}
          <span class="routeflag">{repo.routing_count ?? 0} endpoint{repo.routing_count === 1 ? '' : 's'}</span>
        {/if}
      </div>
    </div>

    <div class="ver">
      {#if repo.latest_release}
        <span class="v mono">{repo.latest_release}</span>
      {:else}
        <span class="none">No releases yet</span>
      {/if}
    </div>

    <div class="chk" title={fullDate(repo.last_checked, prefs.hour24)}>{ago(repo.last_checked, tick)}</div>

    <div class="acts">
      <div class="pre"><Toggle bind:checked={pre} onchange={togglePre} disabled={preBusy} label="Include pre-releases for {repoName(repo)}" /><span>Pre-releases</span></div>
      <span class="slot">
        {#if hasNotes}
          <button class="btn sm" aria-expanded={open} onclick={toggleNotes}>
            Notes <span class="chev" class:flip={open}><Icon name="chevron" size={14} /></span>
          </button>
        {/if}
      </span>
      <button class="btn sm icon ghost" aria-label="Notification routing for {repoName(repo)}" title="Notification routing" onclick={() => onroute?.(repo)}><Icon name="route" size={15} /></button>
      <button class="btn sm icon ghost" aria-label="Remove {repoName(repo)}" title="Remove" onclick={() => ondelete(repo)}><Icon name="trash" size={15} /></button>
    </div>
  </div>

  {#if open}
    <div class="notes md" aria-busy={loading}>
      {#if loading}<span class="loading">Loading release notes…</span>{:else}{@html html}{/if}
    </div>
  {/if}
</li>

<style>
  .item { list-style: none; border-bottom: 1px solid var(--line); }
  .line { padding: 14px 4px; }
  .name { min-width: 0; }
  .top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .n { font-weight: 600; letter-spacing: -.01em; overflow-wrap: anywhere; }
  .meta { margin-top: 2px; font-size: 13px; color: var(--text-3); display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .meta a { display: inline-flex; align-items: center; gap: 4px; color: var(--text-2); }
  .dot { opacity: .6; margin-right: 8px; }
  .routeflag { font-size: 11.5px; color: var(--text-3); border: 1px solid var(--line); border-radius: 999px; padding: 1px 7px; white-space: nowrap; }
  .checkfail { font-size: 11.5px; color: var(--text); border-bottom: 1px dashed var(--text-3); white-space: nowrap; cursor: help; }
  .chk-inline { display: none; }

  /* Version is plain text: it wraps instead of truncating, so any tag length is readable. */
  .v { font-weight: 600; font-size: 13.5px; line-height: 1.4; overflow-wrap: anywhere; word-break: break-word; }
  .none { color: var(--text-3); font-size: 13.5px; }
  .chk { font-size: 13px; color: var(--text-3); white-space: nowrap; }

  .acts { display: flex; align-items: center; justify-content: flex-end; gap: 12px; }
  .pre { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; color: var(--text-2); cursor: pointer; }
  .slot { width: 80px; display: flex; justify-content: flex-end; }   /* keeps toggles aligned when a row has no notes */
  .chev { display: inline-grid; transition: transform .18s; } .chev.flip { transform: rotate(180deg); }
  .notes { margin: 0 4px 18px; padding: 16px 20px; background: var(--sunken); border: 1px solid var(--line); border-radius: var(--radius); max-height: 480px; overflow: auto; animation: reveal .18s ease-out; }
  .loading { color: var(--text-3); font-size: 14px; }
  @keyframes reveal { from { opacity: 0; transform: translateY(-4px); } }

  /* Mid widths: version drops under the name, still full width */
  @media (max-width: 1100px) {
    .chk { display: none; }
    .chk-inline { display: inline; }
  }
  @media (max-width: 760px) {
    .line { padding: 14px 0; }
    .acts { justify-content: space-between; flex-wrap: wrap; }
    .slot { width: auto; }
    .notes { margin: 0 0 16px; padding: 14px; }
  }
</style>
