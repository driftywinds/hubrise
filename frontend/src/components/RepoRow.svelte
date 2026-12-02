<script>
  import { prefs, toast } from '../lib/store.svelte.js';
  import { api } from '../lib/api.js';
  import { ago, fullDate } from '../lib/time.js';
  import { renderMarkdown } from '../lib/markdown.js';
  import { platformLabel, repoName } from '../lib/platforms.js';
  import Icon from './Icon.svelte';
  import Toggle from './Toggle.svelte';

  let { repo, ondelete, onchange } = $props();
  let open = $state(false);
  let html = $derived(open ? renderMarkdown(repo.latest_release_body) : '');
  let hasNotes = $derived(!!repo.latest_release_body?.trim());
  // svelte-ignore state_referenced_locally
  let pre = $state(repo.notify_pre_releases);   // local copy so the switch responds instantly

  async function togglePre(v) {
    try { await api.put(`/api/repositories/${repo.id}/pre-releases`, { enabled: v }); onchange?.(repo.id, v); }
    catch (e) { pre = !v; toast(e.message, 'error'); }
  }
</script>

<li class="item" class:open>
  <div class="line">
    <div class="ver">
      {#if repo.latest_release}
        <span class="v mono" title={repo.latest_release}>{repo.latest_release}</span>
      {:else}
        <span class="v none">No releases</span>
      {/if}
    </div>

    <div class="main">
      <div class="name">
        <span class="n">{repoName(repo)}</span>
        <span class="tag">{platformLabel(repo.platform)}</span>
      </div>
      <div class="meta">
        <span title={fullDate(repo.last_checked, prefs.hour24)}>Checked {ago(repo.last_checked)}</span>
        {#if repo.latest_release_url}
          <span class="dot">•</span>
          <a href={repo.latest_release_url} target="_blank" rel="noopener noreferrer">Open release <Icon name="ext" size={12} /></a>
        {/if}
      </div>
    </div>

    <div class="acts">
      <label class="pre"><Toggle bind:checked={pre} onchange={togglePre} label="Include pre-releases for {repoName(repo)}" /><span>Pre-releases</span></label>
      {#if hasNotes}
        <button class="btn sm" aria-expanded={open} onclick={() => (open = !open)}>
          Notes <span class="chev" class:flip={open}><Icon name="chevron" size={14} /></span>
        </button>
      {/if}
      <button class="btn sm icon ghost" aria-label="Remove {repoName(repo)}" title="Remove" onclick={() => ondelete(repo)}><Icon name="trash" size={15} /></button>
    </div>
  </div>

  {#if open}
    <div class="notes md">{@html html}</div>
  {/if}
</li>

<style>
  .item { list-style: none; border-bottom: 1px solid var(--line); }
  .line { display: grid; grid-template-columns: 124px minmax(0, 1fr) auto; gap: 18px; align-items: center; padding: 16px 4px; }
  .ver { display: flex; }
  .v { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; padding: 5px 10px; border-radius: 5px; background: var(--ink); color: var(--on-ink); font-weight: 600; font-size: 13px; }
  .v.none { background: none; color: var(--text-3); border: 1px dashed var(--line-strong); font-family: var(--font-ui); font-weight: 500; font-size: 12.5px; }
  .name { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .n { font-weight: 600; letter-spacing: -.01em; overflow-wrap: anywhere; }
  .meta { margin-top: 3px; font-size: 13px; color: var(--text-3); display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .meta a { display: inline-flex; align-items: center; gap: 4px; color: var(--text-2); }
  .dot { opacity: .6; }
  .acts { display: flex; align-items: center; gap: 12px; }
  .pre { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; color: var(--text-2); cursor: pointer; }
  .chev { display: inline-grid; transition: transform .18s; } .chev.flip { transform: rotate(180deg); }
  .notes { margin: 0 4px 18px 142px; padding: 16px 18px; background: var(--sunken); border: 1px solid var(--line); border-radius: var(--radius); max-height: 440px; overflow: auto; animation: reveal .18s ease-out; }
  @keyframes reveal { from { opacity: 0; transform: translateY(-4px); } }

  @media (max-width: 760px) {
    .line { grid-template-columns: 1fr; gap: 10px; padding: 14px 0; }
    .ver { order: -1; }
    .acts { justify-content: space-between; flex-wrap: wrap; }
    .notes { margin: 0 0 16px; }
  }
</style>
