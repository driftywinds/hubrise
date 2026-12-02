<script>
  import { toasts, dismissToast } from '../lib/store.svelte.js';
  import Icon from './Icon.svelte';
  const icon = { success: 'check', error: 'alert', info: 'info' };
</script>

<div class="stack" role="region" aria-label="Notifications" aria-live="polite">
  {#each toasts as t (t.id)}
    <div class="toast {t.kind}" role={t.kind === 'error' ? 'alert' : 'status'}>
      <Icon name={icon[t.kind] ?? 'info'} size={16} />
      <span>{t.message}</span>
      <button class="x" aria-label="Dismiss" onclick={() => dismissToast(t.id)}><Icon name="x" size={14} /></button>
    </div>
  {/each}
</div>

<style>
  .stack { position: fixed; right: 16px; bottom: 16px; z-index: 100; display: grid; gap: 8px; width: min(380px, calc(100vw - 32px)); pointer-events: none; }
  .toast { pointer-events: auto; display: flex; align-items: flex-start; gap: 10px; padding: 11px 12px; border-radius: var(--radius); background: var(--ink); color: var(--on-ink); font-size: 14px; box-shadow: var(--shadow); animation: in .22s cubic-bezier(.2,.9,.3,1); }
  /* Errors read as outlined, not filled: distinguished by shape + icon since there is no hue. */
  .toast.error { background: var(--surface); color: var(--text); border: 1.5px solid var(--text); }
  .toast :global(svg) { margin-top: 2px; flex-shrink: 0; }
  .toast span { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .x { background: none; border: 0; color: inherit; opacity: .6; cursor: pointer; padding: 2px; display: grid; }
  .x:hover { opacity: 1; }
  @keyframes in { from { opacity: 0; transform: translateY(8px); } }
  @media (max-width: 760px) { .stack { bottom: 76px; } }
</style>
