<script>
  import { dialog, answer } from '../lib/store.svelte.js';
  let inputEl = $state();
  let box = $state();

  $effect(() => {
    if (dialog.open) queueMicrotask(() => (inputEl ?? box?.querySelector('[data-confirm]'))?.focus());
  });

  function key(e) {
    if (!dialog.open) return;
    if (e.key === 'Escape') answer(false);
  }
</script>

<svelte:window onkeydown={key} />

{#if dialog.open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="scrim" onclick={(e) => e.target === e.currentTarget && answer(false)}>
    <div class="box" bind:this={box} role="dialog" aria-modal="true" aria-labelledby="dlg-title">
    <form onsubmit={(e) => { e.preventDefault(); answer(true); }}>
      <h2 id="dlg-title">{dialog.title}</h2>
      {#if dialog.message}<p>{dialog.message}</p>{/if}
      {#if dialog.input}
        <input bind:this={inputEl} class="input" type={dialog.input.type ?? 'text'} placeholder={dialog.input.placeholder ?? ''}
          aria-label={dialog.input.label ?? dialog.title} bind:value={dialog.value} required />
      {/if}
      <div class="actions">
        <button type="button" class="btn" onclick={() => answer(false)}>Cancel</button>
        <button data-confirm class="btn" class:primary={!dialog.danger} class:danger={dialog.danger} type="submit">{dialog.confirmLabel}</button>
      </div>
    </form>
    </div>
  </div>
{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 90; display: grid; place-items: center; padding: 16px; background: var(--scrim); backdrop-filter: blur(3px); animation: fade .15s; }
  .box form { display: grid; gap: 12px; }
  .box { width: min(420px, 100%); background: var(--surface); border: 1px solid var(--line-strong); border-radius: 12px; padding: 22px; box-shadow: var(--shadow); display: grid; gap: 12px; animation: pop .2s cubic-bezier(.2,.9,.3,1); }
  h2 { font-size: 17px; font-weight: 600; letter-spacing: -.01em; }
  p { color: var(--text-2); font-size: 14px; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
  @keyframes fade { from { opacity: 0; } }
  @keyframes pop { from { opacity: 0; transform: translateY(6px) scale(.98); } }
</style>
