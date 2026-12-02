<script>
  let { checked = $bindable(false), onchange, label = '', disabled = false } = $props();
</script>

<button type="button" role="switch" aria-checked={checked} aria-label={label} {disabled} class="sw" class:on={checked}
  onclick={() => { checked = !checked; onchange?.(checked); }}>
  <span class="knob"></span>
</button>

<style>
  .sw { position: relative; width: 38px; height: 22px; flex-shrink: 0; border-radius: 999px; border: 1px solid var(--line-strong); background: var(--sunken); cursor: pointer; padding: 0; transition: background .15s, border-color .15s; }
  .knob { position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: var(--text-3); transition: transform .18s cubic-bezier(.3,1.4,.5,1), background .15s; }
  .sw.on { background: var(--ink); border-color: var(--ink); }
  .sw.on .knob { transform: translateX(16px); background: var(--on-ink); }
  .sw:disabled { opacity: .45; cursor: not-allowed; }
</style>
