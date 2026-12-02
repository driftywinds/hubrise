<script>
  import { onMount } from 'svelte';
  import { session, boot, applyTheme } from './lib/store.svelte.js';
  import Auth from './components/Auth.svelte';
  import Shell from './components/Shell.svelte';
  import Toasts from './components/Toasts.svelte';
  import Dialog from './components/Dialog.svelte';

  onMount(() => { applyTheme(); boot(); });
</script>

{#if !session.ready}
  <div class="boot" aria-busy="true"><span class="sr-only">Loading</span></div>
{:else if session.user}
  <Shell />
{:else}
  <Auth />
{/if}

<Toasts />
<Dialog />

<style>
  .boot { min-height: 100dvh; }
</style>
