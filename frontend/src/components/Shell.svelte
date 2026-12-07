<script>
  import { session, signOut, prefs, setTheme, setHour24, cycleTheme } from '../lib/store.svelte.js';
  import Icon from './Icon.svelte';
  import BrandLogo from './BrandLogo.svelte';
  import Toggle from './Toggle.svelte';
  import Repositories from './Repositories.svelte';
  import Endpoints from './Endpoints.svelte';
  import Admin from './Admin.svelte';

  const views = $derived([
    { id: 'repos', label: 'Repositories', icon: 'box' },
    { id: 'notify', label: 'Notifications', icon: 'bell' },
    ...(session.user?.is_admin ? [{ id: 'admin', label: 'Admin', icon: 'shield' }] : []),
    { id: 'account', label: 'Account', icon: 'gear' }
  ]);

  const fromHash = () => { const h = location.hash.slice(1); return ['repos', 'notify', 'admin', 'account'].includes(h) ? h : 'repos'; };
  let view = $state(fromHash());
  $effect(() => { if (view === 'admin' && !session.user?.is_admin) view = 'repos'; });
  const go = (id) => {
    if (view === id) return;
    view = id;
    history.pushState(null, '', '#' + id);
    scrollTo(0, 0);
  };
  const themeIcon = $derived({ light: 'sun', dark: 'moon', system: 'monitor' }[prefs.theme]);
</script>

<svelte:window onhashchange={() => (view = fromHash())} onpopstate={() => (view = fromHash())} />

<div class="app">
  <header class="rail">
    <div class="brand">
      <span class="logo"><BrandLogo size={28} /></span>
      <span class="word">Hubrise</span>
      <button class="btn ghost icon sm themebtn" onclick={cycleTheme} aria-label="Theme: {prefs.theme}. Click to change" title="Theme: {prefs.theme}">
        <Icon name={themeIcon} />
      </button>
    </div>

    <nav aria-label="Main">
      {#each views as v (v.id)}
        <button class="nav" class:active={view === v.id} aria-current={view === v.id ? 'page' : undefined} onclick={() => go(v.id)}>
          <Icon name={v.icon} size={18} /><span>{v.label}</span>
        </button>
      {/each}
    </nav>

    <div class="me">
      <div class="who">
        <span class="avatar" aria-hidden="true">{session.user?.username?.[0]?.toUpperCase()}</span>
        <span class="name"><strong>{session.user?.username}</strong>{#if session.user?.is_admin}<small>Administrator</small>{/if}</span>
      </div>
      <button class="btn ghost icon sm" onclick={signOut} aria-label="Sign out" title="Sign out"><Icon name="out" /></button>
    </div>
  </header>

  <main>
    <div class="col">
      {#if view === 'repos'}<Repositories />
      {:else if view === 'notify'}<Endpoints />
      {:else if view === 'admin'}<Admin />
      {:else}
        <section class="acct">
          <h1 class="title">Account</h1>
          <p class="lede">Signed in as <strong>{session.user?.username}</strong>. These preferences are saved in this browser.</p>

          <div class="panel group">
            <div class="row">
              <div><div class="rt">Theme</div><div class="hint">Matches your device by default.</div></div>
              <div class="seg" role="radiogroup" aria-label="Theme">
                {#each [['light','sun','Light'],['dark','moon','Dark'],['system','monitor','System']] as [id, ic, lb]}
                  <button role="radio" aria-checked={prefs.theme === id} class:on={prefs.theme === id} onclick={() => setTheme(id)}><Icon name={ic} size={15} />{lb}</button>
                {/each}
              </div>
            </div>
            <div class="row">
              <div><div class="rt">24-hour time</div><div class="hint">Applies to dates shown across Hubrise.</div></div>
              <Toggle checked={prefs.hour24} onchange={setHour24} label="Use 24-hour time" />
            </div>
          </div>

          <button class="btn danger so" onclick={signOut}><Icon name="out" size={15} /> Sign out</button>
        </section>
      {/if}
    </div>
  </main>

  <!-- Mobile tab bar -->
  <nav class="tabbar" aria-label="Main">
    {#each views as v (v.id)}
      <button class:active={view === v.id} aria-current={view === v.id ? 'page' : undefined} onclick={() => go(v.id)}>
        <Icon name={v.icon} size={20} /><span>{v.label}</span>
      </button>
    {/each}
  </nav>
</div>

<style>
  .app { min-height: 100dvh; display: grid; grid-template-columns: var(--rail) 1fr; }

  /* Rail */
  .rail { position: sticky; top: 0; height: 100dvh; display: flex; flex-direction: column; gap: 22px; padding: 18px 12px; border-right: 1px solid var(--line); background: var(--bg); }
  .brand { display: flex; align-items: center; gap: 10px; padding: 0 6px; }
  .logo { display: grid; }
  .word { font-weight: 650; letter-spacing: -.02em; font-size: 17px; flex: 1; }
  nav { display: grid; gap: 2px; }
  .nav { display: flex; align-items: center; gap: 10px; height: 36px; padding: 0 10px; border: 0; border-radius: var(--radius-sm); background: none; color: var(--text-2); font-weight: 500; font-size: 14px; cursor: pointer; text-align: left; transition: background .12s, color .12s; position: relative; }
  .nav:hover { background: var(--hover); color: var(--text); }
  .nav.active { background: var(--sunken); color: var(--text); }
  .nav.active::before { content: ''; position: absolute; left: -12px; top: 8px; bottom: 8px; width: 3px; border-radius: 0 3px 3px 0; background: var(--ink); }
  .me { margin-top: auto; display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 6px 0; border-top: 1px solid var(--line); }
  .who { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .avatar { width: 28px; height: 28px; border-radius: 50%; display: grid; place-items: center; flex-shrink: 0; border: 1px solid var(--line-strong); font-size: 12px; font-weight: 600; background: var(--sunken); }
  .name { display: grid; min-width: 0; line-height: 1.2; font-size: 13px; }
  .name strong { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .name small { color: var(--text-3); font-size: 11.5px; }

  main { min-width: 0; padding: 40px clamp(24px, 3vw, 48px) 64px; }
  .col { width: 100%; }

  /* Account */
  .acct { max-width: 720px; }
  .title { font-size: 26px; font-weight: 600; letter-spacing: -.03em; line-height: 1.15; }
  .lede { color: var(--text-2); margin: 6px 0 24px; }
  .group { display: grid; }
  .row { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 16px 18px; }
  .row + .row { border-top: 1px solid var(--line); }
  .rt { font-weight: 500; }
  .seg { display: inline-flex; padding: 3px; border-radius: var(--radius); background: var(--sunken); border: 1px solid var(--line); }
  .seg button { display: inline-flex; align-items: center; gap: 6px; height: 28px; padding: 0 10px; border: 0; border-radius: 5px; background: none; color: var(--text-2); font-size: 13px; font-weight: 500; cursor: pointer; }
  .seg button.on { background: var(--surface); color: var(--text); box-shadow: 0 0 0 1px var(--line-strong); }
  .so { margin-top: 20px; }

  .tabbar, .themebtn { display: none; }

  @media (max-width: 760px) {
    .app { grid-template-columns: 1fr; padding-bottom: 64px; }
    .rail { position: sticky; z-index: 20; height: auto; flex-direction: row; align-items: center; padding: 10px 14px; border-right: 0; border-bottom: 1px solid var(--line); gap: 8px; background: color-mix(in srgb, var(--bg) 88%, transparent); backdrop-filter: blur(10px); }
    .rail nav, .me { display: none; }
    .brand { flex: 1; padding: 0; }
    .themebtn { display: inline-flex; }
    main { padding: 24px 16px 40px; }
    .tabbar { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; position: fixed; z-index: 30; left: 0; right: 0; bottom: 0; padding-bottom: env(safe-area-inset-bottom); background: var(--bg); border-top: 1px solid var(--line); }
    .tabbar button { display: grid; justify-items: center; gap: 3px; padding: 9px 0 8px; border: 0; background: none; color: var(--text-3); font-size: 11px; font-weight: 500; cursor: pointer; }
    .tabbar button.active { color: var(--text); }
    .row { flex-wrap: wrap; }
  }
</style>
