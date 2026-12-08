<script>
  import { session, signIn, toast } from '../lib/store.svelte.js';
  import { api } from '../lib/api.js';
  import Icon from './Icon.svelte';
  import BrandLogo from './BrandLogo.svelte';

  let mode = $state('login');           // login | register
  let username = $state('');
  let password = $state('');
  let busy = $state(false);
  let error = $state('');

  async function submit(e) {
    e.preventDefault();
    error = ''; busy = true;
    try {
      if (mode === 'login') {
        await signIn(username, password);
      } else {
        await api.post('/api/register', { username, password });
        toast('Account created. Sign in to continue.', 'success');
        mode = 'login'; password = '';
      }
    } catch (err) { error = err.message; }
    finally { busy = false; }
  }
  function swap() { mode = mode === 'login' ? 'register' : 'login'; error = ''; }
</script>

<main>
  <div class="wrap">
    <div class="mark"><BrandLogo size={44} /></div>
    <h1>{mode === 'login' ? 'Sign in to Hubrise' : 'Create your account'}</h1>
    <p class="sub">
      {mode === 'login' ? 'Track releases across your repositories and get notified when something ships.' : session.setupRequired ? 'The first account on this instance becomes the administrator.' : 'Create an account to start tracking releases.'}
    </p>

    <form onsubmit={submit}>
      {#if error}<div class="err" role="alert"><Icon name="alert" size={16} /> {error}</div>{/if}
      <div class="field">
        <label for="u">Username</label>
        <input id="u" class="input" bind:value={username} autocomplete="username" autocapitalize="none" spellcheck="false" required />
      </div>
      <div class="field">
        <label for="p">Password</label>
        <input id="p" class="input" type="password" bind:value={password} autocomplete={mode === 'login' ? 'current-password' : 'new-password'} minlength={mode === 'register' ? 8 : undefined} required />
        {#if mode === 'register'}<span class="hint">At least 8 characters.</span>{/if}
      </div>
      <button class="btn primary submit" disabled={busy}>
        {busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}
      </button>
    </form>

    {#if mode === 'register' || session.registrationsOpen}
      <button class="btn ghost swap" onclick={swap}>
        {mode === 'login' ? 'Create an account' : 'Back to sign in'}
      </button>
    {/if}
  </div>
  <p class="foot">Self-hosted. Your data stays on your server.</p>
</main>

<style>
  main { min-height: 100dvh; display: grid; grid-template-rows: 1fr auto; padding: 24px 16px; }
  .wrap { width: min(380px, 100%); margin: auto; display: grid; gap: 14px; align-content: center; }
  .mark { margin-bottom: 8px; }
  h1 { font-size: 28px; line-height: 1.15; font-weight: 600; letter-spacing: -.03em; }
  .sub { color: var(--text-2); font-size: 15px; margin-bottom: 10px; max-width: 34ch; }
  form { display: grid; gap: 14px; }
  .submit { height: 40px; margin-top: 4px; }
  .swap { justify-self: start; margin-left: -14px; }
  .err { display: flex; gap: 8px; align-items: center; padding: 10px 12px; border: 1.5px solid var(--text); border-radius: var(--radius-sm); font-size: 14px; }
  .foot { text-align: center; font-size: 13px; color: var(--text-3); }
</style>
