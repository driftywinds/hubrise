<script>
  // The Hubrise mark: the repository icon from public/favicon.svg, tinted with the
  // current theme's ink so it reads as a cut-out in both light and dark mode.
  let { size = 28 } = $props();
</script>

<span class="mark" style="--mark-size: {size}px" aria-hidden="true"></span>

<style>
  .mark {
    display: block;
    flex-shrink: 0;
    width: var(--mark-size);
    height: var(--mark-size);
    background: var(--ink);
    -webkit-mask: url('/favicon.svg') center / contain no-repeat;
    mask: url('/favicon.svg') center / contain no-repeat;
  }
</style>
