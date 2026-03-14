<script lang="ts">
	import { onMount } from 'svelte';

	let { children } = $props();

	let loaded = $state(false);

	onMount(() => {
		loaded = true;
	});
</script>

<div class="app" class:loaded>
	{@render children()}
</div>

<style>
	:global(*) {
		margin: 0;
		padding: 0;
		box-sizing: border-box;
	}

	:global(body) {
		background: #0a0a0f;
		color: #e0e0e8;
		font-family: 'Inter', sans-serif;
		overflow-x: hidden;
		min-height: 100vh;
	}

	:global(::-webkit-scrollbar) {
		width: 6px;
		height: 6px;
	}
	:global(::-webkit-scrollbar-track) {
		background: #12121a;
	}
	:global(::-webkit-scrollbar-thumb) {
		background: #2a2a3e;
		border-radius: 3px;
	}
	:global(::-webkit-scrollbar-thumb:hover) {
		background: #3a3a5e;
	}

	.app {
		opacity: 0;
		transition: opacity 0.6s ease;
	}
	.app.loaded {
		opacity: 1;
	}
</style>
