<script lang="ts">
	import { onMount } from 'svelte';
	import {
		analyzeContract,
		SAMPLE_CONTRACTS,
		saveToHistory,
		getHistory,
		deleteHistoryEntry,
		clearHistory,
		type AnalysisResult,
		type HistoryEntry,
		type Vulnerability
	} from '$lib/analyzer';

	let code = $state('');
	let contractName = $state('');
	let result: AnalysisResult | null = $state(null);
	let scanning = $state(false);
	let scanProgress = $state(0);
	let activeTab = $state<'scanner' | 'history' | 'about'>('scanner');
	let history = $state<HistoryEntry[]>([]);
	let selectedVuln: Vulnerability | null = $state(null);
	let showSamples = $state(false);
	let hljs: any = $state(null);
	let codeLines = $derived(code.split('\n'));
	let highlightedCode = $state('');

	// Severity colors
	const severityColors: Record<string, string> = {
		'Critical': '#ff1744',
		'High': '#ff6d00',
		'Medium': '#ffc400',
		'Low': '#00e5ff',
		'Info': '#69f0ae'
	};

	const severityBg: Record<string, string> = {
		'Critical': 'rgba(255,23,68,0.12)',
		'High': 'rgba(255,109,0,0.12)',
		'Medium': 'rgba(255,196,0,0.12)',
		'Low': 'rgba(0,229,255,0.12)',
		'Info': 'rgba(105,240,174,0.12)'
	};

	function getScoreColor(score: number): string {
		if (score >= 80) return '#00e676';
		if (score >= 60) return '#ffc400';
		if (score >= 40) return '#ff9100';
		return '#ff1744';
	}

	function getScoreLabel(score: number): string {
		if (score >= 90) return 'Excellent';
		if (score >= 80) return 'Good';
		if (score >= 60) return 'Fair';
		if (score >= 40) return 'Poor';
		return 'Critical';
	}

	async function runScan() {
		if (!code.trim()) return;
		scanning = true;
		scanProgress = 0;
		result = null;
		selectedVuln = null;

		// Animate progress
		const interval = setInterval(() => {
			scanProgress += Math.random() * 15 + 5;
			if (scanProgress > 90) scanProgress = 90;
		}, 120);

		// Simulate analysis time for dramatic effect
		await new Promise(r => setTimeout(r, 1200));

		const analysisResult = analyzeContract(code);
		
		clearInterval(interval);
		scanProgress = 100;
		
		await new Promise(r => setTimeout(r, 300));
		
		result = analysisResult;
		scanning = false;

		// Save to history
		const name = contractName || extractContractName(code) || 'Untitled Contract';
		saveToHistory(name, code, analysisResult);
		history = getHistory();
	}

	function extractContractName(src: string): string {
		const match = src.match(/contract\s+(\w+)/);
		return match ? match[1] : '';
	}

	function loadSample(idx: number) {
		const sample = SAMPLE_CONTRACTS[idx];
		code = sample.code;
		contractName = sample.name;
		showSamples = false;
		result = null;
		selectedVuln = null;
		highlightCode();
	}

	function loadFromHistory(entry: HistoryEntry) {
		code = entry.code;
		contractName = entry.name;
		result = entry.result;
		activeTab = 'scanner';
		highlightCode();
	}

	function handleClear() {
		code = '';
		contractName = '';
		result = null;
		selectedVuln = null;
		highlightedCode = '';
	}

	function getVulnLines(): Set<number> {
		if (!result) return new Set();
		return new Set(result.vulnerabilities.map(v => v.line));
	}

	function highlightCode() {
		if (hljs && code) {
			try {
				highlightedCode = hljs.highlight(code, { language: 'solidity' }).value;
			} catch {
				try {
					highlightedCode = hljs.highlight(code, { language: 'javascript' }).value;
				} catch {
					highlightedCode = code.replace(/</g, '&lt;').replace(/>/g, '&gt;');
				}
			}
		} else {
			highlightedCode = code.replace(/</g, '&lt;').replace(/>/g, '&gt;');
		}
	}

	let vulnLines = $derived(getVulnLines());

	onMount(async () => {
		history = getHistory();
		// Load highlight.js
		const mod = await import('highlight.js/lib/core');
		hljs = mod.default;
		// Register Solidity-like as JavaScript (close enough for highlighting)
		const jsLang = await import('highlight.js/lib/languages/javascript');
		hljs.registerLanguage('solidity', jsLang.default);
		hljs.registerLanguage('javascript', jsLang.default);
		if (code) highlightCode();
	});

	// Reactive highlighting
	$effect(() => {
		if (code) highlightCode();
	});
</script>

<svelte:head>
	<title>QIE Neural - AI Smart Contract Security Analyzer</title>
	<meta name="description" content="AI-powered smart contract vulnerability scanner for the QIE blockchain ecosystem. Detect reentrancy, access control flaws, DeFi exploits, and more." />
</svelte:head>

<!-- HEADER -->
<header class="header">
	<div class="header-inner">
		<div class="logo">
			<div class="logo-icon">
				<svg viewBox="0 0 40 40" fill="none">
					<circle cx="20" cy="20" r="18" stroke="url(#grad)" stroke-width="2" />
					<path d="M12 20 L20 12 L28 20 L20 28Z" fill="url(#grad)" opacity="0.3" />
					<path d="M16 20 L20 16 L24 20 L20 24Z" fill="url(#grad)" />
					<circle cx="20" cy="20" r="3" fill="#00e5ff" />
					<defs>
						<linearGradient id="grad" x1="0" y1="0" x2="40" y2="40">
							<stop offset="0%" stop-color="#00e5ff" />
							<stop offset="100%" stop-color="#7c4dff" />
						</linearGradient>
					</defs>
				</svg>
			</div>
			<div class="logo-text">
				<span class="logo-name">QIE Neural</span>
				<span class="logo-sub">Smart Contract Security</span>
			</div>
		</div>
		<nav class="nav">
			<button class="nav-btn" class:active={activeTab === 'scanner'} onclick={() => activeTab = 'scanner'}>
				<span class="nav-icon">&#x1F50D;</span> Scanner
			</button>
			<button class="nav-btn" class:active={activeTab === 'history'} onclick={() => activeTab = 'history'}>
				<span class="nav-icon">&#x1F4CB;</span> History
				{#if history.length > 0}
					<span class="badge">{history.length}</span>
				{/if}
			</button>
			<button class="nav-btn" class:active={activeTab === 'about'} onclick={() => activeTab = 'about'}>
				<span class="nav-icon">&#x2139;&#xFE0F;</span> About
			</button>
		</nav>
		<div class="header-badge">
			<span class="pulse-dot"></span>
			QIE Ecosystem
		</div>
	</div>
</header>

<!-- MAIN CONTENT -->
<main class="main">
	{#if activeTab === 'scanner'}
		<!-- SCANNER VIEW -->
		<div class="scanner-layout">
			<!-- LEFT: CODE EDITOR -->
			<div class="panel editor-panel">
				<div class="panel-header">
					<div class="panel-title">
						<span class="panel-icon">&#x1F4DD;</span>
						Contract Source
					</div>
					<div class="panel-actions">
						<button class="btn btn-ghost" onclick={() => showSamples = !showSamples}>
							&#x1F4E6; Samples
						</button>
						<button class="btn btn-ghost" onclick={handleClear}>
							&#x1F5D1; Clear
						</button>
					</div>
				</div>

				{#if showSamples}
					<div class="samples-dropdown">
						{#each SAMPLE_CONTRACTS as sample, i}
							<button class="sample-item" onclick={() => loadSample(i)}>
								<span class="sample-name">{sample.name}</span>
								<span class="sample-desc">{sample.description}</span>
							</button>
						{/each}
					</div>
				{/if}

				<div class="name-input-row">
					<input
						type="text"
						bind:value={contractName}
						placeholder="Contract name (auto-detected)"
						class="name-input"
					/>
				</div>

				<div class="code-editor-wrapper">
					<div class="line-numbers">
						{#each codeLines as _, i}
							<div
								class="line-num"
								class:vuln-line={vulnLines.has(i + 1)}
								class:selected-line={selectedVuln?.line === i + 1}
							>{i + 1}</div>
						{/each}
					</div>
					<div class="code-area-container">
						<pre class="code-highlight" aria-hidden="true">{@html highlightedCode}<br/></pre>
						<textarea
							class="code-textarea"
							bind:value={code}
							placeholder={"// Paste your Solidity contract here...\n// Or load a sample contract above\n\npragma solidity ^0.8.0;\n\ncontract MyContract {\n    // Your code here\n}"}
							spellcheck="false"
						></textarea>
					</div>
				</div>

				<div class="editor-footer">
					<span class="line-count">{codeLines.length} lines</span>
					<button
						class="btn btn-scan"
						onclick={runScan}
						disabled={scanning || !code.trim()}
					>
						{#if scanning}
							<span class="spinner"></span>
							Scanning... {Math.round(scanProgress)}%
						{:else}
							&#x26A1; Analyze Contract
						{/if}
					</button>
				</div>

				{#if scanning}
					<div class="progress-bar">
						<div class="progress-fill" style="width: {scanProgress}%"></div>
					</div>
				{/if}
			</div>

			<!-- RIGHT: RESULTS -->
			<div class="panel results-panel">
				{#if scanning}
					<div class="scanning-overlay">
						<div class="scan-animation">
							<div class="scan-ring"></div>
							<div class="scan-ring ring-2"></div>
							<div class="scan-ring ring-3"></div>
							<div class="scan-icon">&#x1F9E0;</div>
						</div>
						<div class="scan-text">Neural Analysis in Progress</div>
						<div class="scan-sub">Checking {SAMPLE_CONTRACTS.length > 0 ? '25+' : ''} vulnerability patterns...</div>
						<div class="scan-steps">
							<div class="scan-step" class:done={scanProgress > 15}>&#x2714; Parsing contract structure</div>
							<div class="scan-step" class:done={scanProgress > 35}>&#x2714; Checking reentrancy patterns</div>
							<div class="scan-step" class:done={scanProgress > 50}>&#x2714; Analyzing access control</div>
							<div class="scan-step" class:done={scanProgress > 65}>&#x2714; Scanning DeFi exploit vectors</div>
							<div class="scan-step" class:done={scanProgress > 80}>&#x2714; Evaluating gas optimization</div>
							<div class="scan-step" class:done={scanProgress > 90}>&#x2714; QIE ecosystem compatibility</div>
						</div>
					</div>
				{:else if result}
					<!-- SCORE HEADER -->
					<div class="result-score-section">
						<div class="score-ring" style="--score-color: {getScoreColor(result.score)}; --score-pct: {result.score}">
							<svg viewBox="0 0 120 120">
								<circle cx="60" cy="60" r="52" fill="none" stroke="#1a1a2e" stroke-width="8" />
								<circle
									cx="60" cy="60" r="52"
									fill="none"
									stroke={getScoreColor(result.score)}
									stroke-width="8"
									stroke-linecap="round"
									stroke-dasharray={`${result.score * 3.27} 327`}
									transform="rotate(-90 60 60)"
									class="score-circle"
								/>
							</svg>
							<div class="score-value">{result.score}</div>
							<div class="score-label" style="color: {getScoreColor(result.score)}">{getScoreLabel(result.score)}</div>
						</div>
						<div class="score-stats">
							<div class="stat-row">
								<span class="stat-label">Vulnerabilities</span>
								<span class="stat-value" style="color: {result.vulnerabilities.length > 0 ? '#ff6d00' : '#00e676'}">{result.vulnerabilities.length}</span>
							</div>
							<div class="stat-row">
								<span class="stat-label">Gas Issues</span>
								<span class="stat-value">{result.gasIssues.length}</span>
							</div>
							<div class="stat-row">
								<span class="stat-label">Analysis Time</span>
								<span class="stat-value">{result.duration}ms</span>
							</div>
							<div class="severity-breakdown">
								{#each ['Critical', 'High', 'Medium', 'Low'] as sev}
									{@const count = result.vulnerabilities.filter(v => v.severity === sev).length}
									{#if count > 0}
										<span class="sev-badge" style="background: {severityBg[sev]}; color: {severityColors[sev]}">
											{count} {sev}
										</span>
									{/if}
								{/each}
							</div>
						</div>
					</div>

					<!-- CONTRACT STATS -->
					<div class="stats-grid">
						<div class="stat-card"><span class="sc-val">{result.stats.lines}</span><span class="sc-lbl">Lines</span></div>
						<div class="stat-card"><span class="sc-val">{result.stats.functions}</span><span class="sc-lbl">Functions</span></div>
						<div class="stat-card"><span class="sc-val">{result.stats.stateVars}</span><span class="sc-lbl">State Vars</span></div>
						<div class="stat-card"><span class="sc-val">{result.stats.externalCalls}</span><span class="sc-lbl">Ext. Calls</span></div>
						<div class="stat-card"><span class="sc-val">{result.stats.modifiers}</span><span class="sc-lbl">Modifiers</span></div>
						<div class="stat-card">
							<span class="sc-val complexity-{result.stats.complexity.toLowerCase().replace(' ', '-')}">{result.stats.complexity}</span>
							<span class="sc-lbl">Complexity</span>
						</div>
					</div>

					<!-- VULNERABILITIES -->
					{#if result.vulnerabilities.length > 0}
						<div class="section-header">
							<span>&#x1F6A8; Vulnerabilities ({result.vulnerabilities.length})</span>
						</div>
						<div class="vuln-list">
							{#each result.vulnerabilities as vuln, i}
								<button
									class="vuln-card"
									class:selected={selectedVuln?.id === vuln.id && selectedVuln?.line === vuln.line}
									onclick={() => selectedVuln = (selectedVuln?.id === vuln.id && selectedVuln?.line === vuln.line) ? null : vuln}
									style="border-left: 3px solid {severityColors[vuln.severity]}"
								>
									<div class="vuln-header">
										<span class="vuln-sev" style="background: {severityBg[vuln.severity]}; color: {severityColors[vuln.severity]}">{vuln.severity}</span>
										<span class="vuln-id">{vuln.id}</span>
										<span class="vuln-line">Line {vuln.line}</span>
									</div>
									<div class="vuln-name">{vuln.name}</div>
									{#if selectedVuln?.id === vuln.id && selectedVuln?.line === vuln.line}
										<div class="vuln-details">
											<div class="vuln-desc">{vuln.description}</div>
											<div class="vuln-code-block">
												<pre>{vuln.code}</pre>
											</div>
											<div class="vuln-fix">
												<span class="fix-label">&#x1F527; Fix:</span>
												{vuln.fix}
											</div>
											{#if vuln.reference}
												<div class="vuln-ref">Ref: {vuln.reference}</div>
											{/if}
										</div>
									{/if}
								</button>
							{/each}
						</div>
					{/if}

					<!-- GAS ISSUES -->
					{#if result.gasIssues.length > 0}
						<div class="section-header">
							<span>&#x26FD; Gas Optimization ({result.gasIssues.length})</span>
						</div>
						<div class="gas-list">
							{#each result.gasIssues as gas}
								<div class="gas-card">
									<div class="gas-header">
										<span class="gas-line">Line {gas.line}</span>
										<span class="gas-savings">{gas.savings}</span>
									</div>
									<div class="gas-desc">{gas.description}</div>
									<div class="gas-suggestion">{gas.suggestion}</div>
								</div>
							{/each}
						</div>
					{/if}
				{:else}
					<!-- EMPTY STATE -->
					<div class="empty-state">
						<div class="empty-icon">&#x1F9E0;</div>
						<h2>Ready to Analyze</h2>
						<p>Paste a Solidity smart contract on the left, or load a sample contract to see QIE Neural in action.</p>
						<div class="feature-grid">
							<div class="feature">
								<span class="f-icon">&#x1F6E1;</span>
								<span class="f-text">Reentrancy Detection</span>
							</div>
							<div class="feature">
								<span class="f-icon">&#x1F512;</span>
								<span class="f-text">Access Control Audit</span>
							</div>
							<div class="feature">
								<span class="f-icon">&#x1F4B0;</span>
								<span class="f-text">DeFi Exploit Scanning</span>
							</div>
							<div class="feature">
								<span class="f-icon">&#x26A1;</span>
								<span class="f-text">Gas Optimization</span>
							</div>
							<div class="feature">
								<span class="f-icon">&#x1F50D;</span>
								<span class="f-text">25+ Vulnerability Patterns</span>
							</div>
							<div class="feature">
								<span class="f-icon">&#x1F48E;</span>
								<span class="f-text">QIE Chain Compatible</span>
							</div>
						</div>
					</div>
				{/if}
			</div>
		</div>

	{:else if activeTab === 'history'}
		<!-- HISTORY VIEW -->
		<div class="panel history-panel">
			<div class="panel-header">
				<div class="panel-title">
					<span class="panel-icon">&#x1F4CB;</span>
					Analysis History
				</div>
				{#if history.length > 0}
					<button class="btn btn-ghost btn-danger" onclick={() => { clearHistory(); history = []; }}>
						&#x1F5D1; Clear All
					</button>
				{/if}
			</div>
			{#if history.length === 0}
				<div class="empty-state">
					<div class="empty-icon">&#x1F4CB;</div>
					<h2>No History Yet</h2>
					<p>Analyzed contracts will appear here. Your history is stored locally.</p>
				</div>
			{:else}
				<div class="history-list">
					{#each history as entry}
						<div class="history-card">
							<div class="history-top">
								<div class="history-info">
									<span class="history-name">{entry.name}</span>
									<span class="history-date">{new Date(entry.timestamp).toLocaleString()}</span>
								</div>
								<div class="history-score" style="color: {getScoreColor(entry.result.score)}">
									{entry.result.score}/100
								</div>
							</div>
							<div class="history-stats-row">
								<span>{entry.result.vulnerabilities.length} vulnerabilities</span>
								<span>{entry.result.gasIssues.length} gas issues</span>
								<span>{entry.result.stats.lines} lines</span>
							</div>
							<div class="history-actions">
								<button class="btn btn-sm" onclick={() => loadFromHistory(entry)}>&#x1F50D; View</button>
								<button class="btn btn-sm btn-danger" onclick={() => { deleteHistoryEntry(entry.id); history = getHistory(); }}>&#x1F5D1;</button>
							</div>
						</div>
					{/each}
				</div>
			{/if}
		</div>

	{:else if activeTab === 'about'}
		<!-- ABOUT VIEW -->
		<div class="panel about-panel">
			<div class="about-hero">
				<div class="about-logo">
					<svg viewBox="0 0 80 80" fill="none">
						<circle cx="40" cy="40" r="36" stroke="url(#grad2)" stroke-width="3" />
						<path d="M24 40 L40 24 L56 40 L40 56Z" fill="url(#grad2)" opacity="0.3" />
						<path d="M32 40 L40 32 L48 40 L40 48Z" fill="url(#grad2)" />
						<circle cx="40" cy="40" r="6" fill="#00e5ff" />
						<defs>
							<linearGradient id="grad2" x1="0" y1="0" x2="80" y2="80">
								<stop offset="0%" stop-color="#00e5ff" />
								<stop offset="100%" stop-color="#7c4dff" />
							</linearGradient>
						</defs>
					</svg>
				</div>
				<h1>QIE Neural</h1>
				<p class="about-tagline">AI-Powered Smart Contract Security for the QIE Ecosystem</p>
			</div>

			<div class="about-content">
				<div class="about-section">
					<h2>&#x1F3AF; What It Does</h2>
					<p>QIE Neural is an intelligent smart contract security analyzer built specifically for the QIE blockchain ecosystem. It uses pattern-based neural analysis to detect vulnerabilities, suggest fixes, and optimize gas usage in Solidity contracts.</p>
				</div>

				<div class="about-section">
					<h2>&#x1F50D; Detection Capabilities</h2>
					<ul>
						<li><strong>Reentrancy Attacks:</strong> Detects state changes after external calls, missing ReentrancyGuard</li>
						<li><strong>Access Control:</strong> Unprotected selfdestruct, delegatecall, tx.origin misuse, missing modifiers</li>
						<li><strong>Integer Issues:</strong> Overflow/underflow risks, unchecked blocks</li>
						<li><strong>DeFi Exploits:</strong> Flash loan vectors, oracle manipulation, missing slippage protection</li>
						<li><strong>Gas Optimization:</strong> Storage in loops, small uint types, long revert strings</li>
						<li><strong>QIE Integration:</strong> QIE20 compliance, chain ID checks, DEX router compatibility</li>
					</ul>
				</div>

				<div class="about-section">
					<h2>&#x1F48E; QIE Ecosystem Integration</h2>
					<p>Built for the QIE blockchain with specific checks for QIE20 token standards, QIE DEX router patterns, and QIE Wallet compatibility. Ensures your contracts are optimized for the QIE chain.</p>
				</div>

				<div class="about-section">
					<h2>&#x1F6E0; Tech Stack</h2>
					<p>Built with SvelteKit, TypeScript, and highlight.js. Runs entirely client-side with no external API dependencies. Analysis history stored in localStorage.</p>
				</div>

				<div class="about-section credits">
					<p>Built for the <strong>QIE Blockchain Hackathon 2026</strong></p>
					<p>Categories: AI + Web3 | Infrastructure & Tools</p>
				</div>
			</div>
		</div>
	{/if}
</main>

<!-- BACKGROUND EFFECTS -->
<div class="bg-grid"></div>
<div class="bg-glow glow-1"></div>
<div class="bg-glow glow-2"></div>

<style>
	/* ---- BACKGROUND ---- */
	.bg-grid {
		position: fixed;
		top: 0; left: 0; right: 0; bottom: 0;
		background-image: 
			linear-gradient(rgba(0,229,255,0.03) 1px, transparent 1px),
			linear-gradient(90deg, rgba(0,229,255,0.03) 1px, transparent 1px);
		background-size: 60px 60px;
		pointer-events: none;
		z-index: 0;
	}
	.bg-glow {
		position: fixed;
		border-radius: 50%;
		filter: blur(120px);
		pointer-events: none;
		z-index: 0;
	}
	.glow-1 {
		width: 600px; height: 600px;
		background: radial-gradient(circle, rgba(0,229,255,0.08), transparent 70%);
		top: -200px; right: -100px;
	}
	.glow-2 {
		width: 500px; height: 500px;
		background: radial-gradient(circle, rgba(124,77,255,0.06), transparent 70%);
		bottom: -150px; left: -100px;
	}

	/* ---- HEADER ---- */
	.header {
		position: sticky;
		top: 0;
		z-index: 100;
		background: rgba(10,10,15,0.85);
		backdrop-filter: blur(20px);
		border-bottom: 1px solid rgba(0,229,255,0.1);
	}
	.header-inner {
		max-width: 1600px;
		margin: 0 auto;
		padding: 0.75rem 1.5rem;
		display: flex;
		align-items: center;
		gap: 1.5rem;
	}
	.logo {
		display: flex;
		align-items: center;
		gap: 0.75rem;
	}
	.logo-icon svg {
		width: 36px;
		height: 36px;
	}
	.logo-name {
		font-family: 'Space Grotesk', sans-serif;
		font-size: 1.3rem;
		font-weight: 700;
		background: linear-gradient(135deg, #00e5ff, #7c4dff);
		-webkit-background-clip: text;
		-webkit-text-fill-color: transparent;
	}
	.logo-sub {
		display: block;
		font-size: 0.65rem;
		color: #666;
		text-transform: uppercase;
		letter-spacing: 0.1em;
	}
	.nav {
		display: flex;
		gap: 0.25rem;
		margin-left: auto;
	}
	.nav-btn {
		background: transparent;
		border: 1px solid transparent;
		color: #888;
		padding: 0.5rem 1rem;
		border-radius: 8px;
		cursor: pointer;
		font-size: 0.85rem;
		font-family: 'Inter', sans-serif;
		display: flex;
		align-items: center;
		gap: 0.4rem;
		transition: all 0.2s;
	}
	.nav-btn:hover {
		color: #ddd;
		background: rgba(255,255,255,0.05);
	}
	.nav-btn.active {
		color: #00e5ff;
		background: rgba(0,229,255,0.08);
		border-color: rgba(0,229,255,0.2);
	}
	.nav-icon {
		font-size: 0.9rem;
	}
	.badge {
		background: rgba(0,229,255,0.2);
		color: #00e5ff;
		font-size: 0.7rem;
		padding: 0.1rem 0.4rem;
		border-radius: 10px;
		font-weight: 600;
	}
	.header-badge {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		font-size: 0.75rem;
		color: #00e5ff;
		background: rgba(0,229,255,0.06);
		padding: 0.35rem 0.75rem;
		border-radius: 20px;
		border: 1px solid rgba(0,229,255,0.15);
	}
	.pulse-dot {
		width: 6px;
		height: 6px;
		background: #00e5ff;
		border-radius: 50%;
		animation: pulse 2s infinite;
	}
	@keyframes pulse {
		0%, 100% { opacity: 1; transform: scale(1); }
		50% { opacity: 0.5; transform: scale(1.5); }
	}

	/* ---- MAIN ---- */
	.main {
		max-width: 1600px;
		margin: 0 auto;
		padding: 1.25rem 1.5rem 3rem;
		position: relative;
		z-index: 1;
	}

	/* ---- SCANNER LAYOUT ---- */
	.scanner-layout {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 1.25rem;
		min-height: calc(100vh - 140px);
	}

	/* ---- PANELS ---- */
	.panel {
		background: rgba(14,14,22,0.9);
		border: 1px solid rgba(255,255,255,0.06);
		border-radius: 12px;
		overflow: hidden;
	}
	.panel-header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 0.85rem 1rem;
		border-bottom: 1px solid rgba(255,255,255,0.06);
		background: rgba(0,0,0,0.3);
	}
	.panel-title {
		font-family: 'Space Grotesk', sans-serif;
		font-weight: 600;
		font-size: 0.95rem;
		display: flex;
		align-items: center;
		gap: 0.5rem;
	}
	.panel-icon {
		font-size: 1.1rem;
	}
	.panel-actions {
		display: flex;
		gap: 0.5rem;
	}

	/* ---- BUTTONS ---- */
	.btn {
		background: rgba(255,255,255,0.05);
		border: 1px solid rgba(255,255,255,0.1);
		color: #ccc;
		padding: 0.4rem 0.8rem;
		border-radius: 6px;
		cursor: pointer;
		font-size: 0.8rem;
		font-family: 'Inter', sans-serif;
		transition: all 0.2s;
	}
	.btn:hover {
		background: rgba(255,255,255,0.1);
		color: #fff;
	}
	.btn-ghost {
		background: transparent;
		border-color: transparent;
	}
	.btn-ghost:hover {
		background: rgba(255,255,255,0.05);
	}
	.btn-danger:hover {
		background: rgba(255,23,68,0.15);
		border-color: rgba(255,23,68,0.3);
		color: #ff1744;
	}
	.btn-sm {
		padding: 0.3rem 0.6rem;
		font-size: 0.75rem;
	}
	.btn-scan {
		background: linear-gradient(135deg, rgba(0,229,255,0.2), rgba(124,77,255,0.2));
		border: 1px solid rgba(0,229,255,0.3);
		color: #00e5ff;
		padding: 0.6rem 1.5rem;
		font-size: 0.9rem;
		font-weight: 600;
		border-radius: 8px;
	}
	.btn-scan:hover:not(:disabled) {
		background: linear-gradient(135deg, rgba(0,229,255,0.3), rgba(124,77,255,0.3));
		border-color: rgba(0,229,255,0.5);
		box-shadow: 0 0 20px rgba(0,229,255,0.15);
	}
	.btn-scan:disabled {
		opacity: 0.4;
		cursor: not-allowed;
	}

	/* ---- SAMPLES ---- */
	.samples-dropdown {
		border-bottom: 1px solid rgba(255,255,255,0.06);
		background: rgba(0,0,0,0.2);
	}
	.sample-item {
		display: block;
		width: 100%;
		text-align: left;
		background: transparent;
		border: none;
		border-bottom: 1px solid rgba(255,255,255,0.03);
		padding: 0.75rem 1rem;
		cursor: pointer;
		color: #e0e0e8;
		font-family: 'Inter', sans-serif;
		transition: background 0.15s;
	}
	.sample-item:hover {
		background: rgba(0,229,255,0.05);
	}
	.sample-name {
		display: block;
		font-weight: 600;
		font-size: 0.85rem;
	}
	.sample-desc {
		display: block;
		font-size: 0.75rem;
		color: #888;
		margin-top: 0.2rem;
	}

	/* ---- NAME INPUT ---- */
	.name-input-row {
		padding: 0.5rem 1rem;
		border-bottom: 1px solid rgba(255,255,255,0.04);
	}
	.name-input {
		width: 100%;
		background: rgba(255,255,255,0.03);
		border: 1px solid rgba(255,255,255,0.06);
		color: #e0e0e8;
		padding: 0.5rem 0.75rem;
		border-radius: 6px;
		font-family: 'Inter', sans-serif;
		font-size: 0.85rem;
		outline: none;
		transition: border-color 0.2s;
	}
	.name-input:focus {
		border-color: rgba(0,229,255,0.3);
	}
	.name-input::placeholder {
		color: #555;
	}

	/* ---- CODE EDITOR ---- */
	.code-editor-wrapper {
		display: flex;
		flex: 1;
		min-height: 400px;
		max-height: calc(100vh - 340px);
		overflow: auto;
		background: #080812;
	}
	.line-numbers {
		padding: 0.75rem 0;
		min-width: 48px;
		text-align: right;
		user-select: none;
		border-right: 1px solid rgba(255,255,255,0.06);
		background: rgba(0,0,0,0.3);
		position: sticky;
		left: 0;
		z-index: 2;
	}
	.line-num {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.75rem;
		line-height: 1.6;
		padding: 0 0.75rem 0 0.5rem;
		color: #444;
	}
	.line-num.vuln-line {
		color: #ff6d00;
		background: rgba(255,109,0,0.08);
	}
	.line-num.selected-line {
		color: #ff1744;
		background: rgba(255,23,68,0.15);
	}
	.code-area-container {
		flex: 1;
		position: relative;
	}
	.code-highlight, .code-textarea {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.8rem;
		line-height: 1.6;
		padding: 0.75rem 1rem;
		white-space: pre;
		tab-size: 4;
	}
	.code-highlight {
		position: absolute;
		top: 0; left: 0; right: 0;
		pointer-events: none;
		color: #e0e0e8;
		overflow: hidden;
	}
	.code-textarea {
		width: 100%;
		min-height: 100%;
		background: transparent;
		border: none;
		color: transparent;
		caret-color: #00e5ff;
		resize: none;
		outline: none;
		position: relative;
		z-index: 1;
	}
	.code-textarea::placeholder {
		color: #333;
	}

	/* highlight.js token colors */
	.code-highlight :global(.hljs-keyword) { color: #c792ea; }
	.code-highlight :global(.hljs-string) { color: #c3e88d; }
	.code-highlight :global(.hljs-number) { color: #f78c6c; }
	.code-highlight :global(.hljs-comment) { color: #546e7a; font-style: italic; }
	.code-highlight :global(.hljs-function) { color: #82aaff; }
	.code-highlight :global(.hljs-title) { color: #ffcb6b; }
	.code-highlight :global(.hljs-params) { color: #89ddff; }
	.code-highlight :global(.hljs-built_in) { color: #82aaff; }
	.code-highlight :global(.hljs-literal) { color: #ff5370; }
	.code-highlight :global(.hljs-type) { color: #ffcb6b; }
	.code-highlight :global(.hljs-attr) { color: #ffcb6b; }

	/* ---- EDITOR FOOTER ---- */
	.editor-footer {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 0.75rem 1rem;
		border-top: 1px solid rgba(255,255,255,0.06);
		background: rgba(0,0,0,0.2);
	}
	.line-count {
		font-size: 0.75rem;
		color: #666;
		font-family: 'JetBrains Mono', monospace;
	}

	/* ---- PROGRESS BAR ---- */
	.progress-bar {
		height: 3px;
		background: rgba(0,229,255,0.1);
	}
	.progress-fill {
		height: 100%;
		background: linear-gradient(90deg, #00e5ff, #7c4dff);
		transition: width 0.15s ease;
		border-radius: 0 2px 2px 0;
	}

	/* ---- SCANNING ANIMATION ---- */
	.scanning-overlay {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		padding: 3rem 2rem;
		min-height: 400px;
	}
	.scan-animation {
		position: relative;
		width: 120px;
		height: 120px;
		margin-bottom: 1.5rem;
	}
	.scan-ring {
		position: absolute;
		inset: 0;
		border: 2px solid rgba(0,229,255,0.2);
		border-top-color: #00e5ff;
		border-radius: 50%;
		animation: spin 1.5s linear infinite;
	}
	.ring-2 {
		inset: 10px;
		border-color: rgba(124,77,255,0.2);
		border-top-color: #7c4dff;
		animation-duration: 2s;
		animation-direction: reverse;
	}
	.ring-3 {
		inset: 20px;
		border-color: rgba(0,229,255,0.15);
		border-top-color: #00e5ff;
		animation-duration: 2.5s;
	}
	@keyframes spin {
		to { transform: rotate(360deg); }
	}
	.scan-icon {
		position: absolute;
		inset: 0;
		display: flex;
		align-items: center;
		justify-content: center;
		font-size: 2rem;
		animation: float 2s ease-in-out infinite;
	}
	@keyframes float {
		0%, 100% { transform: translateY(0); }
		50% { transform: translateY(-5px); }
	}
	.scan-text {
		font-family: 'Space Grotesk', sans-serif;
		font-size: 1.2rem;
		font-weight: 600;
		color: #e0e0e8;
		margin-bottom: 0.5rem;
	}
	.scan-sub {
		font-size: 0.85rem;
		color: #888;
		margin-bottom: 2rem;
	}
	.scan-steps {
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
		width: 100%;
		max-width: 320px;
	}
	.scan-step {
		font-size: 0.8rem;
		color: #555;
		padding: 0.35rem 0.75rem;
		border-radius: 6px;
		transition: all 0.3s;
	}
	.scan-step.done {
		color: #00e5ff;
		background: rgba(0,229,255,0.05);
	}

	/* ---- RESULTS: SCORE ---- */
	.result-score-section {
		display: flex;
		align-items: center;
		gap: 1.5rem;
		padding: 1.5rem;
		border-bottom: 1px solid rgba(255,255,255,0.06);
	}
	.score-ring {
		position: relative;
		width: 120px;
		height: 120px;
		flex-shrink: 0;
	}
	.score-ring svg {
		width: 100%;
		height: 100%;
	}
	.score-circle {
		transition: stroke-dasharray 1s ease;
	}
	.score-value {
		position: absolute;
		top: 50%;
		left: 50%;
		transform: translate(-50%, -60%);
		font-family: 'Space Grotesk', sans-serif;
		font-size: 2rem;
		font-weight: 700;
		color: #fff;
	}
	.score-label {
		position: absolute;
		top: 50%;
		left: 50%;
		transform: translate(-50%, 60%);
		font-size: 0.7rem;
		font-weight: 600;
		text-transform: uppercase;
		letter-spacing: 0.05em;
	}
	.score-stats {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
	}
	.stat-row {
		display: flex;
		justify-content: space-between;
		align-items: center;
	}
	.stat-label {
		font-size: 0.82rem;
		color: #888;
	}
	.stat-value {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.85rem;
		font-weight: 600;
		color: #e0e0e8;
	}
	.severity-breakdown {
		display: flex;
		gap: 0.4rem;
		margin-top: 0.5rem;
		flex-wrap: wrap;
	}
	.sev-badge {
		font-size: 0.7rem;
		font-weight: 600;
		padding: 0.2rem 0.6rem;
		border-radius: 4px;
	}

	/* ---- STATS GRID ---- */
	.stats-grid {
		display: grid;
		grid-template-columns: repeat(3, 1fr);
		gap: 0.5rem;
		padding: 1rem;
		border-bottom: 1px solid rgba(255,255,255,0.06);
	}
	.stat-card {
		background: rgba(255,255,255,0.02);
		border: 1px solid rgba(255,255,255,0.04);
		border-radius: 8px;
		padding: 0.6rem;
		text-align: center;
	}
	.sc-val {
		display: block;
		font-family: 'Space Grotesk', sans-serif;
		font-size: 1.1rem;
		font-weight: 700;
		color: #e0e0e8;
	}
	.sc-lbl {
		display: block;
		font-size: 0.65rem;
		color: #666;
		text-transform: uppercase;
		letter-spacing: 0.05em;
		margin-top: 0.15rem;
	}
	.complexity-low { color: #00e676; }
	.complexity-medium { color: #ffc400; }
	.complexity-high { color: #ff6d00; }
	.complexity-very-high { color: #ff1744; }

	/* ---- SECTION HEADERS ---- */
	.section-header {
		padding: 0.75rem 1rem;
		font-family: 'Space Grotesk', sans-serif;
		font-size: 0.9rem;
		font-weight: 600;
		border-bottom: 1px solid rgba(255,255,255,0.06);
		background: rgba(0,0,0,0.2);
	}

	/* ---- VULNERABILITIES ---- */
	.vuln-list {
		max-height: 500px;
		overflow-y: auto;
	}
	.vuln-card {
		display: block;
		width: 100%;
		text-align: left;
		background: transparent;
		border: none;
		border-bottom: 1px solid rgba(255,255,255,0.04);
		padding: 0.75rem 1rem;
		cursor: pointer;
		color: #e0e0e8;
		font-family: 'Inter', sans-serif;
		transition: background 0.15s;
	}
	.vuln-card:hover {
		background: rgba(255,255,255,0.02);
	}
	.vuln-card.selected {
		background: rgba(255,255,255,0.04);
	}
	.vuln-header {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		margin-bottom: 0.3rem;
	}
	.vuln-sev {
		font-size: 0.65rem;
		font-weight: 700;
		padding: 0.15rem 0.5rem;
		border-radius: 4px;
		text-transform: uppercase;
		letter-spacing: 0.03em;
	}
	.vuln-id {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.7rem;
		color: #666;
	}
	.vuln-line {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.7rem;
		color: #888;
		margin-left: auto;
	}
	.vuln-name {
		font-weight: 600;
		font-size: 0.85rem;
	}
	.vuln-details {
		margin-top: 0.75rem;
		padding-top: 0.75rem;
		border-top: 1px solid rgba(255,255,255,0.06);
	}
	.vuln-desc {
		font-size: 0.8rem;
		color: #aaa;
		line-height: 1.5;
		margin-bottom: 0.75rem;
	}
	.vuln-code-block {
		background: #080812;
		border: 1px solid rgba(255,255,255,0.06);
		border-radius: 6px;
		padding: 0.75rem;
		margin-bottom: 0.75rem;
		overflow-x: auto;
	}
	.vuln-code-block pre {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.75rem;
		line-height: 1.5;
		color: #e0e0e8;
		white-space: pre;
	}
	.vuln-fix {
		font-size: 0.8rem;
		color: #00e676;
		background: rgba(0,230,118,0.06);
		border: 1px solid rgba(0,230,118,0.1);
		border-radius: 6px;
		padding: 0.6rem 0.75rem;
		line-height: 1.5;
		margin-bottom: 0.5rem;
	}
	.fix-label {
		font-weight: 600;
	}
	.vuln-ref {
		font-size: 0.7rem;
		color: #666;
		font-family: 'JetBrains Mono', monospace;
	}

	/* ---- GAS ISSUES ---- */
	.gas-list {
		max-height: 300px;
		overflow-y: auto;
	}
	.gas-card {
		padding: 0.75rem 1rem;
		border-bottom: 1px solid rgba(255,255,255,0.04);
	}
	.gas-header {
		display: flex;
		justify-content: space-between;
		margin-bottom: 0.3rem;
	}
	.gas-line {
		font-family: 'JetBrains Mono', monospace;
		font-size: 0.7rem;
		color: #888;
	}
	.gas-savings {
		font-size: 0.7rem;
		color: #00e5ff;
		background: rgba(0,229,255,0.08);
		padding: 0.1rem 0.4rem;
		border-radius: 3px;
	}
	.gas-desc {
		font-size: 0.8rem;
		color: #aaa;
		margin-bottom: 0.3rem;
	}
	.gas-suggestion {
		font-size: 0.78rem;
		color: #69f0ae;
	}

	/* ---- EMPTY STATE ---- */
	.empty-state {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		padding: 3rem 2rem;
		min-height: 400px;
		text-align: center;
	}
	.empty-icon {
		font-size: 3.5rem;
		margin-bottom: 1rem;
		opacity: 0.7;
	}
	.empty-state h2 {
		font-family: 'Space Grotesk', sans-serif;
		font-size: 1.3rem;
		margin-bottom: 0.5rem;
		color: #e0e0e8;
	}
	.empty-state p {
		font-size: 0.9rem;
		color: #888;
		max-width: 400px;
		line-height: 1.5;
		margin-bottom: 2rem;
	}
	.feature-grid {
		display: grid;
		grid-template-columns: repeat(2, 1fr);
		gap: 0.75rem;
		width: 100%;
		max-width: 400px;
	}
	.feature {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		padding: 0.6rem 0.75rem;
		background: rgba(255,255,255,0.02);
		border: 1px solid rgba(255,255,255,0.06);
		border-radius: 8px;
	}
	.f-icon {
		font-size: 1rem;
	}
	.f-text {
		font-size: 0.78rem;
		color: #aaa;
	}

	/* ---- SPINNER ---- */
	.spinner {
		display: inline-block;
		width: 14px;
		height: 14px;
		border: 2px solid rgba(0,229,255,0.3);
		border-top-color: #00e5ff;
		border-radius: 50%;
		animation: spin 0.8s linear infinite;
		margin-right: 0.3rem;
		vertical-align: middle;
	}

	/* ---- RESULTS PANEL ---- */
	.results-panel {
		overflow-y: auto;
		max-height: calc(100vh - 120px);
	}

	/* ---- HISTORY ---- */
	.history-panel {
		max-width: 900px;
		margin: 0 auto;
	}
	.history-list {
		padding: 0.5rem;
	}
	.history-card {
		background: rgba(255,255,255,0.02);
		border: 1px solid rgba(255,255,255,0.06);
		border-radius: 10px;
		padding: 1rem;
		margin-bottom: 0.75rem;
		transition: border-color 0.2s;
	}
	.history-card:hover {
		border-color: rgba(0,229,255,0.2);
	}
	.history-top {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		margin-bottom: 0.5rem;
	}
	.history-name {
		font-weight: 600;
		font-size: 0.95rem;
	}
	.history-date {
		display: block;
		font-size: 0.75rem;
		color: #666;
		margin-top: 0.2rem;
	}
	.history-score {
		font-family: 'Space Grotesk', sans-serif;
		font-size: 1.3rem;
		font-weight: 700;
	}
	.history-stats-row {
		display: flex;
		gap: 1rem;
		font-size: 0.78rem;
		color: #888;
		margin-bottom: 0.75rem;
	}
	.history-actions {
		display: flex;
		gap: 0.5rem;
	}

	/* ---- ABOUT ---- */
	.about-panel {
		max-width: 800px;
		margin: 0 auto;
	}
	.about-hero {
		text-align: center;
		padding: 3rem 2rem 2rem;
		border-bottom: 1px solid rgba(255,255,255,0.06);
	}
	.about-logo svg {
		width: 80px;
		height: 80px;
		margin-bottom: 1rem;
	}
	.about-hero h1 {
		font-family: 'Space Grotesk', sans-serif;
		font-size: 2rem;
		background: linear-gradient(135deg, #00e5ff, #7c4dff);
		-webkit-background-clip: text;
		-webkit-text-fill-color: transparent;
		margin-bottom: 0.5rem;
	}
	.about-tagline {
		color: #888;
		font-size: 1rem;
	}
	.about-content {
		padding: 2rem;
	}
	.about-section {
		margin-bottom: 2rem;
	}
	.about-section h2 {
		font-family: 'Space Grotesk', sans-serif;
		font-size: 1.15rem;
		margin-bottom: 0.75rem;
		color: #e0e0e8;
	}
	.about-section p {
		font-size: 0.9rem;
		color: #aaa;
		line-height: 1.6;
	}
	.about-section ul {
		list-style: none;
		padding: 0;
	}
	.about-section li {
		font-size: 0.85rem;
		color: #aaa;
		padding: 0.4rem 0;
		padding-left: 1.2rem;
		position: relative;
		line-height: 1.5;
	}
	.about-section li::before {
		content: '>';
		position: absolute;
		left: 0;
		color: #00e5ff;
		font-family: 'JetBrains Mono', monospace;
		font-weight: bold;
	}
	.about-section li strong {
		color: #e0e0e8;
	}
	.credits {
		text-align: center;
		padding-top: 2rem;
		border-top: 1px solid rgba(255,255,255,0.06);
	}
	.credits p {
		margin-bottom: 0.3rem;
	}
	.credits strong {
		color: #00e5ff;
	}

	/* ---- RESPONSIVE ---- */
	@media (max-width: 1024px) {
		.scanner-layout {
			grid-template-columns: 1fr;
		}
		.header-badge {
			display: none;
		}
	}
	@media (max-width: 640px) {
		.header-inner {
			padding: 0.5rem 1rem;
			flex-wrap: wrap;
		}
		.nav {
			order: 3;
			width: 100%;
			justify-content: center;
		}
		.main {
			padding: 0.75rem;
		}
		.feature-grid {
			grid-template-columns: 1fr;
		}
		.stats-grid {
			grid-template-columns: repeat(2, 1fr);
		}
	}
</style>
