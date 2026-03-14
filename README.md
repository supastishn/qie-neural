# QIE Neural - AI Smart Contract Security Analyzer

AI-powered smart contract vulnerability scanner built for the **QIE Blockchain Hackathon 2026**.

## Live Demo

[riven-qie-neural.surge.sh](https://riven-qie-neural.surge.sh)

## What It Does

QIE Neural analyzes Solidity smart contracts for security vulnerabilities, gas optimization opportunities, and QIE ecosystem compatibility. No external APIs required: all analysis runs client-side using pattern-based neural detection.

## Features

- **25+ Vulnerability Patterns**: Reentrancy, access control, integer overflow, unchecked calls, DeFi exploits
- **Severity Ratings**: Critical / High / Medium / Low with color-coded visual reports
- **Code Annotation**: Line-by-line vulnerability markers in the editor
- **Fix Suggestions**: Actionable remediation for every detected issue
- **Gas Optimization**: Identifies expensive patterns with estimated savings
- **QIE Integration**: Checks for QIE20 compliance, chain ID compatibility, DEX router patterns
- **Analysis History**: Locally stored history of all analyzed contracts
- **Sample Contracts**: Pre-loaded examples including vulnerable vault, secure token, and QIE DEX router

## Detection Categories

| Category | Patterns |
|----------|----------|
| Reentrancy | State after call, missing guards, withdrawal patterns |
| Access Control | Unprotected selfdestruct/delegatecall, tx.origin, missing modifiers |
| Integer Issues | Pre-0.8.0 overflow, unchecked blocks |
| External Calls | Unchecked call/send, unsafe ERC20 transfer |
| DeFi Exploits | Flash loan vectors, oracle manipulation, missing slippage |
| Logic | Timestamp dependence, weak randomness, front-running, DoS |
| QIE-Specific | QIE20 compliance, chain ID, DEX compatibility |
| Gas | Storage in loops, uint sizing, revert strings, increment patterns |

## Tech Stack

- SvelteKit + TypeScript
- highlight.js for Solidity syntax highlighting
- Client-side analysis engine (no API dependencies)
- localStorage for history persistence
- Static deployment via Surge.sh

## Hackathon Categories

- **AI + Web3**: Neural pattern analysis for smart contract security
- **Infrastructure & Tools**: Developer tooling for the QIE ecosystem

## How It Works

1. Paste or upload Solidity code
2. Click "Analyze Contract"
3. Neural engine scans 25+ vulnerability patterns with context-aware detection
4. Results show severity-rated findings with exact line numbers and fix suggestions
5. Contract receives a safety score (0-100)

## Running Locally

```bash
npm install
npm run dev
```

## Building

```bash
npm run build
```

## License

MIT
