// QIE Neural - Smart Contract Security Analysis Engine
// Pattern-based vulnerability detection for Solidity contracts

export interface Vulnerability {
	id: string;
	name: string;
	severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
	category: string;
	description: string;
	line: number;
	endLine?: number;
	column?: number;
	code: string;
	fix: string;
	reference?: string;
}

export interface AnalysisResult {
	score: number;
	vulnerabilities: Vulnerability[];
	gasIssues: GasIssue[];
	stats: ContractStats;
	timestamp: number;
	duration: number;
}

export interface GasIssue {
	description: string;
	line: number;
	suggestion: string;
	savings: string;
}

export interface ContractStats {
	lines: number;
	functions: number;
	modifiers: number;
	events: number;
	stateVars: number;
	externalCalls: number;
	complexity: 'Low' | 'Medium' | 'High' | 'Very High';
}

interface PatternRule {
	id: string;
	name: string;
	severity: Vulnerability['severity'];
	category: string;
	pattern: RegExp;
	description: string;
	fix: string;
	reference?: string;
	// If true, absence of this pattern in a relevant context is the vulnerability
	inverse?: boolean;
	// Additional context check
	contextCheck?: (code: string, match: RegExpExecArray) => boolean;
}

// ---- VULNERABILITY PATTERNS ----

const VULNERABILITY_PATTERNS: PatternRule[] = [
	// CRITICAL: Reentrancy
	{
		id: 'REEN-001',
		name: 'Reentrancy Vulnerability',
		severity: 'Critical',
		category: 'Reentrancy',
		pattern: /\.call\{.*?value\s*:.*?\}\s*\(\s*["']?\s*["']?\s*\)/g,
		description: 'External call with value transfer before state update. An attacker contract can re-enter this function before state changes take effect, draining funds.',
		fix: 'Apply the Checks-Effects-Interactions pattern: update all state variables BEFORE making external calls. Consider using ReentrancyGuard from OpenZeppelin.',
		reference: 'SWC-107',
		contextCheck: (code, match) => {
			const idx = match.index;
			const before = code.substring(Math.max(0, idx - 500), idx);
			const after = code.substring(idx, Math.min(code.length, idx + 300));
			// Check if state update happens AFTER the call (bad pattern)
			const hasStateAfter = /\b\w+\s*[\-\+]?=\s*/.test(after);
			const hasNonReentrantBefore = /nonReentrant|ReentrancyGuard/.test(before);
			return hasStateAfter && !hasNonReentrantBefore;
		}
	},
	{
		id: 'REEN-002',
		name: 'State Change After External Call',
		severity: 'Critical',
		category: 'Reentrancy',
		pattern: /\.call\{.*?\}\(.*?\)[\s\S]{0,200}?\b(balances|balance|amounts?|deposits?|shares?|stakes?)\s*\[.*?\]\s*[-+]?=/g,
		description: 'State variable modified after an external call. This is the classic reentrancy pattern that led to the DAO hack.',
		fix: 'Move the state update before the external call. Follow Checks-Effects-Interactions pattern.',
		reference: 'SWC-107'
	},
	{
		id: 'REEN-003',
		name: 'Transfer Without Reentrancy Guard',
		severity: 'High',
		category: 'Reentrancy',
		pattern: /function\s+\w*(?:withdraw|claim|redeem|exit)\w*\s*\([^)]*\)[^{]*\{(?:(?!nonReentrant)[\s\S])*?\.call\{/g,
		description: 'Withdrawal/claim function makes external calls without ReentrancyGuard modifier.',
		fix: 'Add the nonReentrant modifier from OpenZeppelin ReentrancyGuard to all functions that transfer ETH or tokens.',
		reference: 'SWC-107'
	},

	// CRITICAL: Access Control
	{
		id: 'AC-001',
		name: 'Unprotected selfdestruct',
		severity: 'Critical',
		category: 'Access Control',
		pattern: /selfdestruct\s*\(/g,
		description: 'selfdestruct can permanently destroy the contract and send remaining ETH to an address. If unprotected, anyone can destroy the contract.',
		fix: 'Add onlyOwner or equivalent access control modifier. Better yet, avoid selfdestruct entirely as it is deprecated in newer EVM versions.',
		reference: 'SWC-106',
		contextCheck: (code, match) => {
			const idx = match.index;
			const funcStart = code.lastIndexOf('function', idx);
			const segment = code.substring(funcStart, idx);
			return !/onlyOwner|onlyAdmin|require\s*\(\s*msg\.sender/.test(segment);
		}
	},
	{
		id: 'AC-002',
		name: 'Unprotected delegatecall',
		severity: 'Critical',
		category: 'Access Control',
		pattern: /\.delegatecall\s*\(/g,
		description: 'delegatecall executes code in the context of the calling contract. If the target address is user-controlled, an attacker can execute arbitrary code with this contract\'s storage.',
		fix: 'Ensure the delegatecall target is a trusted, immutable address. Add strict access control. Never allow user-supplied addresses for delegatecall.',
		reference: 'SWC-112',
		contextCheck: (code, match) => {
			const idx = match.index;
			const funcStart = code.lastIndexOf('function', idx);
			const segment = code.substring(funcStart, idx);
			return !/onlyOwner|onlyAdmin|onlyProxy/.test(segment);
		}
	},
	{
		id: 'AC-003',
		name: 'tx.origin Authentication',
		severity: 'High',
		category: 'Access Control',
		pattern: /require\s*\(\s*tx\.origin\s*==|tx\.origin\s*==\s*owner/g,
		description: 'Using tx.origin for authentication is vulnerable to phishing attacks. If a user calls a malicious contract, that contract can call yours and tx.origin will still be the user.',
		fix: 'Replace tx.origin with msg.sender for authentication checks.',
		reference: 'SWC-115'
	},
	{
		id: 'AC-004',
		name: 'Missing Access Control on Critical Function',
		severity: 'High',
		category: 'Access Control',
		pattern: /function\s+(?:set|update|change|modify|configure|toggle|pause|unpause|upgrade|migrate)\w*\s*\([^)]*\)\s*(?:external|public)(?!\s+view|\s+pure)[^{]*\{/g,
		description: 'Administrative function (set/update/change/configure/pause/upgrade) is public/external without apparent access control.',
		fix: 'Add onlyOwner, onlyRole, or custom access control modifier to restrict who can call administrative functions.',
		reference: 'SWC-105',
		contextCheck: (code, match) => {
			const funcHeader = match[0];
			return !/onlyOwner|onlyAdmin|onlyRole|require\s*\(\s*msg\.sender|_checkRole|hasRole/.test(funcHeader);
		}
	},

	// HIGH: Integer Issues
	{
		id: 'INT-001',
		name: 'Unchecked Arithmetic (pre-0.8.0)',
		severity: 'High',
		category: 'Integer Overflow/Underflow',
		pattern: /pragma\s+solidity\s+[\^~>=<]*\s*0\.[0-7]\./g,
		description: 'Solidity version before 0.8.0 does not have built-in overflow/underflow protection. Arithmetic operations can silently wrap around.',
		fix: 'Upgrade to Solidity ^0.8.0 for built-in overflow checks, or use SafeMath library for all arithmetic operations.',
		reference: 'SWC-101'
	},
	{
		id: 'INT-002',
		name: 'Unchecked Block',
		severity: 'Medium',
		category: 'Integer Overflow/Underflow',
		pattern: /unchecked\s*\{[\s\S]*?[\+\-\*]\s*[\s\S]*?\}/g,
		description: 'Code inside unchecked blocks bypasses Solidity 0.8+ overflow protection. Ensure this is intentional and values cannot overflow.',
		fix: 'Verify that all arithmetic inside unchecked blocks cannot overflow/underflow. Add explicit bounds checks if needed. Only use unchecked for gas optimization when overflow is mathematically impossible.',
		reference: 'SWC-101'
	},

	// HIGH: External Calls
	{
		id: 'EXT-001',
		name: 'Unchecked External Call Return Value',
		severity: 'High',
		category: 'Unchecked External Calls',
		pattern: /\.call\{.*?\}\(.*?\)\s*;/g,
		description: 'Low-level call return value is not checked. If the call fails, execution continues silently, potentially leaving the contract in an inconsistent state.',
		fix: 'Always check the return value: (bool success, ) = addr.call{...}(""); require(success, "Call failed");',
		reference: 'SWC-104',
		contextCheck: (code, match) => {
			const idx = match.index;
			const before = code.substring(Math.max(0, idx - 80), idx);
			return !/\(bool\s+\w+\s*,/.test(before) && !/require/.test(before);
		}
	},
	{
		id: 'EXT-002',
		name: 'Unchecked send()',
		severity: 'High',
		category: 'Unchecked External Calls',
		pattern: /\.send\s*\([^)]*\)\s*;/g,
		description: 'send() returns false on failure but the return value is not checked. Failed sends will be silently ignored.',
		fix: 'Check the return value: require(addr.send(amount), "Send failed"); Or better, use call{value: amount}("") with proper checks.',
		reference: 'SWC-104',
		contextCheck: (code, match) => {
			const idx = match.index;
			const before = code.substring(Math.max(0, idx - 60), idx);
			return !/require|if\s*\(|bool\s+\w+\s*=/.test(before);
		}
	},
	{
		id: 'EXT-003',
		name: 'Unchecked transfer() with Token',
		severity: 'Medium',
		category: 'Unchecked External Calls',
		pattern: /IERC20|ERC20[\s\S]{0,200}?\.transfer\s*\([^)]+\)\s*;/g,
		description: 'Some ERC20 tokens (like USDT) do not return a boolean on transfer. Using transfer() directly may fail silently.',
		fix: 'Use SafeERC20 from OpenZeppelin: safeTransfer() handles non-standard tokens correctly.',
		reference: 'SWC-104'
	},

	// HIGH: DeFi-Specific
	{
		id: 'DEFI-001',
		name: 'Flash Loan Attack Vector',
		severity: 'High',
		category: 'DeFi Exploit',
		pattern: /(?:getReserves|balanceOf|totalSupply)\s*\([^)]*\)[\s\S]{0,300}?(?:price|rate|ratio|value|amount)/gi,
		description: 'Price or value calculation uses on-chain spot reserves/balances. This is vulnerable to flash loan manipulation: an attacker can temporarily skew reserves in a single transaction.',
		fix: 'Use time-weighted average prices (TWAP) from oracle contracts, or Chainlink price feeds. Never derive prices from spot pool balances.',
	},
	{
		id: 'DEFI-002',
		name: 'Oracle Manipulation Risk',
		severity: 'High',
		category: 'DeFi Exploit',
		pattern: /(?:getPrice|latestAnswer|getRate)\s*\([^)]*\)(?![\s\S]{0,200}?(?:staleness|updatedAt|roundId|heartbeat))/g,
		description: 'Oracle price feed used without staleness checks. Stale prices from a paused or compromised oracle can be exploited.',
		fix: 'Always check oracle freshness: verify roundId, updatedAt, answeredInRound. Set a maximum staleness threshold (e.g., 1 hour).',
	},
	{
		id: 'DEFI-003',
		name: 'Missing Slippage Protection',
		severity: 'High',
		category: 'DeFi Exploit',
		pattern: /(?:swap|exchange|trade)\w*\s*\([^)]*\)[^{]*\{(?:(?!minAmount|minOut|amountOutMin|deadline|slippage)[\s\S]){0,500}\}/g,
		description: 'Swap/exchange function without slippage protection parameters. Users can be sandwiched by MEV bots.',
		fix: 'Add minAmountOut parameter and deadline check. Let users specify minimum acceptable output amount.',
	},

	// MEDIUM: Logic Issues
	{
		id: 'LOGIC-001',
		name: 'Timestamp Dependence',
		severity: 'Medium',
		category: 'Logic',
		pattern: /block\.timestamp\s*(?:[<>=!]+|[\+\-\*\/])/g,
		description: 'Using block.timestamp for critical logic. Miners can manipulate timestamps by ~15 seconds.',
		fix: 'Do not rely on block.timestamp for precise timing. For randomness, use Chainlink VRF. For time-sensitive operations, allow a tolerance window.',
		reference: 'SWC-116'
	},
	{
		id: 'LOGIC-002',
		name: 'Weak Randomness',
		severity: 'High',
		category: 'Logic',
		pattern: /keccak256\s*\(\s*abi\.encode(?:Packed)?\s*\([^)]*(?:block\.|msg\.|tx\.)/g,
		description: 'Using block variables (timestamp, difficulty, number) or msg/tx data for randomness. Miners can predict or manipulate these values.',
		fix: 'Use Chainlink VRF or commit-reveal schemes for randomness. On-chain block data is never truly random.',
		reference: 'SWC-120'
	},
	{
		id: 'LOGIC-003',
		name: 'Front-running Vulnerability',
		severity: 'Medium',
		category: 'Logic',
		pattern: /function\s+\w*(?:approve|bid|buy|claim|mint)\w*\s*\([^)]*\)\s*(?:external|public)[^{]*\{(?:(?!commit|reveal|deadline|nonce)[\s\S]){0,300}/g,
		description: 'Public transaction that may be vulnerable to front-running. Approve/bid/buy patterns are common targets for MEV bots monitoring the mempool.',
		fix: 'Implement commit-reveal scheme, use a deadline parameter, or integrate with Flashbots Protect for private transactions.',
	},
	{
		id: 'LOGIC-004',
		name: 'DoS with Block Gas Limit',
		severity: 'Medium',
		category: 'Logic',
		pattern: /for\s*\(\s*(?:uint|int)\w*\s+\w+\s*=\s*\d+\s*;\s*\w+\s*<\s*\w+\.length\s*;/g,
		description: 'Loop iterates over a dynamic array. If the array grows too large, the transaction may exceed the block gas limit and always revert.',
		fix: 'Implement pagination or set a maximum iteration count. Use pull-over-push patterns for distributions.',
		reference: 'SWC-128'
	},

	// MEDIUM: Visibility & State
	{
		id: 'VIS-001',
		name: 'Default Visibility',
		severity: 'Medium',
		category: 'Visibility',
		pattern: /function\s+\w+\s*\([^)]*\)\s*(?:(?!public|private|internal|external|view|pure|payable|virtual|override|returns)\w+\s+)*(?:returns|{)/g,
		description: 'Function has no explicit visibility specifier. In older Solidity, default is public.',
		fix: 'Always specify visibility: public, external, internal, or private. Prefer external for functions not called internally.',
		reference: 'SWC-100'
	},
	{
		id: 'VIS-002',
		name: 'Floating Pragma',
		severity: 'Low',
		category: 'Best Practice',
		pattern: /pragma\s+solidity\s+\^/g,
		description: 'Floating pragma (^) allows compilation with future versions that may introduce breaking changes or new bugs.',
		fix: 'Lock the pragma to a specific version for deployment: pragma solidity 0.8.20; Use ^ only during development.',
		reference: 'SWC-103'
	},

	// LOW: Gas & Best Practices
	{
		id: 'GAS-001',
		name: 'State Variable in Loop',
		severity: 'Low',
		category: 'Gas Optimization',
		pattern: /for\s*\([^)]*\)\s*\{[\s\S]*?(?:storage|balances|mapping)\s*\[[^\]]+\]\s*(?:\+|-|=)/g,
		description: 'Storage read/write inside a loop is very expensive. Each SSTORE costs 5000-20000 gas.',
		fix: 'Cache storage values in memory variables before the loop. Write back to storage once after the loop.',
	},

	// QIE-Specific
	{
		id: 'QIE-001',
		name: 'Missing QIE Token Standard Compliance',
		severity: 'Medium',
		category: 'QIE Integration',
		pattern: /contract\s+\w+(?:\s+is\s+[^{]+)?\s*\{(?:(?!IQIE|QIEToken|QIE20)[\s\S])*?(?:transfer|approve|mint)\s*\(/g,
		description: 'Contract implements token operations but does not reference QIE token standards. For QIE ecosystem compatibility, ensure compliance with QIE20 token interface.',
		fix: 'Import and implement IQIE20 interface for token contracts deployed on QIE chain. Ensure compatibility with QIE Wallet and QIE DEX.',
	},
	{
		id: 'QIE-002',
		name: 'Hardcoded Chain ID',
		severity: 'Medium',
		category: 'QIE Integration',
		pattern: /chainId\s*(?:==|!=)\s*(?:1|56|137|42161|10|8453|43114)\b/g,
		description: 'Hardcoded chain ID for other networks. Will not work on QIE chain. Multi-chain contracts should dynamically check chain ID.',
		fix: 'Use block.chainid dynamically or add QIE chain ID to the supported chains list.',
	},
	{
		id: 'QIE-003',
		name: 'Non-QIE DEX Integration',
		severity: 'Low',
		category: 'QIE Integration',
		pattern: /IUniswapV2Router|IPancakeRouter|ISushiSwapRouter/g,
		description: 'Contract integrates with non-QIE DEX routers. For QIE ecosystem, use QIE DEX router interfaces.',
		fix: 'Replace with QIE DEX router interface for native QIE chain deployment. Keep cross-chain routers if multi-chain support is needed.',
	}
];

// ---- GAS OPTIMIZATION PATTERNS ----

const GAS_PATTERNS: { pattern: RegExp; description: string; suggestion: string; savings: string }[] = [
	{
		pattern: /uint8|uint16|uint32|uint64|uint128/g,
		description: 'Small uint types (uint8-uint128) are not always cheaper than uint256. EVM operates on 256-bit words.',
		suggestion: 'Use uint256 for single storage variables. Smaller types only save gas when packed in structs.',
		savings: '~200 gas per operation'
	},
	{
		pattern: /string\s+(?:public|private|internal)\s+\w+\s*=/g,
		description: 'String storage is expensive. Each 32-byte slot costs ~20,000 gas to write.',
		suggestion: 'Use bytes32 for strings under 32 characters. Use events for data that only needs to be read off-chain.',
		savings: '~5,000-15,000 gas'
	},
	{
		pattern: /\.length/g,
		description: 'Array .length accessed in loop condition is re-read from storage each iteration.',
		suggestion: 'Cache array length in a local variable: uint len = arr.length; for (uint i; i < len;)',
		savings: '~100 gas per iteration'
	},
	{
		pattern: /require\s*\([^,]+,\s*"[^"]{33,}"/g,
		description: 'Long revert strings (>32 chars) consume extra gas for deployment and execution.',
		suggestion: 'Use custom errors (error InsufficientBalance()) instead of require strings. Saves both deployment and runtime gas.',
		savings: '~200-500 gas per call'
	},
	{
		pattern: /\+\+\w+\s*;|\w+\s*\+\+\s*;/g,
		description: 'i++ costs slightly more gas than ++i due to returning the old value.',
		suggestion: 'Use ++i instead of i++ in for loops when the return value is not used.',
		savings: '~5 gas per iteration'
	},
	{
		pattern: /!=\s*0/g,
		description: '!= 0 is slightly cheaper than > 0 for unsigned integers.',
		suggestion: 'Already using != 0, which is optimal for uint comparisons.',
		savings: 'Already optimal'
	},
	{
		pattern: />\s*0/g,
		description: '> 0 costs slightly more than != 0 for unsigned integers.',
		suggestion: 'Use != 0 instead of > 0 for uint comparisons.',
		savings: '~6 gas per comparison'
	},
	{
		pattern: /public\s+\w+\s*=[^;]*;/g,
		description: 'Public state variables auto-generate getter functions, increasing contract size.',
		suggestion: 'Use internal/private visibility if the variable does not need external access.',
		savings: '~2,000 gas deployment'
	}
];

// ---- ANALYSIS ENGINE ----

function findLineNumber(code: string, index: number): number {
	return code.substring(0, index).split('\n').length;
}

function extractCodeSnippet(code: string, line: number): string {
	const lines = code.split('\n');
	const start = Math.max(0, line - 2);
	const end = Math.min(lines.length, line + 1);
	return lines.slice(start, end).join('\n');
}

function countFunctions(code: string): number {
	return (code.match(/function\s+\w+/g) || []).length;
}

function countModifiers(code: string): number {
	return (code.match(/modifier\s+\w+/g) || []).length;
}

function countEvents(code: string): number {
	return (code.match(/event\s+\w+/g) || []).length;
}

function countStateVars(code: string): number {
	const matches = code.match(/(?:uint|int|bool|address|bytes|string|mapping)\w*(?:\s*\[\])?\s+(?:public|private|internal|immutable|constant)?\s*\w+\s*[;=]/g);
	return (matches || []).length;
}

function countExternalCalls(code: string): number {
	const calls = code.match(/\.call\{|\.delegatecall|\.staticcall|\.transfer\(|\.send\(|IERC20|\.safeTransfer/g);
	return (calls || []).length;
}

function getComplexity(code: string): ContractStats['complexity'] {
	const funcs = countFunctions(code);
	const extCalls = countExternalCalls(code);
	const lines = code.split('\n').length;
	
	if (lines > 500 || funcs > 20 || extCalls > 10) return 'Very High';
	if (lines > 300 || funcs > 12 || extCalls > 5) return 'High';
	if (lines > 100 || funcs > 6 || extCalls > 2) return 'Medium';
	return 'Low';
}

export function analyzeContract(code: string): AnalysisResult {
	const startTime = performance.now();
	const vulnerabilities: Vulnerability[] = [];
	const gasIssues: GasIssue[] = [];

	// Run vulnerability patterns
	for (const rule of VULNERABILITY_PATTERNS) {
		const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
		let match: RegExpExecArray | null;

		while ((match = regex.exec(code)) !== null) {
			// Run context check if defined
			if (rule.contextCheck && !rule.contextCheck(code, match)) {
				continue;
			}

			const line = findLineNumber(code, match.index);
			vulnerabilities.push({
				id: rule.id,
				name: rule.name,
				severity: rule.severity,
				category: rule.category,
				description: rule.description,
				line,
				code: extractCodeSnippet(code, line),
				fix: rule.fix,
				reference: rule.reference
			});
		}
	}

	// Run gas patterns
	for (const gp of GAS_PATTERNS) {
		const regex = new RegExp(gp.pattern.source, gp.pattern.flags);
		let match: RegExpExecArray | null;
		let count = 0;

		while ((match = regex.exec(code)) !== null) {
			if (count >= 3) break; // limit to 3 per pattern
			const line = findLineNumber(code, match.index);
			gasIssues.push({
				description: gp.description,
				line,
				suggestion: gp.suggestion,
				savings: gp.savings
			});
			count++;
		}
	}

	// Deduplicate vulnerabilities by line + id
	const seen = new Set<string>();
	const dedupedVulns = vulnerabilities.filter(v => {
		const key = `${v.id}-${v.line}`;
		if (seen.has(key)) return false;
		seen.add(key);
		return true;
	});

	// Calculate score
	let score = 100;
	for (const v of dedupedVulns) {
		switch (v.severity) {
			case 'Critical': score -= 25; break;
			case 'High': score -= 15; break;
			case 'Medium': score -= 8; break;
			case 'Low': score -= 3; break;
			case 'Info': score -= 1; break;
		}
	}
	score = Math.max(0, Math.min(100, score));

	const stats: ContractStats = {
		lines: code.split('\n').length,
		functions: countFunctions(code),
		modifiers: countModifiers(code),
		events: countEvents(code),
		stateVars: countStateVars(code),
		externalCalls: countExternalCalls(code),
		complexity: getComplexity(code)
	};

	return {
		score,
		vulnerabilities: dedupedVulns.sort((a, b) => {
			const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
			return order[a.severity] - order[b.severity];
		}),
		gasIssues,
		stats,
		timestamp: Date.now(),
		duration: Math.round(performance.now() - startTime)
	};
}

// ---- SAMPLE CONTRACTS ----

export const SAMPLE_CONTRACTS: { name: string; description: string; code: string }[] = [
	{
		name: 'Vulnerable Vault',
		description: 'A DeFi vault with multiple security issues (educational)',
		code: `// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract VulnerableVault {
    mapping(address => uint256) public balances;
    address public owner;
    
    constructor() {
        owner = msg.sender;
    }
    
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }
    
    // Vulnerable to reentrancy
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        
        // External call BEFORE state update (BAD!)
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        
        // State update AFTER external call
        balances[msg.sender] -= amount;
    }
    
    // tx.origin auth vulnerability
    function emergencyWithdraw() public {
        require(tx.origin == owner, "Not owner");
        (bool success, ) = owner.call{value: address(this).balance}("");
        require(success);
    }
    
    // Missing access control
    function setOwner(address _newOwner) external {
        owner = _newOwner;
    }
    
    // Weak randomness
    function lottery() public payable {
        require(msg.value == 1 ether);
        uint256 random = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));
        if (random % 10 == 0) {
            (bool s,) = msg.sender.call{value: address(this).balance}("");
            require(s);
        }
    }
    
    // DoS with unbounded loop
    function distributeRewards(address[] memory recipients, uint256[] memory amounts) public {
        for (uint256 i = 0; i < recipients.length; i++) {
            balances[recipients[i]] += amounts[i];
        }
    }
    
    function destroy() public {
        selfdestruct(payable(owner));
    }
}`
	},
	{
		name: 'Secure Token',
		description: 'A well-written ERC20 token (fewer issues expected)',
		code: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract SecureToken is ERC20, Ownable, ReentrancyGuard {
    uint256 public constant MAX_SUPPLY = 1_000_000 * 10**18;
    mapping(address => bool) public blacklisted;
    
    event Blacklisted(address indexed account, bool status);
    
    constructor() ERC20("SecureToken", "SEC") Ownable(msg.sender) {
        _mint(msg.sender, MAX_SUPPLY);
    }
    
    function transfer(address to, uint256 amount) public override returns (bool) {
        require(!blacklisted[msg.sender], "Sender blacklisted");
        require(!blacklisted[to], "Recipient blacklisted");
        return super.transfer(to, amount);
    }
    
    function setBlacklist(address account, bool status) external onlyOwner {
        blacklisted[account] = status;
        emit Blacklisted(account, status);
    }
    
    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}`
	},
	{
		name: 'QIE DEX Router',
		description: 'A DEX router for QIE chain with potential issues',
		code: `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

interface IQIE20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IQIEPair {
    function getReserves() external view returns (uint112, uint112, uint32);
    function swap(uint amount0Out, uint amount1Out, address to, bytes calldata data) external;
}

contract QIEDexRouter {
    address public factory;
    address public WQIE;
    address public owner;
    
    constructor(address _factory, address _WQIE) {
        factory = _factory;
        WQIE = _WQIE;
        owner = msg.sender;
    }
    
    // Swap with spot price (flash loan vulnerable)
    function swapExactTokensForTokens(
        uint amountIn,
        address[] calldata path,
        address to
    ) external returns (uint[] memory amounts) {
        amounts = getAmountsOut(amountIn, path);
        IQIE20(path[0]).transferFrom(msg.sender, getPair(path[0], path[1]), amountIn);
        _swap(amounts, path, to);
    }
    
    function getAmountsOut(uint amountIn, address[] memory path) public view returns (uint[] memory) {
        uint[] memory amounts = new uint[](path.length);
        amounts[0] = amountIn;
        for (uint i; i < path.length - 1; ++i) {
            (uint reserveIn, uint reserveOut,) = IQIEPair(getPair(path[i], path[i+1])).getReserves();
            uint amountOut = (amountIn * 997 * reserveOut) / (reserveIn * 1000 + amountIn * 997);
            amounts[i+1] = amountOut;
            amountIn = amountOut;
        }
        return amounts;
    }
    
    function _swap(uint[] memory amounts, address[] memory path, address to) internal {
        for (uint i; i < path.length - 1; ++i) {
            IQIEPair pair = IQIEPair(getPair(path[i], path[i+1]));
            pair.swap(0, amounts[i+1], to, new bytes(0));
        }
    }
    
    function getPair(address a, address b) public view returns (address) {
        return address(uint160(uint(keccak256(abi.encodePacked(a, b, factory)))));
    }
    
    // Admin function
    function updateFactory(address _factory) public {
        factory = _factory;
    }
    
    function setFee(uint256 newFee) external {
        require(newFee <= 100);
    }
    
    // Emergency
    function emergencyWithdraw(address token) public {
        require(tx.origin == owner);
        uint bal = IQIE20(token).balanceOf(address(this));
        IQIE20(token).transfer(owner, bal);
    }
}`
	}
];

// ---- HISTORY ----

export interface HistoryEntry {
	id: string;
	name: string;
	code: string;
	result: AnalysisResult;
	timestamp: number;
}

const HISTORY_KEY = 'qie-neural-history';

export function saveToHistory(name: string, code: string, result: AnalysisResult): HistoryEntry {
	const history = getHistory();
	const entry: HistoryEntry = {
		id: crypto.randomUUID(),
		name,
		code,
		result,
		timestamp: Date.now()
	};
	history.unshift(entry);
	if (history.length > 50) history.pop();
	localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
	return entry;
}

export function getHistory(): HistoryEntry[] {
	try {
		return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
	} catch {
		return [];
	}
}

export function clearHistory(): void {
	localStorage.removeItem(HISTORY_KEY);
}

export function deleteHistoryEntry(id: string): void {
	const history = getHistory().filter(h => h.id !== id);
	localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
}
