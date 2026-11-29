# Onatola Timilehin Faruq 🔗

<div align="center">

**Protocol Integration Engineer | DeFi | Full-Stack Blockchain Developer**

[![GitHub followers](https://img.shields.io/github/followers/Leihyn?style=social)](https://github.com/Leihyn)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=for-the-badge&logo=linkedin)](https://linkedin.com/in/leihyn)
[![Email](https://img.shields.io/badge/Email-Contact-red?style=for-the-badge&logo=gmail)](mailto:onatolafaruq@gmail.com)
[![Medium](https://img.shields.io/badge/Medium-Blog-black?style=for-the-badge&logo=medium)](https://medium.com/@faruukku)

*Building programmable money infrastructure and decentralized applications*

</div>

---

## 👨‍💻 About Me

Protocol focused blockchain engineer specializing in **DeFi integrations**, **stablecoin infrastructure**, and **cross-chain applications**. I build production-grade decentralized systems from smart contracts to full-stack applications, with emphasis on security, scalability, and developer experience.

🔭 **Currently:**
- 🔐 Smart Contract Security Intern at **Kann Audits** Reviewing DeFi smart contracts as part of the audit team
- 🎓 Graduate of **Uniswap Hook Incubator (UHI7)** Built modular DeFi extensions
- 📚 Student at **School of Solana (Ackee Blockchain)** Mastering Rust & Anchor framework


🎯 **Core Interests:**
- 💰 **DeFi Protocol Engineering** - AMMs, lending protocols, yield optimization
- 🔒 **Blockchain Security** - Smart contract auditing, formal verification, attack analysis
- 📊 **Prediction Markets** - Decentralized forecasting, oracle design, market mechanisms
- 🪙 **Stablecoin Infrastructure** - Algorithmic stability, collateralization, compliance
- 🏢 **Real-World Assets (RWA)** - Tokenization, securities compliance, TradFi integration

---

## 🛠️ Technical Stack

<table>
<tr>
<td valign="top" width="50%">

### Smart Contract Development
![Solidity](https://img.shields.io/badge/Solidity-Advanced-363636?style=flat&logo=solidity)
![Rust](https://img.shields.io/badge/Rust-Proficient-000000?style=flat&logo=rust)
![Motoko](https://img.shields.io/badge/Motoko-Intermediate-29ABE2?style=flat)

**Protocols & Standards:**
- ERC20/721/1155/4626 Implementation
- Hedera Token Service (HTS)
- Uniswap v3/v4 Hook Development
- Aave v3, Curve, GMX Integration
- Cross-Chain Bridge Architecture

**Security & Testing:**
- Foundry (Fuzzing, Invariant Testing)
- Hardhat (Unit & Integration Tests)
- Slither Static Analysis
- Gas Optimization Patterns
- Security Auditing (Currently Learning)

</td>
<td valign="top" width="50%">

### Full-Stack Web3
![TypeScript](https://img.shields.io/badge/TypeScript-Expert-3178C6?style=flat&logo=typescript)
![React](https://img.shields.io/badge/React-Advanced-61DAFB?style=flat&logo=react)
![Node.js](https://img.shields.io/badge/Node.js-Advanced-339933?style=flat&logo=node.js)

**Frontend:**
- React, Next.js 14 (App Router)
- Ethers.js v6, Viem, Wagmi
- RainbowKit, Multi-wallet integration
- Token-gated applications

**Backend & Infrastructure:**
- Node.js/Express REST APIs
- PostgreSQL, Redis, WebSocket
- The Graph, Blockchain indexing
- Docker, Tenderly
- IPFS/Arweave integration

</td>
</tr>
</table>

---

## 🚀 Featured Projects

### 🎨 [Comic Pad](https://github.com/Leihyn/comicpad) Production NFT Publishing Platform
**Hedera Hashgraph | 50K+ Transactions Processed | Full-Stack Solo Build**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Complete end-to-end platform built from scratch:**

**Smart Contracts (Hedera Token Service):**
- Three tokenization models: full-issue, paginated, series collections
- Atomic wrap/unwrap mechanisms with royalty enforcement
- Gas-optimized batch minting (45% cost reduction)
- Role-based access control for multi-stakeholder governance

**Backend Infrastructure (TypeScript/JavaScript):**
- RESTful API handling 10K+ daily requests (<100ms response time)
- Custom Hedera Mirror Node integration
- Distributed job queue (Bull/Redis) processing 500+ mints/hour
- WebSocket server for real-time marketplace updates (<50ms latency)

**Frontend (React/Next.js 14):**
- Server-side rendering
- Progressive image optimization
- Multi-wallet support (HashPack, Blade, MetaMask)
- Token-gated content delivery with offline capability

**Storage & Infrastructure:**
- Hybrid IPFS (hot) + Arweave (cold) with automatic failover
- Content addressing for immutability guarantees
- CDN integration for global low-latency delivery

**Marketplace Features:**
- Multiple auction types (fixed-price, Dutch, English)
- Automated royalty distribution
- Real-time price charts and analytics
- Creator dashboard with no-code deployment

**🎯 Key Achievement:** Demonstrates full-stack protocol building and integration skills.

</details>

**Tech:** Solidity • TypeScript • Next.js • PostgreSQL • Redis • HTS • IPFS • Arweave

---

### 🌉 [Cybria Cross-Chain Bridge](https://github.com/Leihyn/Bridge_Validatior_Script) Production Validator Infrastructure
**EVM-Compatible | Production Volume**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Production-grade cross-chain protocol:**

**Bridge Architecture:**
- Lock-and-mint mechanism with multi-sig consensus
- Implemented The Graph subgraph for real-time transaction indexing and monitoring.
- Processing 100+ daily cross-chain transfers

**Validator Infrastructure:**
- Redundant validator nodes with automatic failover
- Transaction verification pipeline (finality, balance, nonce management)
- Rate-limiting and circuit breakers for abnormal conditions
- Gas price oracle integration preventing failed transactions

**Security Measures:**
- Multi-layered validation preventing replay attacks
- Emergency pause with time-locked admin controls
- Comprehensive audit logging with blockchain anchoring
- Tenderly monitoring for real-time transaction analysis

**🎯 Key Achievement:** Designed and implemented cross-chain token transfer architecture leveraging LayerZero and Axelar protocols.

</details>

**Tech:** Solidity • Python • Web3.py • Subgraphs

---

### 🏢 TerraCred RWA Stablecoin Protocol
**Hedera Hashgraph | Testnet | Real-World Asset Tokenization**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Institutional DeFi lending with compliance:**

**RWA Innovation:**
- Property-backed collateralization with fractional ownership
- Dual-token architecture (Property NFTs + yield-bearing tokens)
- KYC/AML compliance layer using HCS + zero-knowledge proofs
- Oracle integration (Zillow, Redfin, CoreLogic APIs)

**DeFi Mechanics:**
- Dynamic interest rate model based on utilization curves
- Automated LTV calculations with margin calls
- Liquidation engine with Dutch auction mechanics
- Governance module for token holder voting

**Compliance & Regulatory:**
- Accredited investor verification (Parallel Markets API)
- Transfer restrictions enforcing securities law compliance
- Automated tax document generation (1099s)
- OFAC sanctions screening

**Infrastructure:**
- Property management API (Node.js/Express)
- Investor portal with real-time performance metrics
- Secondary marketplace for token trading
- Multi-channel notifications (WebSocket + email)

**🎯 Key Achievement:** Experience in stablecoin infrastructure, on-chain compliance, and yield distribution systems.

</details>

**Tech:** Solidity • TypeScript • HTS • HCS • Oracle Integration • Compliance APIs

---

### 🦄 [Sentiment](https://github.com/Leihyn/sentiment-hook) Dynamic Fee Hook for Uniswap v4
**UHI7 Graduate Capstone | Base Sepolia | Production-Ready**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Production-ready Uniswap v4 hook implementing counter-cyclical dynamic fees:**

**Core Mechanism:**
- Adjusts swap fees (0.25%-0.44%) based on real-time market sentiment
- Integrates 8 off-chain data sources for sentiment analysis
- EMA smoothing for stable fee transitions
- Counter-cyclical design to stabilize liquidity during volatility

**Infrastructure:**
- Multi-keeper architecture (Chainlink Automation + Gelato)
- Redundant oracle feeds with fallback mechanisms
- Gas-optimized callbacks (<30k gas overhead per swap)

**Testing & Security:**
- Comprehensive test coverage with invariant fuzzing
- Foundry-based testing framework
- Edge case handling for extreme market conditions

**🎯 Key Achievement:** Successfully graduated from UHI7, demonstrating expertise in Uniswap v4 hook architecture and DeFi protocol extensions.

</details>

**Tech:** Solidity • Foundry • Uniswap v4 • Chainlink • Gelato • Base

---

### 🎯 [TruthBounty](https://github.com/Leihyn/truthbounty) Prediction Market Reputation Protocol
**2nd Place, Seedify Hackathon | BNB Chain | Ongoing**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**On-chain reputation system for prediction market accuracy:**

**Core Features:**
- Tracks prediction accuracy across PancakeSwap Prediction and Polymarket
- TruthScore algorithm weighing accuracy, consistency, and stake size
- Soulbound NFTs with dynamic SVG metadata reflecting reputation
- Copy-trading vault for following top predictors

**Technical Implementation:**
- The Graph subgraph for indexing prediction outcomes
- Cross-protocol data aggregation
- Gas-efficient batch updates for reputation scores
- ERC-721 with on-chain SVG generation

**🎯 Key Achievement:** Top 20 placement in Seedify Hackathon, demonstrating prediction market expertise.

</details>

**Tech:** Solidity • The Graph • Next.js • Dynamic NFTs • PancakeSwap • Polymarket

---

### 🔍 [Sentinel](https://github.com/Leihyn/sentinel) AI-Powered Smart Contract Auditor
**Multi-Agent Security Framework | Solidity, Rust, Move, Cairo | Production**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Automated auditing framework for competitive security contests (Sherlock, Code4rena, Cantina):**

**Multi-Agent Pipeline:**
- Recon → Slither/Mythril static analysis → LLM-powered hunter swarm → Devils Advocate → Attack Synthesizer → Foundry PoC → Report
- Depth control: `--depth fast|standard|deep`
- Cost-aware budget allocation across agents

**Hunter Agents:**
- Core: Reentrancy, Oracle Manipulation, Flash Loan, Access Control
- Specialized: SlippageHunter, MathVerificationHunter, ParameterValidationHunter
- CrossContract analysis for multi-contract vulnerability traces

**Validation:**
- Foundry-based PoC generation with mainnet fork validation
- Semgrep static rules for finding confirmation
- Supports Solidity, Rust, Move, and Cairo

**🎯 Key Achievement:** End-to-end automated security review pipeline covering 4 smart contract languages.

</details>

**Tech:** Python • Slither • Mythril • Foundry • Semgrep • Multi-Agent LLM

---

### 🎨 [Privacy Chronicles: Glass Wallet](https://github.com/Leihyn/glass-wallet-comic) Privacy Education Through Storytelling
**Winner, Solana Privacy Hackathon | Content Creation Track Winner, Zypherpunk Hackathon | [Live Demo](https://glass-wallet-comic.vercel.app)**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Interactive comic series making blockchain privacy concepts accessible through narrative:**

**Glass Wallet (Solana Privacy Hackathon — Winner):**
- 12-page interactive comic on selective privacy: MEV, surveillance, stealth addresses
- Built for the Solana ecosystem to educate users on on-chain privacy risks

**Privacy Chronicles (Zypherpunk Hackathon — Content Creation Track Winner):**
- 5-episode series with 70+ pages total
- 3D solar system in React Three Fiber for immersive episode navigation
- Voice narration for accessibility

**Technical Implementation:**
- Next.js App Router with server-side rendering
- React Three Fiber for 3D interactive scenes
- Solana wallet integration for gated content

**🎯 Key Achievement:** Two hackathon wins demonstrating ability to translate complex ZK and privacy concepts into accessible storytelling.

</details>

**Tech:** JavaScript • Next.js • React Three Fiber • Solana • TypeScript

---

### 🌙 [Nocturne](https://github.com/Leihyn/nocturne) Private Payments on Solana
**ZK Privacy Protocol | Deployed on Devnet | 97% Unlinkability**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Full privacy stack for unlinkable transactions on Solana:**

**Privacy Mechanisms:**
- Stealth addresses using Dual-Key Stealth Address Protocol (DKSAP)
- Fixed-denomination privacy pools with Merkle commitments
- ZK proofs (Noir/UltraHonk) for unlinkable withdrawals
- TEE relay for identity protection during deposit scanning

**On-Chain Implementation:**
- Anchor programs deployed on Solana Devnet
- Merkle tree for anonymity set management
- Nullifier tracking to prevent double-spends

**🎯 Key Achievement:** Full ZK privacy stack on Solana achieving 97% unlinkability — foundation for the Glass Wallet hackathon wins.

</details>

**Tech:** Rust • Anchor • Solana • Noir • Zero-Knowledge

---

### 🔀 [OmniSwap SDK](https://github.com/Leihyn/omniswap-sdk) Cross-Chain Swap Middleware
**TypeScript SDK | 6 Blockchains | 70KB+ Documentation**

<details>
<summary><b>🔍 View Technical Details</b></summary>

**Production-grade SDK enabling atomic swaps across heterogeneous blockchains:**

**Architecture:**
- Chain-specific adapter pattern for extensibility across 6 chains
- HTLC-based atomic swap protocol
- Typed errors with exhaustive error handling
- Exponential backoff retry logic for reliability

**Developer Experience:**
- 70KB+ documentation with API reference and working tutorials
- Type-safe interfaces throughout
- Examples covering all supported chains

**🎯 Key Achievement:** Comprehensive multi-chain SDK with developer-first documentation — reduces integration complexity to a few function calls.

</details>

**Tech:** TypeScript • Multi-Chain • SDK Design • HTLC

---

## 📊 GitHub Statistics

<div align="center">

![GitHub Stats](https://github-readme-stats.vercel.app/api?username=Leihyn&show_icons=true&theme=radical&hide_border=true&include_all_commits=true&count_private=true)

![Top Languages](https://github-readme-stats.vercel.app/api/top-langs/?username=Leihyn&layout=compact&theme=radical&hide_border=true)

![GitHub Streak](https://github-readme-streak-stats.herokuapp.com/?user=Leihyn&theme=radical&hide_border=true)

</div>

---

## 🎓 Education & Specialized Training

### Academic Background
**Bachelor of Science in Physiotherapy**
University of Ibadan, College of Medicine | Graduated 2024

### Advanced Blockchain Certifications

**🔥 Cyfrin Updraft** - DeFi Security & Protocol Engineering
- ✅ Advanced Solidity Patterns & Smart Contract Security
- ✅ Aave v3 (Flash loans, interest rate models, risk parameters)
- ✅ Uniswap v3/v4 (Concentrated liquidity, hook architecture)
- ✅ GMX Perpetuals (Funding rates, liquidation mechanisms)
- ✅ Curve v1 Stableswap & v2 Cryptoswap
- ✅ Security Auditing & Vulnerability Analysis

**⚡ School of Solana** - Ackee Blockchain (Ongoing)
- Rust-based smart contract development
- Anchor framework and program-derived addresses
- High-performance blockchain architecture
- NFT & DeFi protocol development on Solana

**🦄 Uniswap Hook Incubator (UHI7)** - Graduate
- Selective program (15% acceptance rate)
- Developed production-ready Uniswap v4 hooks
- Collaborated with Uniswap Labs engineers
- Focus on MEV mitigation and liquidity optimization

**🌐 Internet Computer Protocol (ICP)** - Motoko Development
- Autonomous canister development
- Inter-canister communication
- Decentralized compute and cycles management



---

## 🏆 Achievements & Recognition

✨ **Developed two live production blockchain applications** serving real users
🏆 **Winner, Solana Privacy Hackathon** Privacy Chronicles: Glass Wallet interactive comic
🏆 **Content Creation Track Winner, Zypherpunk Hackathon** Privacy Chronicles: 5-episode ZK privacy series (70+ pages)
🎤 **Presenter at Hedera Web3 Africa Hackathon** Presented to 200+ developers
🎓 **Graduated from Uniswap Hook Incubator (UHI7)** 15% acceptance rate, built Sentiment dynamic fee hook
🏅 **2nd Place, Seedify Hackathon** TruthBounty prediction market reputation protocol
🛠️ **Integrated 5+ major DeFi protocols** in production environment
🌉 **Built cross-chain infrastructure** processing secure bridge transactions
👨‍🏫 **Mentored 15+ aspiring blockchain developers** through code reviews and workshops

---

## 💼 Professional Experience

**Smart Contract Security Intern** @ Kann Audits | Nov 2026 - Present
- Reviewing DeFi smart contracts as part of the audit team (client work confidential)
- Filing findings with runnable Foundry proofs of concept

**Blockchain / Full Stack Engineer** @ DeFiConnectCredit | Jan 2025 - Aug 2026
- Integrating Aave v3, Uniswap v3/v4, Curve v1/v2, GMX Perpetuals in production
- Building reusable contract libraries reducing partner integration time by 60%
- Leading API/SDK development for external partner integrations
- Establishing testing frameworks with 95%+ code coverage

**Blockchain Development Intern** @ DeFiConnectCredit | Jun 2024 - Dec 2024
- Developed smart contracts for DeFi lending and staking protocols
- Conducted security audits identifying vulnerabilities before deployment
- Built NFT incentive systems with gas-efficient Merkle tree proofs
- Achieved 90%+ test coverage on production contracts

---

## 📝 Technical Writing & Research

- **[The Atomic Schlep: The Architecture of the Unstoppable Swap](https://medium.com/@faruukku)** Deep dive into atomic swap mechanics
- **[Sub-100ms Event Detection: Real-Time Blockchain Monitoring](https://medium.com/@faruukku)** Building high-performance event listeners
- **[Closing the Information Gap: Data Availability in DeFi](https://medium.com/@faruukku)** Data availability layers and DeFi implications

---

## 🎯 What I'm Building Toward

I'm passionate about bridging traditional finance and decentralized systems through **secure, compliant, and user-friendly blockchain infrastructure**. My focus areas include:

- 🏗️ **Stablecoin Protocols** - Building programmable money infrastructure
- 🔗 **Protocol Integration** - Creating seamless DeFi composability
- 🔒 **Security-First Development** - Auditing, testing, formal verification
- 📊 **Prediction Markets** - Decentralized forecasting and oracle design
- 🏢 **RWA Tokenization** - Bringing real-world assets on-chain compliantly

**Strategic Vision:** Enable builders to create customized, interoperable financial applications while maintaining security and regulatory compliance - making blockchain technology accessible and useful for real-world problems.

---

## 📫 Let's Connect

<div align="center">

[![Email](https://img.shields.io/badge/Email-Contact-red?style=for-the-badge&logo=gmail)](mailto:onatolafaruq@gmail.com)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=for-the-badge&logo=linkedin)](https://linkedin.com/in/leihyn)
[![GitHub](https://img.shields.io/badge/GitHub-Follow-black?style=for-the-badge&logo=github)](https://github.com/Leihyn)
[![Medium](https://img.shields.io/badge/Medium-Blog-black?style=for-the-badge&logo=medium)](https://medium.com/@faruukku)

</div>

**💬 Open to:**
- Protocol integration and smart contract engineering roles
- DeFi security and auditing opportunities
- Stablecoin infrastructure development
- Speaking engagements on blockchain development
- Technical consulting for Web3 projects

---

<div align="center">

### 🌟 "Building decentralized futures, one smart contract at a time." 🌟

![Profile Views](https://komarev.com/ghpvc/?username=Leihyn&color=blueviolet&style=flat-square)

⭐ **Star my repos if you find them interesting!** ⭐

</div>

---

<div align="center">

**🔧 Tech Stack Summary**

![Solidity](https://img.shields.io/badge/Solidity-%23363636.svg?style=for-the-badge&logo=solidity&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-%23007ACC.svg?style=for-the-badge&logo=typescript&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white)
![React](https://img.shields.io/badge/React-%2320232a.svg?style=for-the-badge&logo=react&logoColor=%2361DAFB)
![Next.js](https://img.shields.io/badge/Next-black?style=for-the-badge&logo=next.js&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-6DA55F?style=for-the-badge&logo=node.js&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-%23316192.svg?style=for-the-badge&logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-%23DD0031.svg?style=for-the-badge&logo=redis&logoColor=white)

**🔗 Blockchain Ecosystems**

![Ethereum](https://img.shields.io/badge/Ethereum-3C3C3D?style=for-the-badge&logo=Ethereum&logoColor=white)
![Base](https://img.shields.io/badge/Base-0052FF?style=for-the-badge&logo=coinbase&logoColor=white)
![Optimism](https://img.shields.io/badge/Optimism-FF0420?style=for-the-badge&logo=optimism&logoColor=white)
![Arbitrum](https://img.shields.io/badge/Arbitrum-28A0F0?style=for-the-badge&logo=arbitrum&logoColor=white)
![BNB Chain](https://img.shields.io/badge/BNB_Chain-F0B90B?style=for-the-badge&logo=binance&logoColor=black)
![Hedera](https://img.shields.io/badge/Hedera-000000?style=for-the-badge)
![Solana](https://img.shields.io/badge/Solana-000?style=for-the-badge&logo=solana)

*Last Updated: December 2025*

</div>
