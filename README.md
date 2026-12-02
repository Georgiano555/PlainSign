# 🛡️ PlainSign

**PlainSign is an open-source tool that reads a wallet transaction or token approval and explains it in plain English, so a user knows what they're agreeing to before they sign.**

### Why PlainSign Exists
- **The Problem:** Wallet signing screens display raw hex data (`0x095ea7b3...`) and technical jargon, forcing everyday users to blind-sign permissions they cannot read. Unlimited token approvals (`MAX_UINT256`) and NFT operator approvals (`setApprovalForAll`) remain one of the largest causes of self-custody fund loss.
- **What It Does:** Paste any EVM transaction calldata payload. PlainSign decodes the 4-byte function selector and ABI arguments, evaluates deterministic risk rules, and translates the exact permission into plain English.
- **Core Architectural Principle:** **Deterministic rules decide what is risky; AI only explains.** LLMs can hallucinate safety, so PlainSign separates risk classification (hardcoded, auditable Python rules) from natural-language translation.
- **Strict Non-Custodial Scope:** PlainSign is not a wallet, not a formal smart-contract audit, and **never** touches private keys, seed phrases, or RPC signing endpoints.

### Quick Start
```bash
git clone [https://github.com/Georgiano555/PlainSign.git](https://github.com/Georgiano555/PlainSign.git)
cd PlainSign
pip install -r requirements.txt
streamlit run app.py