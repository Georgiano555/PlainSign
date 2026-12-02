import os
from openai import OpenAI

def generate_plain_english(decoded_tx: dict, risk_report: dict, use_llm: bool = False) -> str:
    # Deterministic fallback explanation (works locally with zero API keys)
    if not use_llm or not os.getenv("OPENAI_API_KEY"):
        return _template_explanation(decoded_tx, risk_report)

    client = OpenAI()
    prompt = f"""
You are PlainSign, a strict translator that explains Web3 transactions to everyday users.
RULES:
1. You MUST NOT change, downplay, or override the risk_level or flags provided below.
2. Explain what this transaction does in 3-4 short, jargon-free sentences.
3. Explicitly name who gets permission or receives tokens, and what the worst-case impact is.

Decoded Transaction: {decoded_tx}
Deterministic Risk Report: {risk_report}
"""
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2
    )
    return response.choices[0].message.content.strip()

def _template_explanation(decoded_tx: dict, risk_report: dict) -> str:
    level = risk_report["risk_level"]

    if decoded_tx.get("status") != "decoded":
        return (
            f"**Risk Level: {level}** — PlainSign could not verify this transaction's function signature. "
            "Signing raw, unrecognized hex data means a smart contract could execute hidden actions with your assets. "
            "Do not sign unless you have verified the contract source code."
        )

    fn = decoded_tx["function_name"]
    args = decoded_tx["arguments"]

    if fn == "approve":
        spender = args["spender"]
        if level == "CRITICAL":
            return (
                f"**Risk Level: CRITICAL** — You are giving the address `{spender}` permission to withdraw **an unlimited amount** "
                "of this token from your wallet at any time, without needing another signature from you. "
                "If that contract or website is malicious or gets hacked later, your entire token balance can be drained."
            )
        return (
            f"**Risk Level: {level}** — You are allowing `{spender}` to spend up to `{args['amount']}` base units of this token. "
            "They cannot take more than this capped amount without a new approval."
        )

    if fn == "setApprovalForAll":
        operator = args["operator"]
        if args.get("approved"):
            return (
                f"**Risk Level: CRITICAL** — You are granting `{operator}` full control over **every NFT you hold in this collection**. "
                "They can move or sell all of them at any time without asking you again."
            )
        return f"**Risk Level: LOW** — You are revoking `{operator}`'s permission to manage your NFTs in this collection."

    if fn == "transfer":
        return (
            f"**Risk Level: LOW** — You are sending `{args['amount']}` base units of this token directly to `{args['recipient']}`. "
            "This is a one-time transfer and does not grant ongoing spending permissions."
        )

    return f"**Risk Level: {level}** — This transaction calls `{fn}` with arguments `{args}`. Review the rule flags above before signing."