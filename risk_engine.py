MAX_UINT256_THRESHOLD = 2**255  # Anything >= half of max uint256 is effectively unlimited

def evaluate_risk(decoded_tx: dict, to_address: str = "", value_wei: int = 0) -> dict:
    flags = []
    risk_level = "LOW"

    status = decoded_tx.get("status")

    if status == "unrecognized_selector":
        flags.append({
            "rule_id": "RULE_UNKNOWN_SELECTOR",
            "severity": "HIGH",
            "title": "Unrecognized Contract Function",
            "detail": f"Function selector {decoded_tx.get('selector')} is not in the verified standard signature registry. Blind signing unknown calldata can result in asset loss."
        })
        return {"risk_level": "HIGH", "flags": flags}

    if status != "decoded":
        flags.append({
            "rule_id": "RULE_MALFORMED_DATA",
            "severity": "HIGH",
            "title": "Malformed Transaction Data",
            "detail": decoded_tx.get("error", "Unable to parse calldata safely.")
        })
        return {"risk_level": "HIGH", "flags": flags}

    fn = decoded_tx["function_name"]
    args = decoded_tx["arguments"]

    # Rule 1: Unlimited ERC-20 Approval or Permit
    if fn in ("approve", "increaseAllowance", "permit"):
        amount_key = "value" if fn == "permit" else ("addedValue" if fn == "increaseAllowance" else "amount")
        amount = int(args.get(amount_key, 0))
        spender = args.get("spender", "unknown")

        if amount >= MAX_UINT256_THRESHOLD:
            flags.append({
                "rule_id": "RULE_UNLIMITED_APPROVAL",
                "severity": "CRITICAL",
                "title": "Unlimited Token Allowance",
                "detail": f"Grants {spender} permission to spend an unlimited amount of your tokens at any future time without asking again."
            })
        elif amount > 0:
            flags.append({
                "rule_id": "RULE_BOUNDED_APPROVAL",
                "severity": "MEDIUM",
                "title": "Bounded Token Allowance",
                "detail": f"Grants {spender} permission to spend up to {amount} raw base units of this token."
            })

    # Rule 2: NFT Collection-Wide Operator Approval
    if fn == "setApprovalForAll" and args.get("approved") is True:
        operator = args.get("operator", "unknown")
        flags.append({
            "rule_id": "RULE_NFT_APPROVAL_FOR_ALL",
            "severity": "CRITICAL",
            "title": "Full NFT Collection Access",
            "detail": f"Grants {operator} permission to transfer ALL NFTs you own inside this contract collection."
        })

    # Rule 3: Native Value + Contract Call Warning
    if value_wei > 0 and fn in ("approve", "setApprovalForAll"):
        flags.append({
            "rule_id": "RULE_ETH_SENT_ON_APPROVAL",
            "severity": "HIGH",
            "title": "Native Currency Sent During Permission Call",
            "detail": "Approvals normally cost 0 native tokens (only gas). Sending native value alongside an approval is unusual."
        })

    # Determine highest severity
    severities = [f["severity"] for f in flags]
    if "CRITICAL" in severities:
        risk_level = "CRITICAL"
    elif "HIGH" in severities:
        risk_level = "HIGH"
    elif "MEDIUM" in severities:
        risk_level = "MEDIUM"

    return {
        "risk_level": risk_level,
        "flags": flags
    }