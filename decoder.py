from eth_abi import decode
from eth_utils import to_bytes

# Common high-risk and standard ERC-20 / ERC-721 / Permit signatures
KNOWN_SIGNATURES = {
    "0x095ea7b3": {
        "name": "approve",
        "types": ["address", "uint256"],
        "params": ["spender", "amount"],
        "description": "ERC-20 Token Approval"
    },
    "0xa9059cbb": {
        "name": "transfer",
        "types": ["address", "uint256"],
        "params": ["recipient", "amount"],
        "description": "ERC-20 Token Transfer"
    },
    "0x23b872dd": {
        "name": "transferFrom",
        "types": ["address", "address", "uint256"],
        "params": ["from", "to", "amount"],
        "description": "ERC-20 Delegated Transfer"
    },
    "0xa22cb465": {
        "name": "setApprovalForAll",
        "types": ["address", "bool"],
        "params": ["operator", "approved"],
        "description": "NFT / ERC-1155 Collection-Wide Operator Approval"
    },
    "0xd505accf": {
        "name": "permit",
        "types": ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"],
        "params": ["owner", "spender", "value", "deadline", "v", "r", "s"],
        "description": "EIP-2612 Gasless Token Permit Signature"
    },
    "0x39509351": {
        "name": "increaseAllowance",
        "types": ["address", "uint256"],
        "params": ["spender", "addedValue"],
        "description": "ERC-20 Increase Token Allowance"
    }
}

def decode_calldata(hex_data: str) -> dict:
    cleaned = hex_data.strip()
    if not cleaned.startswith("0x"):
        cleaned = "0x" + cleaned

    if len(cleaned) < 10:
        return {"status": "unknown", "error": "Calldata too short to contain a 4-byte function selector."}

    selector = cleaned[:10].lower()
    payload_hex = cleaned[10:]

    if selector not in KNOWN_SIGNATURES:
        return {
            "status": "unrecognized_selector",
            "selector": selector,
            "raw_payload": payload_hex
        }

    sig = KNOWN_SIGNATURES[selector]
    try:
        decoded_values = decode(sig["types"], to_bytes(hexstr=payload_hex))
        args = {}
        for param_name, val in zip(sig["params"], decoded_values):
            if isinstance(val, bytes):
                args[param_name] = "0x" + val.hex()
            else:
                args[param_name] = val

        return {
            "status": "decoded",
            "selector": selector,
            "function_name": sig["name"],
            "category": sig["description"],
            "arguments": args
        }
    except Exception as e:
        return {"status": "decode_error", "selector": selector, "error": str(e)}