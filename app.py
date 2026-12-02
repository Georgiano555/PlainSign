import streamlit as st
from decoder import decode_calldata
from risk_engine import evaluate_risk
from explainer import generate_plain_english

st.set_page_config(page_title="PlainSign — Human-Readable Transaction Guard", page_icon="🛡️", layout="centered")

st.title("🛡️ PlainSign")
st.caption("Open-source transaction decoder & deterministic risk explainer. Never touches keys or seed phrases.")

PRESETS = {
    "🚨 Phishing Attack: Unlimited Token Approval": "0x095ea7b3000000000000000000000000def1c0ded9bec7f1a1670819833240f027b25effffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "🚨 NFT Drain: setApprovalForAll(true)": "0xa22cb4650000000000000000000000001e0049783f008a0085193e00003d00cd54003c710000000000000000000000000000000000000000000000000000000000000001",
    "✅ Normal Action: Transfer 100 USDC (6 decimals)": "0xa9059cbb000000000000000000000000742d35cc6634c0532925a3b844bc454e4438f44e0000000000000000000000000000000000000000000000000000000005f5e100",
    "⚠️ Blind Sign: Unknown Hex Calldata": "0xdeadbeef000000000000000000000000742d35cc6634c0532925a3b844bc454e4438f44e0000000000000000000000000000000000000000000000000000000000000001"
}

selected_preset = st.selectbox("Load a sample transaction payload (or paste your own below):", ["Custom Input"] + list(PRESETS.keys()))
default_hex = PRESETS.get(selected_preset, "")

calldata_input = st.text_area("Transaction Hex Data (`data` field):", value=default_hex, height=110, placeholder="0x095ea7b3...")
use_llm = st.checkbox("Use OpenAI LLM for conversational phrasing (requires OPENAI_API_KEY env var)", value=False)

if st.button("Explain Before I Sign", type="primary"):
    if not calldata_input.strip():
        st.warning("Paste a hex calldata string first.")
    else:
        decoded = decode_calldata(calldata_input)
        risk = evaluate_risk(decoded)
        explanation = generate_plain_english(decoded, risk, use_llm=use_llm)

        level = risk["risk_level"]
        if level in ("CRITICAL", "HIGH"):
            st.error(explanation)
        elif level == "MEDIUM":
            st.warning(explanation)
        else:
            st.success(explanation)

        if risk["flags"]:
            st.subheader("Deterministic Rule Flags")
            for f in risk["flags"]:
                st.markdown(f"- **[{f['severity']}] {f['title']}** (`{f['rule_id']}`): {f['detail']}")

        with st.expander("View Raw Decoded ABI Breakdown"):
            st.json(decoded)