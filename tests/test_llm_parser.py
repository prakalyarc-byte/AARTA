from aarta.llm.adapter import LLMAdapter
from aarta.schemas import SharedContext


def test_llm_adapter_mock_cot():
    adapter = LLMAdapter(use_real=False)
    ctx = SharedContext(target="127.0.0.1", scenario_id="sqli_web_app")
    out = adapter.analyze(ctx, use_cot=True)
    assert "attack_chains" in out and len(out["attack_chains"]) >= 1
    assert out["attack_chains"][0].confidence >= 0.5


def test_llm_adapter_mock_direct():
    adapter = LLMAdapter(use_real=False)
    ctx = SharedContext(target="127.0.0.1", scenario_id="sqli_web_app")
    out = adapter.analyze(ctx, use_cot=False)
    assert out["attack_chains"][0].confidence < 0.9
