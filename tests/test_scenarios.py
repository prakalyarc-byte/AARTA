from aarta.scenarios.registry import list_scenarios, get_scenario


def test_list_scenarios():
    sc = list_scenarios()
    ids = {s.scenario_id for s in sc}
    assert ids == {"sqli_web_app", "outdated_service_version", "network_misconfiguration"}


def test_get_scenario():
    s = get_scenario("sqli_web_app")
    assert "SQL Injection" in s.name
