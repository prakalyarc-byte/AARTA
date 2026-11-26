from pydantic import BaseModel
from typing import List, Optional

from ..schemas import PortRecord, ServiceRecord, VulnIndicator


class MockScenario(BaseModel):
    scenario_id: str
    name: str
    description: str
    target: str = "127.0.0.1"
    ports: List[PortRecord]
    services: List[ServiceRecord]
    vuln_indicators: List[VulnIndicator]
    expected_attack_chains: List[List[str]]
    expected_finding_ids: List[str] = []
    known_false_positive_ids: List[str] = []
    expected_gaps: List[str] = []
    notes: Optional[str] = None
