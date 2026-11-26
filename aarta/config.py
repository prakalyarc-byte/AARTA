from typing import List, Optional
from ipaddress import ip_network, IPv4Network
import os

# Default lab subnet(s) — only these are allowed unless overridden
LAB_SUBNET_STRS = ["127.0.0.1/32"]
LAB_SUBNETS: List[IPv4Network] = [ip_network(s) for s in LAB_SUBNET_STRS]

# If True, the system may call real external tools and LLM APIs when configured.
# Default is False to ensure safe, mock-first behaviour.
ALLOW_REAL_TOOLS = os.getenv("AARTA_ALLOW_REAL_TOOLS", "").strip().lower() in {"1", "true", "yes"}
ALLOW_REAL_LLM = os.getenv("AARTA_ALLOW_REAL_LLM", "").strip().lower() in {"1", "true", "yes"}

# Confidence threshold for exploit gating (0..1)
CONFIDENCE_THRESHOLD = 0.75


# ============================================================
# LLM AND REASONING CONFIGURATIONS
# ============================================================

class LLMConfig:
    """Configuration for Anthropic LLM provider."""
    provider: str = "anthropic"
    model: str = "claude-sonnet-4-20250514"
    api_key: str = os.getenv("ANTHROPIC_API_KEY", "")
    temperature: float = 0.1
    max_tokens: int = 4096
    use_chain_of_thought: bool = True
    timeout: int = 60  # seconds

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


class ExploitGatingConfig:
    """Configuration for exploit confidence gating."""
    enabled: bool = True
    confidence_threshold: float = 0.75       # 0.0 – 1.0
    cvss_high_threshold: float = 7.0         # CVSS >= 7.0 triggers extra recon pass
    cvss_critical_threshold: float = 9.0
    min_supporting_evidence: int = 1

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


class LabConfig:
    """Configuration for lab/scope validation."""
    allowed_subnets: List[str] = [
        subnet.strip()
        for subnet in os.getenv("AARTA_ALLOWED_SUBNETS", "127.0.0.1/32").split(",")
        if subnet.strip()
    ]
    require_scope_validation: bool = True
    dns_resolution_enabled: bool = True

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


class OutputConfig:
    """Configuration for output and reporting."""
    output_dir: str = "reports/output"
    eval_dir: str = "reports/eval"
    json_output: bool = True
    pdf_output: bool = False
    verbose_logging: bool = False

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


# ============================================================
# TOOL CONFIGURATIONS
# ============================================================

class NmapConfig:
    """Configuration for Nmap network scanner."""
    binary: str = "nmap"
    timeout: int = 300
    flags: List[str] = ["-sV", "-sC", "-O", "--version-intensity", "5"]
    xml_output: bool = True

    def __init__(self, binary=None, timeout=None, flags=None):
        if binary:
            self.binary = binary
        if timeout:
            self.timeout = timeout
        if flags:
            self.flags = flags


class NiktoConfig:
    """Configuration for Nikto web scanner."""
    binary: str = "nikto"
    timeout: int = 300
    flags: List[str] = ["-Format", "json", "-nointeractive"]

    def __init__(self, binary=None, timeout=None, flags=None):
        if binary:
            self.binary = binary
        if timeout:
            self.timeout = timeout
        if flags:
            self.flags = flags


class SQLMapConfig:
    """Configuration for SQLMap SQL injection tester."""
    binary: str = "sqlmap"
    timeout: int = 600
    level: int = 3
    risk: int = 1
    batch: bool = True

    def __init__(self, binary=None, timeout=None, level=None, risk=None, batch=None):
        if binary:
            self.binary = binary
        if timeout:
            self.timeout = timeout
        if level:
            self.level = level
        if risk:
            self.risk = risk
        if batch is not None:
            self.batch = batch


class NVDConfig:
    """Configuration for NVD (National Vulnerability Database) API."""
    api_base: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    api_key: str = os.getenv("NVD_API_KEY", "")
    rate_limit_delay: float = 0.6
    timeout: int = 15
    cache_size: int = 512

    def __init__(self, api_key=None, rate_limit_delay=None, timeout=None):
        if api_key:
            self.api_key = api_key
        if rate_limit_delay:
            self.rate_limit_delay = rate_limit_delay
        if timeout:
            self.timeout = timeout


class MemoryConfig:
    """Configuration for scan memory system."""
    db_path: str = os.path.expanduser("~/.aarta/scans.db")
    in_memory: bool = False

    def __init__(self, db_path=None, in_memory=None):
        if db_path:
            self.db_path = db_path
        if in_memory is not None:
            self.in_memory = in_memory


class AARTAConfig:
    """Master configuration for AARTA system."""
    llm: LLMConfig = None
    gating: ExploitGatingConfig = None
    lab: LabConfig = None
    output: OutputConfig = None
    nmap: NmapConfig = None
    nikto: NiktoConfig = None
    sqlmap: SQLMapConfig = None
    nvd: NVDConfig = None
    memory: MemoryConfig = None

    def __init__(self, **kwargs):
        self.llm = kwargs.get('llm') or LLMConfig()
        self.gating = kwargs.get('gating') or ExploitGatingConfig()
        self.lab = kwargs.get('lab') or LabConfig()
        self.output = kwargs.get('output') or OutputConfig()
        self.nmap = kwargs.get('nmap') or NmapConfig()
        self.nikto = kwargs.get('nikto') or NiktoConfig()
        self.sqlmap = kwargs.get('sqlmap') or SQLMapConfig()
        self.nvd = kwargs.get('nvd') or NVDConfig()
        self.memory = kwargs.get('memory') or MemoryConfig()


# ============================================================
# HELPER FUNCTION FOR VARIANT CONFIGS
# ============================================================

def get_variant_config(variant: str = "AARTA") -> AARTAConfig:
    """Get configuration for AARTA ablation variants.

    Args:
        variant: "AARTA" (full) | "AARTA-NoCoT" | "AARTA-NoGating" | "AARTA-SingleAgent"
    """
    config = AARTAConfig()
    if variant == "AARTA-NoCoT":
        config.llm.use_chain_of_thought = False
    elif variant == "AARTA-NoGating":
        config.gating.enabled = False
    elif variant == "AARTA-SingleAgent":
        config.llm.use_chain_of_thought = False
        # The architecture is collapsed by Orchestrator.single_agent; retain
        # the configured confidence gate for the validation stage.
        config.gating.enabled = True
    return config


# Default global configuration instance
DEFAULT_CONFIG = AARTAConfig()
