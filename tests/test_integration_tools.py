#!/usr/bin/env python3
"""
Integration Test Suite for AARTA Real Tools
Tests that all new tool integrations (nmap, nikto, sqlmap, nvd) are properly callable.
"""

import sys
from pathlib import Path

# Add project to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def test_imports():
    """Verify all tool modules can be imported."""
    print("\n=== Testing Tool Imports ===")
    
    try:
        from aarta.tools.nvd_tool import lookup_cve, check_exploit_db
        print("✓ nvd_tool imports OK")
    except ImportError as e:
        print(f"✗ nvd_tool import failed: {e}")
        return False
    
    try:
        from aarta.tools.nmap_tool import run_nmap
        print("✓ nmap_tool imports OK")
    except ImportError as e:
        print(f"✗ nmap_tool import failed: {e}")
        return False
    
    try:
        from aarta.tools.nikto_tool import run_nikto
        print("✓ nikto_tool imports OK")
    except ImportError as e:
        print(f"✗ nikto_tool import failed: {e}")
        return False
    
    try:
        from aarta.tools.sqlmap_tool import run_sqlmap
        print("✓ sqlmap_tool imports OK")
    except ImportError as e:
        print(f"✗ sqlmap_tool import failed: {e}")
        return False
    
    return True


def test_agent_imports():
    """Verify agents can import real tools."""
    print("\n=== Testing Agent Imports ===")
    
    try:
        from aarta.agents.recon import ReconAgent
        print("✓ ReconAgent imports OK")
    except ImportError as e:
        print(f"✗ ReconAgent import failed: {e}")
        return False
    
    try:
        from aarta.agents.exploit import ExploitAgent
        print("✓ ExploitAgent imports OK")
    except ImportError as e:
        print(f"✗ ExploitAgent import failed: {e}")
        return False
    
    try:
        from aarta.agents.analysis import AnalysisAgent
        print("✓ AnalysisAgent imports OK")
    except ImportError as e:
        print(f"✗ AnalysisAgent import failed: {e}")
        return False
    
    return True


def test_schemas():
    """Verify schemas have necessary classes for real tools."""
    print("\n=== Testing Schemas ===")
    
    try:
        from aarta.schemas import PortRecord, ServiceRecord, VulnIndicator, ExploitResult
        print("✓ All required schema classes present")
        
        # Verify PortRecord has necessary fields
        port = PortRecord(port=80, protocol="tcp", state="open")
        assert hasattr(port, 'extra_info'), "PortRecord missing extra_info field"
        print("✓ PortRecord has extra_info field")
        
        # Verify ServiceRecord has necessary fields
        service = ServiceRecord(hostname="test.local", ip_address="127.0.0.1")
        assert hasattr(service, 'os_guess'), "ServiceRecord missing os_guess field"
        assert hasattr(service, 'ports'), "ServiceRecord missing ports field"
        print("✓ ServiceRecord has os_guess and ports fields")
        
        # Verify VulnIndicator has necessary fields
        vuln = VulnIndicator(id="NIKTO-001", source="nikto")
        assert hasattr(vuln, 'cve_id'), "VulnIndicator missing cve_id field"
        assert hasattr(vuln, 'cwe_id'), "VulnIndicator missing cwe_id field"
        print("✓ VulnIndicator has cve_id and cwe_id fields")
        
        # Verify ExploitResult has necessary fields
        exploit = ExploitResult(indicator_id="NIKTO-001", success=False)
        assert hasattr(exploit, 'technique'), "ExploitResult missing technique field"
        print("✓ ExploitResult has technique field")
        
        return True
    except Exception as e:
        print(f"✗ Schema validation failed: {e}")
        return False


def test_rag_context():
    """Test RAGContext integration."""
    print("\n=== Testing RAG Context ===")
    
    try:
        from aarta.core.rag import RAGContext
        rag = RAGContext()
        
        # Test adding NVD record
        rag.add_nvd_record("CVE-2024-1234", 7.5, "Test vulnerability", ["https://nvd.nist.gov"])
        print("✓ RAGContext.add_nvd_record() works")
        
        # Test retrieval
        evidence = rag.retrieve_evidence("CVE-2024-1234")
        assert len(evidence) > 0, "No evidence retrieved"
        print("✓ RAGContext.retrieve_evidence() works")
        
        return True
    except Exception as e:
        print(f"✗ RAG context test failed: {e}")
        return False


def test_orchestrator():
    """Test orchestrator can instantiate."""
    print("\n=== Testing Orchestrator ===")
    
    try:
        from aarta.orchestrator import Orchestrator
        orch = Orchestrator(use_real_llm=False, use_cot=True)
        print("✓ Orchestrator instantiation OK")
        
        # Verify it has the real tool-aware agents
        assert hasattr(orch, 'recon'), "Orchestrator missing recon agent"
        assert hasattr(orch, 'exploit'), "Orchestrator missing exploit agent"
        assert hasattr(orch, 'analysis'), "Orchestrator missing analysis agent"
        print("✓ Orchestrator has all required agents")
        
        return True
    except Exception as e:
        print(f"✗ Orchestrator test failed: {e}")
        return False


def test_memory():
    """Test memory system."""
    print("\n=== Testing Memory System ===")
    
    try:
        from aarta.core.memory import ScanMemory
        mem = ScanMemory(in_memory=True)
        
        # Test write
        mem.write_scan("127.0.0.1", "2024-01-01", ["CVE-2024-1234"], [7.5])
        print("✓ ScanMemory.write_scan() works")
        
        # Test read
        prior = mem.read_prior_scan("127.0.0.1")
        assert prior is not None, "No prior scan found"
        print("✓ ScanMemory.read_prior_scan() works")
        
        # Test delta
        delta = mem.compute_delta("127.0.0.1", ["CVE-2024-1234", "CVE-2024-5678"])
        assert "new_cves" in delta, "Delta missing new_cves"
        print("✓ ScanMemory.compute_delta() works")
        
        return True
    except Exception as e:
        print(f"✗ Memory test failed: {e}")
        return False


def main():
    """Run all integration tests."""
    print("=" * 60)
    print("AARTA Real Tools Integration Test Suite")
    print("=" * 60)
    
    all_passed = True
    
    all_passed &= test_imports()
    all_passed &= test_agent_imports()
    all_passed &= test_schemas()
    all_passed &= test_rag_context()
    all_passed &= test_orchestrator()
    all_passed &= test_memory()
    
    print("\n" + "=" * 60)
    if all_passed:
        print("✓ All integration tests PASSED")
        return 0
    else:
        print("✗ Some integration tests FAILED")
        return 1


if __name__ == "__main__":
    sys.exit(main())
