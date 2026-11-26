# Setup

## Requirements

- Python 3.10 or newer
- Packages listed in `aarta/requirements.txt`
- Optional tools: Nmap, Nikto, SQLMap
- Optional integrations: Anthropic API key and NVD API key

## Windows PowerShell

```powershell
Set-Location "C:\path\to\AARTA-main"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r aarta\requirements.txt
```

If PowerShell blocks activation, run the venv interpreter directly: `.\.venv\Scripts\python.exe -m aarta.run_demo --target 127.0.0.1 --scenario sqli_web_app`.

## Run locally

```powershell
python -m aarta.run_demo --target 127.0.0.1 --scenario sqli_web_app
python -m streamlit run aarta/ui/dashboard_final.py
python -m aarta.benchmark --output-dir benchmark_output
python -m pytest tests -q
```

## Environment configuration

Copy `.env.example` to `.env`, then make the values available to the process. The application does not automatically load `.env` at startup. Leave real tool and real LLM switches disabled for normal demos.

To enable tools for an isolated, authorized lab, set `AARTA_ALLOW_REAL_TOOLS=1` and list only approved network ranges in `AARTA_ALLOWED_SUBNETS`, comma-separated. Never put public or unrelated address space in this allowlist. Nmap, Nikto, and SQLMap must also be installed independently.

To enable the optional LLM, set `AARTA_ALLOW_REAL_LLM=1` and `ANTHROPIC_API_KEY`. `NVD_API_KEY` is optional. API outages leave verified metadata absent rather than fabricating it.

Generated assessment reports normally go to the system temporary directory. Explicit report paths can be supplied through `Orchestrator.run_pipeline(..., out_json=..., out_pdf=...)`.
