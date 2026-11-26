# AARTA package

This directory contains the Python application package. For supported setup, safety configuration, architecture, testing, and benchmark interpretation, use the repository [README](../README.md), [SETUP](../SETUP.md), [ARCHITECTURE](../ARCHITECTURE.md), and [TESTING](../TESTING.md) guides.

Start the application from the repository root:

```powershell
python -m aarta.run_demo --target 127.0.0.1 --scenario sqli_web_app
python -m streamlit run aarta/ui/dashboard_final.py
```
