# Testing and evaluation

## Automated checks

Run the tests with:

```powershell
python -m pytest tests -q
```

The suite covers schemas, scope validation, pipeline state flow, scenario data, parsing, reporting, memory, and benchmark helper functions. Tool wrappers are tested without starting external scanners; real tool behavior depends on local installations and an authorized lab.

## Mock scenarios

Run one local simulation:

```powershell
python -m aarta.run_demo --target 127.0.0.1 --scenario sqli_web_app
```

Run the benchmark set:

```powershell
python -m aarta.benchmark --output-dir benchmark_output
```

## Metric interpretation

All bundled benchmark rows are simulated. Detection rate is recall over `expected_finding_ids`. False-positive rate is the number of detected known-negative indicators divided by the number labeled as known negatives. Attack-chain accuracy is exact ordered-step matching against the scenario's expected chain. Time-to-report is wall-clock time and is environment-dependent.

These metrics characterize the bundled fixtures and deterministic mock behavior only. They do not estimate production performance, exploit success, or generalization. There are only three scenarios, and exact chain matching gives no partial credit.
