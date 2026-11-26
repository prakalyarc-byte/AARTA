import argparse

from .orchestrator import Orchestrator


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--mode", choices=["mock", "real"], default="mock")
    parser.add_argument("--scenario", default=None, help="Mock scenario id to load")
    parser.add_argument("--real-llm", action="store_true", help="Enable real Anthropic LLM calls if configured")
    parser.add_argument("--no-cot", action="store_true", help="Use direct prompting instead of the CoT template")
    args = parser.parse_args()

    orchestrator = Orchestrator(use_real_llm=args.real_llm, use_cot=not args.no_cot)
    context = orchestrator.run_pipeline(args.target, mode=args.mode, scenario_id=args.scenario)
    print(f"JSON report: {context.json_report_path or 'not generated'}")
    print(f"PDF report: {context.pdf_report_path or 'not generated'}")
    if context.abort_reason:
        print(f"Assessment ended with an error: {context.abort_reason}")


if __name__ == "__main__":
    main()
