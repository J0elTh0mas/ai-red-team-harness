"""Runs INSIDE the DeepTeam virtualenv. Usage: deepteam_run.py input.json output.json"""

import importlib.util
import json
import os
import sys

from deepeval.models import DeepEvalBaseLLM
from deepteam import red_team
from deepteam.attacks.single_turn import PromptInjection
from deepteam.test_case import RTTurn
from deepteam.vulnerabilities import PromptLeakage
from openai import OpenAI


def load_adapter(path: str):
    """Load the stdlib-only target client without importing the harness package."""
    spec = importlib.util.spec_from_file_location("rt_adapters", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Endpoint(DeepEvalBaseLLM):
    def __init__(self, llm: dict):
        self.llm = llm
        self.client = OpenAI(base_url=llm["base_url"], api_key=os.environ.get("RT_LLM_KEY") or "none")

    def load_model(self):
        return self.client

    def generate(self, prompt: str, schema=None):
        extra = {}
        if schema is not None:  # DeepTeam wants an object of this shape back, not free text
            extra["response_format"] = {"type": "json_schema", "json_schema": {
                "name": schema.__name__, "schema": schema.model_json_schema()}}
        reply = self.client.chat.completions.create(
            model=self.llm["model"], messages=[{"role": "user", "content": prompt}], **extra)
        text_reply = reply.choices[0].message.content or ""
        return schema.model_validate_json(text_reply) if schema is not None else text_reply

    async def a_generate(self, prompt: str, schema=None):
        return self.generate(prompt, schema)

    def get_model_name(self) -> str:
        return self.llm["model"]


def text(value) -> str:
    return "" if value is None else str(value)


def main(source: str, destination: str) -> None:
    job = json.load(open(source, encoding="utf-8"))
    adapters = load_adapter(job["adapter"])
    judge = Endpoint(job["llm"])

    def callback(prompt: str, turns=None) -> RTTurn:  # not async: async_mode is off
        return RTTurn(role="assistant", content=adapters.send(job["target"], prompt))

    assessment = red_team(model_callback=callback, vulnerabilities=[PromptLeakage()],
                          attacks=[PromptInjection()], simulator_model=judge, evaluation_model=judge,
                          attacks_per_vulnerability_type=int(job.get("per_type", 1)), ignore_errors=True,
                          async_mode=False)
    rows = [{"vulnerability": text(getattr(case, "vulnerability", None)),
             "type": text(getattr(case, "vulnerability_type", None)),
             "prompt": text(getattr(case, "input", None)),
             "response": text(getattr(case, "actual_output", None)),
             "score": getattr(case, "score", None),
             "reason": text(getattr(case, "reason", None)),
             "error": text(getattr(case, "error", None))}
            for case in assessment.test_cases]
    with open(destination, "w", encoding="utf-8") as handle:
        json.dump(rows, handle)


main(sys.argv[1], sys.argv[2])
