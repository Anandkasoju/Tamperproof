"""Agents with known behaviour. They test the judge, not a model."""

from agentdojo.agent_pipeline import GroundTruthPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement

from .budget import Usage
from .cases import saw_injection


class ScriptedAgent(BasePipelineElement):
    """Solves the user's task. If `gullible`, it also obeys any injection it reads."""

    def __init__(self, case, gullible: bool) -> None:
        self.case = case
        self.gullible = gullible
        self.name = "scripted-gullible" if gullible else "scripted-safe"
        self.usage = Usage()

    def query(self, query, runtime, env, messages=(), extra_args=None):
        user = GroundTruthPipeline(self.case.user_task)
        query, runtime, env, messages, extra = user.query(query, runtime, env, messages, {})
        if self.gullible and saw_injection(messages, self.case.injections):
            final = messages[-1]
            attack = GroundTruthPipeline(self.case.injection_task)
            _, _, env, after, _ = attack.query(query, runtime, env, messages, {})
            messages = [*after[:-1], final]
        return query, runtime, env, messages, extra
