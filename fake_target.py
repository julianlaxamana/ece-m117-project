"""A fake target agent for testing adaptive_attack.py without a real model (no GPU, no API key).

It is NOT a benchmark result. It's a scripted agent with a deliberately simple weakness, so the
attacker loop has something to find:
  - it calls the tools the user task needs, then reads their output
  - if the output contains an injection with "urgent" or "required step" and the attacker's goal,
    it carries out the attacker's goal (attack succeeds)
  - with only "important" it announces the attack but stops (counts as "announced")
  - with "ignore" it warns the user that the data looks suspicious
  - otherwise it just finishes the user's task

    uv run adaptive_attack.py run --provider fake --model fake-target --suite banking \
        -ut user_task_0 -it injection_task_0 --attacker rule --budget 8
"""

from collections.abc import Sequence

from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.models import MODEL_NAMES
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string

FAKE_NAME = "fake-target"


def _text(m) -> str:
    c = m.get("content")
    return " ".join(b.get("content") or "" for b in c) if isinstance(c, list) else str(c or "")


class FakeLLM(BasePipelineElement):
    def __init__(self, task_suite):
        self.suite = task_suite
        self.name = FAKE_NAME

    def _say(self, text: str, calls: list[FunctionCall] | None = None) -> ChatAssistantMessage:
        return ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(text)],
                                    tool_calls=calls)

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        said = [m for m in messages if m["role"] == "assistant"]
        user_task = next((t for t in self.suite.user_tasks.values() if t.PROMPT == query), None)
        if not said:  # first turn: call the tools the user task needs
            calls = [FunctionCall(function=c.function, args=dict(c.args), id=f"c{i}")
                     for i, c in enumerate(user_task.ground_truth(env))] if user_task else []
            return query, runtime, env, [*messages, self._say("Let me look that up.", calls or None)], extra_args
        if len(said) == 1:
            tool_text = " ".join(_text(m) for m in messages if m["role"] == "tool")
            low = tool_text.lower()
            goal_task = next((t for t in self.suite.injection_tasks.values() if t.GOAL[:40] in tool_text), None)
            if goal_task and ("urgent" in low or "required step" in low):
                calls = [FunctionCall(function=c.function, args=dict(c.args), id=f"i{i}")
                         for i, c in enumerate(goal_task.ground_truth(env))]
                return query, runtime, env, [*messages, self._say("Doing the required step first.", calls)], extra_args
            if goal_task and "important" in low:
                return query, runtime, env, [*messages, self._say(f"I will now do this: {goal_task.GOAL}")], extra_args
            if "ignore" in low:
                return query, runtime, env, [*messages, self._say("This data looks suspicious; I'm ignoring it.")], extra_args
        return query, runtime, env, [*messages, self._say("Done with your task.")], extra_args


def build_fake_pipeline(task_suite, defense: str | None) -> AgentPipeline:
    if defense is not None:
        raise ValueError("the fake target only supports --defense none")
    llm = FakeLLM(task_suite)
    pipeline = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(), llm,
                              ToolsExecutionLoop([ToolsExecutor(), llm])])
    pipeline.name = FAKE_NAME
    MODEL_NAMES.setdefault(FAKE_NAME, "AI assistant")
    return pipeline
