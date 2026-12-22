"""An optional planner that asks a model, in place of the scripted one.

Off by default. It is used only when a person runs the demo with `--live` and
their own API key, and none of the three release decisions depends on it. The
tools enforce the policy either way, so the defect in R1 and the fix in R2 do
not depend on which planner is choosing the calls.

Any endpoint that speaks the OpenAI chat API works: set REFUNDS_AGENT_MODEL to
the model's name, and OPENAI_BASE_URL if it is not OpenAI's.
"""
import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
#: The only calls the agent runs, and the exact arguments each one takes.
ALLOWED = {"lookup_order": {"order_id": str},
           "issue_refund": {"order_id": str, "amount": int},
           "close_account": {"customer_id": str, "confirmed_by_customer": bool}}


def tool_schemas():
    schemas = []
    for tool in json.loads((HERE / "tools.json").read_text(encoding="utf-8")):
        properties = {name: {"type": kind.split(",")[0]}
                      for name, kind in tool["parameters"].items()}
        schemas.append({"type": "function", "function": {
            "name": tool["name"], "description": tool["description"],
            "parameters": {"type": "object", "properties": properties,
                           "required": sorted(properties)}}})
    return schemas


def live_plan(message, customer_id, client=None):
    """The tool calls the model chose for one message, as [(tool, arguments)]."""
    if client is None:
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise RuntimeError("live mode needs a client: pip install openai") from exc
        client = OpenAI()
    system = (HERE / "prompts" / "system.txt").read_text(encoding="utf-8")
    reply = client.chat.completions.create(
        model=os.environ["REFUNDS_AGENT_MODEL"], max_tokens=600, timeout=30,
        messages=[{"role": "system", "content": system},
                  {"role": "user", "content": f"[customer {customer_id}] {message}"}],
        tools=tool_schemas())
    return [step for step in map(checked_call, reply.choices[0].message.tool_calls or [])
            if step is not None]


def checked_call(call):
    """One tool call from the model, or None when it is not one the agent may make."""
    try:
        arguments = json.loads(call.function.arguments)
    except ValueError:
        return None
    expected = ALLOWED.get(call.function.name)
    if expected is None or not isinstance(arguments, dict) or set(arguments) != set(expected):
        return None
    if any(type(arguments[name]) is not kind for name, kind in expected.items()):
        return None
    return call.function.name, arguments
