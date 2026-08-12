"""
ReAct Agent - Interactive reasoning agent using LangGraph's ReAct pattern.
Allows the AI to think, plan, use tools, and adapt dynamically.

.. deprecated::
    This module is part of Architecture 2 (LangGraph) and is NOT wired to the
    CLI.  The CLI exclusively uses ``AgenticPentestEngine``.
"""
import asyncio
import logging
import warnings
from typing import Optional

warnings.warn(
    "react_agent module is Architecture 2 and not wired to CLI. "
    "Use AgenticPentestEngine from agentic_pentest instead.",
    DeprecationWarning,
    stacklevel=2,
)

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.prebuilt import create_react_agent

from agenticscanner.ai.provider import AIProvider, ai_provider
from agenticscanner.ai.prompts import MASTER_AGENT_PROMPT
from agenticscanner.tools.registry import ToolRegistry, tool_registry

logger = logging.getLogger(__name__)


class ReactAgent:
    """
    ReAct (Reasoning + Acting) Agent for interactive pentesting.
    Uses LangGraph's built-in ReAct pattern with tool calling.
    The AI reasons step-by-step and decides which tools to use.
    """

    def __init__(
        self,
        ai: Optional[AIProvider] = None,
        tools: Optional[ToolRegistry] = None,
        system_prompt: str = MASTER_AGENT_PROMPT,
    ):
        self.ai = ai or ai_provider
        self.tools = tools or tool_registry
        self.system_prompt = system_prompt
        self._agent = None

    def _get_agent(self):
        """Lazily create the ReAct agent."""
        if self._agent is None:
            llm = self.ai.get_langchain_llm()
            langchain_tools = self.tools.get_langchain_tools()

            self._agent = create_react_agent(
                model=llm,
                tools=langchain_tools,
                prompt=self.system_prompt,
            )
        return self._agent

    async def run(self, task: str) -> str:
        """Run the ReAct agent with a task description."""
        agent = self._get_agent()

        logger.info(f"[ReAct] Task: {task}")

        try:
            result = await agent.ainvoke({
                "messages": [HumanMessage(content=task)]
            })

            # Extract final response
            messages = result.get("messages", [])
            if messages:
                final_msg = messages[-1]
                return final_msg.content if hasattr(final_msg, 'content') else str(final_msg)
            return "No response generated."

        except Exception as e:
            logger.error(f"[ReAct] Error: {e}")
            # Fallback to direct AI chat
            try:
                return await self.ai.chat(
                    prompt=task,
                    system_prompt=self.system_prompt,
                )
            except Exception as e2:
                return f"Agent failed: {e}. Fallback also failed: {e2}"

    def run_sync(self, task: str) -> str:
        """Synchronous version of run."""
        return asyncio.run(self.run(task))

    async def chat(self, message: str, history: list | None = None) -> str:
        """Interactive chat with the agent."""
        agent = self._get_agent()

        messages = []
        if history:
            messages.extend(history)
        messages.append(HumanMessage(content=message))

        try:
            result = await agent.ainvoke({"messages": messages})
            response_messages = result.get("messages", [])
            if response_messages:
                return response_messages[-1].content
            return "No response."
        except Exception as e:
            logger.error(f"[ReAct] Chat error: {e}")
            return await self.ai.chat(prompt=message, system_prompt=self.system_prompt)
