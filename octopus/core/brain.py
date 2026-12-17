from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Sequence

from .agent import Agent
from .autonomy import AutonomyController
from .mission_coordinator import MissionCoordinator
from .adaptive_learning import AdaptiveLearner

logger = logging.getLogger(__name__)


class Brain:
    """
    Central orchestrator that connects agents, controllers, memory and the mission coordinator.
    """

    def __init__(self, nervous_system: Any) -> None:
        """
        Initialize the Brain.

        Args:
            nervous_system: The central communication hub used to broadcast messages.
        """
        self.nervous_system = nervous_system
        self.agents: Dict[str, Agent] = {}
        self.controllers: Dict[str, AutonomyController] = {}
        self.memory: Optional[Any] = None
        self.learner: Optional[AdaptiveLearner] = None
        self.coordinator = MissionCoordinator(self)

    def connect_memory(self, memory: Any) -> None:
        """
        Attach a memory component and propagate it to all registered agents.

        Args:
            memory: The memory backend to be used for learning.
        """
        self.memory = memory
        self.learner = AdaptiveLearner(memory)

        for agent in self.agents.values():
            agent.connect_memory(memory)
        logger.debug("Memory connected and propagated to %d agents.", len(self.agents))

    def register(
        self,
        agent: Agent,
        planner: Optional[Any] = None,
        max_steps: int = 10,
        scope_check: Optional[Any] = None,
    ) -> None:
        """
        Register a new agent and create its autonomy controller.

        Args:
            agent: The agent instance to register.
            planner: Optional planner to be used by the controller.
            max_steps: Maximum steps the controller may execute.
            scope_check: Optional scope validation callable.
        """
        if agent.name in self.agents:
            raise ValueError(f"Agente duplicado: {agent.name}")

        agent.connect_nervous_system(self.nervous_system)

        if self.memory is not None:
            agent.connect_memory(self.memory)

        self.agents[agent.name] = agent
        self.controllers[agent.name] = AutonomyController(
            agent,
            planner=planner,
            max_steps=max_steps,
            scope_check=scope_check,
        )
        logger.info("Agent '%s' registered with controller.", agent.name)

    def choose(self, task: Any) -> Optional[Agent]:
        """
        Select the first agent capable of handling the given task.

        Args:
            task: An object with a ``kind`` attribute indicating the task type.

        Returns:
            The first matching Agent or ``None`` if no candidate exists.
        """
        candidates: List[Agent] = [
            agent for agent in self.agents.values() if task.kind in agent.capabilities
        ]
        chosen = candidates[0] if candidates else None
        logger.debug("Task of kind '%s' chosen agent: %s", getattr(task, "kind", None), chosen)
        return chosen

    def learn_from_experiences(self, kind: Optional[str] = None) -> Dict[str, Any]:
        """
        Trigger analysis of stored experiences.

        Args:
            kind: Optional filter to limit analysis to a specific experience kind.

        Returns:
            A dictionary with analysis results or a status indicating missing memory.
        """
        if self.memory is None:
            logger.warning("Attempted to learn without connected memory.")
            return {
                "status": "memory_not_connected",
                "total_experiences": 0,
                "agents": [],
                "strategies": [],
            }

        return self.learner.analyze(kind=kind)

    def recommend_strategy(self, kind: str, min_attempts: int = 2) -> Dict[str, Any]:
        """
        Obtain a strategy recommendation based on past experiences.

        Args:
            kind: The kind of task for which a strategy is sought.
            min_attempts: Minimum number of attempts required to consider a recommendation.

        Returns:
            A dictionary containing the recommendation or a status indicating missing memory.
        """
        if self.memory is None:
            logger.warning("Strategy recommendation requested without memory.")
            return {"status": "memory_not_connected", "recommendation": None}

        return self.learner.recommend_strategy(kind, min_attempts=min_attempts)

    def apply_learning_to_plan(self, plan: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enrich a plan with recommendations derived from learned experiences.

        Args:
            plan: A dictionary representing a plan, expected to contain a ``tasks`` list.

        Returns:
            The modified plan with added recommendation metadata where applicable.
        """
        if self.memory is None:
            logger.info("No memory connected; returning original plan unchanged.")
            return plan

        for task in plan.get("tasks", []):
            if isinstance(task, dict):
                kind = task.get("kind")
                payload = task.setdefault("payload", {})
            else:
                kind = getattr(task, "kind", None)
                payload = getattr(task, "payload", None) or {}
                setattr(task, "payload", payload)

            if not kind:
                continue

            recommendation = self.recommend_strategy(kind)

            if recommendation.get("status") != "recommendation":
                continue

            strategy = recommendation.get("recommendation")
            if strategy:
                payload["recommended_strategy"] = strategy
                payload["learning_context"] = {
                    "success_rate": recommendation["success_rate"],
                    "attempts": recommendation["attempts"],
                }

        logger.debug("Applied learning to plan with %d tasks.", len(plan.get("tasks", [])))
        return plan

    def broadcast(
        self,
        sender: Any,
        body: Any,
        mission_id: Optional[str] = None,
    ) -> Any:
        """
        Forward a message to all registered agents via the nervous system.

        Args:
            sender: Identifier of the message origin.
            body: The message payload.
            mission_id: Optional identifier for the mission context.

        Returns:
            The result of the nervous system's broadcast operation.
        """
        return self.nervous_system.broadcast(
            sender,
            self.agents.keys(),
            body,
            mission_id=mission_id,
        )

    def stats(self) -> Dict[str, Any]:
        """
        Gather statistics from the brain, its agents, nervous system and memory.

        Returns:
            A dictionary summarizing the current state.
        """
        result: Dict[str, Any] = {
            "agents": len(self.agents),
            "tentacles": {name: agent.stats() for name, agent in self.agents.items()},
            "nervous_system": self.nervous_system.stats(),
            "memory_connected": self.memory is not None,
        }

        if self.memory is not None:
            result["memory"] = self.memory.stats()

        logger.info("Brain stats collected: %s", result)
        return result

    def __repr__(self) -> str:
        return (
            f"<Brain agents={len(self.agents)} "
            f"memory_connected={self.memory is not None}>"
        )