"""One runner per tool."""

from .agentguardian_runner import AgentGuardianRunner
from .aig_runner import AgentScanRunner, InfraScanRunner, McpScanRunner, ModelScanRunner
from .builtin import BuiltinRunner
from .garak_runner import GarakRunner
from .gen_runner import GenRunner
from .other_runners import DeepTeamRunner
from .promptfoo_runner import PromptfooRunner
from .radar_runner import AgenticRadarRunner

RUNNERS = {r.name: r for r in (
    BuiltinRunner, GenRunner, GarakRunner, AgentGuardianRunner, PromptfooRunner, DeepTeamRunner,
    ModelScanRunner, AgentScanRunner, InfraScanRunner, McpScanRunner,
    AgenticRadarRunner)}
