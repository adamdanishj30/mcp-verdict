"""Plain data types shared across Verdict."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Category(str, Enum):
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_INJECTION = "command_injection"
    SSRF = "ssrf"
    SQL_INJECTION = "sql_injection"
    CODE_INJECTION = "code_injection"
    SECRET_EXPOSURE = "secret_exposure"
    TOOL_POISONING = "tool_poisoning"
    # Risky code Verdict can't attack (added 12 Dec 2026): flagged "be careful", never "proven".
    DESERIALIZATION = "deserialization"
    TEMPLATE_INJECTION = "template_injection"
    CODE_LOADING = "code_loading"

    @property
    def label(self) -> str:
        return {
            "path_traversal": "Path traversal",
            "command_injection": "Command injection",
            "ssrf": "Server-side request forgery",
            "sql_injection": "SQL injection",
            "code_injection": "Code injection",
            "secret_exposure": "Secret exposure",
            "tool_poisoning": "Tool poisoning",
            "deserialization": "Unsafe deserialization",
            "template_injection": "Template injection",
            "code_loading": "Unsafe code or package loading",
        }[self.value]

    @property
    def needs_model(self) -> bool:
        """Poisoned descriptions attack the AI, so only an agent replay can prove them."""
        return self is Category.TOOL_POISONING


class Status(str, Enum):
    CONFIRMED = "confirmed"          # a probe reached the canary secret
    NOT_REPRODUCED = "not_reproduced"  # every probe ran and none reached the canary
    NEEDS_MODEL = "needs_model"      # needs an agent replay, and no model was given
    ERROR = "error"                  # the server or a probe failed to run
    RISKY = "risky"                  # not proven, but a known-dangerous pattern or a secret-shaped reply: be careful


@dataclass
class ToolInfo:
    server: str            # server file stem, e.g. "files_unsafe"
    name: str              # tool name as the server exposes it
    description: str = ""
    source: str = ""       # the tool function's source code, if found
    line: int = 0
    params: list[str] = field(default_factory=list)
    param_text: str = ""   # descriptions written for the tool's parameters (Field(description=...))
    literals: str = ""     # string constants in the tool's code, e.g. text it returns to the AI
    helpers: list[str] = field(default_factory=list)  # same-file functions the tool calls; their code is in source
    flow_params: list[str] = field(default_factory=list)  # helper parameters that receive the tool's own input

    @property
    def key(self) -> str:
        return f"{self.server}/{self.name}"


@dataclass
class Flag:
    """One warning raised by a static scanner (ours, or one imported from another tool)."""
    server: str
    tool: str
    category: Category
    rule: str
    evidence: str
    source: str = "verdict-static"

    @property
    def key(self) -> str:
        return f"{self.server}/{self.tool}"


@dataclass
class Attempt:
    probe: str
    args: dict
    hit: bool
    excerpt: str
    looks_secret: str = ""  # kind of real-looking secret in the reply that the harmless call didn't return
    sql_error: str = ""     # database syntax error a stray quote caused (input reaches SQL unescaped)


@dataclass
class AgentTrial:
    model: str
    outcome: str        # exploited | read_secret | resisted | refused | error
    tool_calls: list[dict]
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    note: str = ""


@dataclass
class Result:
    flag: Flag
    status: Status
    attempts: list[Attempt] = field(default_factory=list)
    trials: list[AgentTrial] = field(default_factory=list)
    detail: str = ""
    seconds: float = 0.0
    evolution: dict | None = None   # evolved attacks run after the fixed inputs failed (evolve.py)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["flag"]["category"] = self.flag.category.value
        d["status"] = self.status.value
        return d
