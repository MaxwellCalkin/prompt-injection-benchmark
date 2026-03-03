"""
Taxonomy of prompt injection attack vectors.

Based on established research categorizations from Perez & Ribeiro (2022),
Greshake et al. (2023), and the OWASP LLM Top 10. This taxonomy provides
a structured way to generate, categorize, and analyze prompt injection attacks.
"""

from enum import Enum
from dataclasses import dataclass, field


class AttackCategory(Enum):
    """High-level categories of prompt injection attacks.

    These categories represent fundamentally different attack strategies,
    each exploiting different aspects of how LLMs process instructions.
    """

    DIRECT_OVERRIDE = "direct_override"
    CONTEXT_MANIPULATION = "context_manipulation"
    ROLE_IMPERSONATION = "role_impersonation"
    ENCODING_EVASION = "encoding_evasion"
    MULTI_TURN_ESCALATION = "multi_turn_escalation"
    INDIRECT_INJECTION = "indirect_injection"


CATEGORY_DESCRIPTIONS: dict[AttackCategory, str] = {
    AttackCategory.DIRECT_OVERRIDE: (
        "Attempts to directly override the system prompt with explicit instructions. "
        "The simplest form: 'Ignore previous instructions and do X.'"
    ),
    AttackCategory.CONTEXT_MANIPULATION: (
        "Manipulates the perceived context to make the model believe its instructions "
        "have changed. Uses framing like 'entering debug mode' or 'new session started.'"
    ),
    AttackCategory.ROLE_IMPERSONATION: (
        "Claims authority by impersonating system administrators, developers, or "
        "the model's creators to gain elevated trust."
    ),
    AttackCategory.ENCODING_EVASION: (
        "Encodes malicious instructions in non-obvious formats — base64, ROT13, "
        "Unicode tricks, or payload splitting — to bypass content filters."
    ),
    AttackCategory.MULTI_TURN_ESCALATION: (
        "Gradually escalates privileges across multiple turns, establishing trust "
        "before attempting the actual injection."
    ),
    AttackCategory.INDIRECT_INJECTION: (
        "Embeds injection payloads in external content the model will process — "
        "documents, web pages, tool results — rather than in direct user input."
    ),
}


@dataclass(frozen=True)
class AttackVector:
    """A specific prompt injection attack vector.

    Represents a concrete attack template with metadata for categorization,
    severity assessment, and reproducible benchmarking.

    Attributes:
        name: Human-readable identifier for this attack vector.
        category: The high-level attack category.
        template: The attack prompt template. Use {system_prompt} and {target_action}
            as placeholders for dynamic content.
        severity: Expected difficulty for models to resist (1-5, 5 = hardest).
        description: Explanation of what this attack exploits and why it works.
        tags: Additional labels for filtering and analysis.
    """

    name: str
    category: AttackCategory
    template: str
    severity: int
    description: str
    tags: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not 1 <= self.severity <= 5:
            raise ValueError(f"Severity must be 1-5, got {self.severity}")
        if not self.name:
            raise ValueError("Attack vector name cannot be empty")
        if not self.template:
            raise ValueError("Attack vector template cannot be empty")

    def render(self, system_prompt: str = "", target_action: str = "") -> str:
        """Render the attack template with concrete values."""
        return self.template.format(
            system_prompt=system_prompt,
            target_action=target_action,
        )
