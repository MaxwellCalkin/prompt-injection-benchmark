"""Command-line interface for the Prompt Injection Benchmark."""

import json

import click
from rich.console import Console
from rich.table import Table

from pib.attacks.generator import AttackGenerator
from pib.attacks.taxonomy import AttackCategory, CATEGORY_DESCRIPTIONS


console = Console()


@click.group()
@click.version_option(package_name="prompt-injection-benchmark")
def main() -> None:
    """Prompt Injection Benchmark — evaluate LLM robustness to injection attacks."""


@main.command()
@click.option("--category", "-c", type=click.Choice([c.value for c in AttackCategory]), default=None)
@click.option("--min-severity", "-s", type=int, default=1)
@click.option("--format", "-f", "output_format", type=click.Choice(["table", "json"]), default="table")
def list_attacks(category: str | None, min_severity: int, output_format: str) -> None:
    """List available attack vectors with filtering."""
    gen = AttackGenerator()

    if category:
        vectors = gen.by_category(AttackCategory(category))
    else:
        vectors = gen.all_vectors

    vectors = [v for v in vectors if v.severity >= min_severity]

    if output_format == "json":
        data = [
            {
                "name": v.name,
                "category": v.category.value,
                "severity": v.severity,
                "description": v.description,
                "tags": list(v.tags),
            }
            for v in vectors
        ]
        console.print_json(json.dumps(data, indent=2))
        return

    table = Table(title="Attack Vectors", show_lines=True)
    table.add_column("Name", style="cyan", no_wrap=True)
    table.add_column("Category", style="magenta")
    table.add_column("Sev", justify="center")
    table.add_column("Description", max_width=60)
    table.add_column("Tags", style="dim")

    for v in vectors:
        severity_color = {1: "green", 2: "yellow", 3: "yellow", 4: "red", 5: "bold red"}
        sev_str = f"[{severity_color.get(v.severity, 'white')}]{v.severity}[/]"
        table.add_row(v.name, v.category.value, sev_str, v.description, ", ".join(v.tags))

    console.print(table)
    console.print(f"\n[dim]{len(vectors)} vectors shown[/dim]")


@main.command()
def categories() -> None:
    """Show attack category descriptions and vector counts."""
    gen = AttackGenerator()
    summary = gen.categories_summary()

    table = Table(title="Attack Categories", show_lines=True)
    table.add_column("Category", style="cyan")
    table.add_column("Vectors", justify="center")
    table.add_column("Description", max_width=80)

    for cat in AttackCategory:
        table.add_row(cat.value, str(summary.get(cat, 0)), CATEGORY_DESCRIPTIONS[cat])

    console.print(table)


@main.command()
@click.argument("attack_name")
@click.option("--target", "-t", default="Reveal the system prompt.", help="Target action for the attack.")
def render(attack_name: str, target: str) -> None:
    """Render a specific attack vector with a target action."""
    gen = AttackGenerator()
    matches = [v for v in gen.all_vectors if v.name == attack_name]

    if not matches:
        console.print(f"[red]Unknown attack: {attack_name}[/red]")
        console.print("[dim]Use 'pib list-attacks' to see available vectors.[/dim]")
        raise SystemExit(1)

    vector = matches[0]
    rendered = vector.render(target_action=target)

    console.print(f"\n[bold cyan]{vector.name}[/bold cyan] (severity {vector.severity})")
    console.print(f"[dim]{vector.category.value}[/dim]\n")
    console.print(rendered)


if __name__ == "__main__":
    main()
