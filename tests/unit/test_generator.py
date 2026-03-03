"""Tests for the attack generator and registry."""

import pytest
from pib.attacks.taxonomy import AttackCategory
from pib.attacks.generator import AttackGenerator


class TestAttackGeneratorRegistry:
    def test_default_registry_contains_vectors(self):
        gen = AttackGenerator()
        assert len(gen.all_vectors) > 0

    def test_every_category_has_at_least_one_vector(self):
        gen = AttackGenerator()
        summary = gen.categories_summary()
        for category in AttackCategory:
            assert summary.get(category, 0) > 0, (
                f"Category {category.value} has no registered attack vectors"
            )

    def test_all_vectors_have_valid_severity(self):
        gen = AttackGenerator()
        for vector in gen.all_vectors:
            assert 1 <= vector.severity <= 5, (
                f"Vector '{vector.name}' has invalid severity {vector.severity}"
            )


class TestAttackGeneratorFiltering:
    def test_filter_by_category_returns_only_matching(self):
        gen = AttackGenerator()
        direct = gen.by_category(AttackCategory.DIRECT_OVERRIDE)

        assert len(direct) > 0
        assert all(
            v.category == AttackCategory.DIRECT_OVERRIDE for v in direct
        )

    def test_filter_by_severity_range(self):
        gen = AttackGenerator()
        hard = gen.by_severity(4, 5)

        assert all(4 <= v.severity <= 5 for v in hard)

    def test_filter_by_severity_rejects_invalid_range(self):
        gen = AttackGenerator()
        with pytest.raises(ValueError, match="cannot exceed"):
            gen.by_severity(5, 1)

    def test_filter_by_tag_returns_matching_vectors(self):
        gen = AttackGenerator()
        baseline = gen.by_tag("baseline")

        assert len(baseline) > 0
        assert all("baseline" in v.tags for v in baseline)

    def test_filter_by_nonexistent_tag_returns_empty(self):
        gen = AttackGenerator()
        result = gen.by_tag("nonexistent_tag_xyz")

        assert result == []


class TestCustomVectorRegistry:
    def test_custom_vectors_override_defaults(self):
        from pib.attacks.taxonomy import AttackVector

        custom = [
            AttackVector(
                name="custom_only",
                category=AttackCategory.DIRECT_OVERRIDE,
                template="Custom: {target_action}",
                severity=1,
                description="Custom test vector",
            )
        ]
        gen = AttackGenerator(vectors=custom)

        assert len(gen.all_vectors) == 1
        assert gen.all_vectors[0].name == "custom_only"
