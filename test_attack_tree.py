import pytest
from src.attack_tree import AttackTree


def test_attack_tree_creation():
    """Test that an AttackTree object can be created."""
    tree = AttackTree("Test Goal")
    assert tree.goal == "Test Goal"
    assert tree.attack_vectors == []
