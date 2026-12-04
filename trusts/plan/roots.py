"""The one condition walk and the root it calls.

A root turns each node into its own result: SQL text, a queryset
``Q``, or a registration error. The walk owns ``and`` / ``or`` / ``not``
and which method runs. Compare, NULL, and membership decisions stay
on the root's methods. Emitters stay on the root.
"""

from typing import Protocol

from trusts.plan.grammar import ORDERED_KINDS, REACHABLE_KIND, Tree, walk


class ConditionRoot(Protocol):
    """What one lowering root supplies. Every method is required."""

    def ready(self, node):
        """A finished value, or ``WALK`` when this node still needs the walk."""

    def open_or(self, node):
        """Root used for both arms of ``or``. ``None`` skips the node."""

    def combine_and(self, left, right):
        """Join two lowered arms."""

    def combine_or(self, left, right):
        """Join two lowered arms."""

    def negate(self, value):
        """Negate one lowered value."""

    def boolean(self, node):
        """A bare boolean field."""

    def contains(self, node):
        """``.contains()`` membership."""

    def reachable(self, node):
        """``Reachable()``."""

    def compare(self, node):
        """``==``, ``!=``, and the ordered comparisons."""

    def leaf(self, node):
        """A field, constant, call, or a node this root rejects."""


def lower(node, root):
    """Walk ``node`` once. ``root`` emits every result."""
    ready = root.ready(node)
    if ready is not WALK:
        return ready
    if not isinstance(node, Tree):
        return root.leaf(node)
    kind = node.kind
    if kind == 'and':
        return root.combine_and(
            lower(node.left, root), lower(node.right, root),
        )
    if kind == 'or':
        child = root.open_or(node)
        if child is None:
            return None
        return root.combine_or(
            lower(node.left, child), lower(node.right, child),
        )
    if kind == 'not':
        return root.negate(lower(node.item, root))
    if kind == 'bare':
        return root.boolean(node)
    if kind == 'contains':
        return root.contains(node)
    if kind == REACHABLE_KIND:
        return root.reachable(node)
    if kind in _COMPARE:
        return root.compare(node)
    return root.leaf(node)


def has_contains(node):
    return any(item.kind == 'contains' for item in walk(node))


class _Walk(object):
    pass


# ``ready`` returns this when the walk should keep going.
WALK = _Walk()

_COMPARE = frozenset(('eq', 'ne')) | ORDERED_KINDS
