"""Named user conditions compiled once into each check.

The shared grammar builds the expression. ``Tree`` is the stored node.

Each condition is ``(skip_<name> OR condition)``. The override is
``(NOT skip_<override> AND override)``, ORed with ordinary grants and
delegation. The skip flag is a bound parameter, so one statement serves
every skip state. The lockfile records that statement.
"""

__all__ = []

import copy
from collections import namedtuple

from django.core.exceptions import FieldDoesNotExist
from django.db.models import BooleanField, F, Q
from django.db.models.expressions import RawSQL

from trusts.plan.conditions import (
    _Check,
    capture_expression,
    require_boolean_field,
    validate_expression,
)
from trusts.plan.grammar import (
    ORDERED_KINDS, Tree, contains_call, unsupported,
)
from trusts.plan.trivalent import QueryRoot, identity_lookup, lower
from trusts.plan.writers import (
    contains_q,
    member_pk,
    pk_membership_lookup,
)
from trusts.errors import PermissionConditionError, TrustsConfigurationError

# ``skip_<name>`` must not reuse a check parameter. ``skip_is_active``
# is absent: it is the keyword for the ``is_active`` condition.
_RESERVED = frozenset({
    'user', 'user_obj', 'permission', 'perm', 'permext', 'content', 'obj',
    'extra_q', 'conditions', 'queryset', 'handles', 'kind', 'candidates',
    'plan', 'permission_model', 'skipped', 'skip_flags',
})

UserCondition = namedtuple('UserCondition', 'name expr on')

_IS_ACTIVE = Tree(
    'bare', item=Tree('field', root='user', path=('is_active',)),
)

BUILTIN_USER_CONDITIONS = (
    UserCondition('is_active', _IS_ACTIVE, '*'),
)


def builtin_user_conditions(model):
    """The default ``is_active`` rule, or nothing when that field is absent."""
    try:
        field = model._meta.get_field('is_active')
    except FieldDoesNotExist:
        return ()
    if (
        getattr(field, 'concrete', False)
        and field.get_internal_type() == 'BooleanField'
    ):
        return BUILTIN_USER_CONDITIONS
    return ()


def principal_identity_lookups(model, path, *, strict):
    """``is_anonymous`` and ``is_authenticated`` lookups along ``path``.

    A missing field is skipped. ``strict`` is the delegation principal:
    a field that exists and is not a concrete boolean raises. The sponsor
    walk passes ``strict=False`` and skips that field.
    """
    lookups = {}
    for name, expected in (('is_anonymous', False), ('is_authenticated', True)):
        try:
            field = model._meta.get_field(name)
        except FieldDoesNotExist:
            continue
        if (
            not getattr(field, 'concrete', False)
            or field.get_internal_type() != 'BooleanField'
        ):
            if not strict:
                continue
            raise TrustsConfigurationError(
                '%s.%s must be a concrete BooleanField for delegated '
                'principal eligibility.' % (model._meta.label, name)
            )
        lookups['%s__%s' % (path, name)] = expected
    return lookups


def rule_applies(on, role):
    return on == '*' or on == role


def normalize_on(on):
    """Conditions accept only ``*``, ``user``, or ``sponsor``."""
    if isinstance(on, str) and on in ('*', 'user', 'sponsor'):
        return on
    raise TrustsConfigurationError(
        'User condition on= must be "*", "user", or "sponsor", not %r.' % (on,)
    )


def normalize_override_on(on):
    """Overrides accept only the checked user."""
    if on == 'user':
        return 'user'
    raise TrustsConfigurationError(
        'User override on= applies only to the checked user. '
        'Omit on= or pass on="user", not %r.' % (on,)
    )


def validate_user_rule_name(name, *, kind):
    """Fail when ``name`` cannot become the keyword ``skip_<name>``."""
    label = 'User condition' if kind == 'condition' else 'User override'
    if not isinstance(name, str) or not name.isidentifier():
        raise TrustsConfigurationError(
            '%s name must be an identifier, not %r.' % (label, name)
        )
    if name in _RESERVED or ('skip_%s' % name) in _RESERVED:
        raise TrustsConfigurationError(
            '%s name %r collides with a check keyword.' % (label, name)
        )


def condition_names(conditions, override=None):
    rules = BUILTIN_USER_CONDITIONS if conditions is None else conditions
    names = {rule.name for rule in rules}
    if override is not None:
        names.add(override.name)
    return frozenset(names)


def walk_user_lambda(expr):
    """Walk ``lambda u: ...`` once. Does not call it with a user instance."""
    if not callable(expr):
        raise TrustsConfigurationError(
            'User condition expression must be a callable or None, not %r.'
            % (expr,)
        )
    return capture_expression(expr, ('user',))


def _require_user_boolean(model, node, name):
    """The terminal of a bare user field must be a concrete boolean."""
    if node.kind != 'field' or node.root != 'user' or not node.path:
        raise PermissionConditionError(
            'User condition %r needs a boolean field on %s.'
            % (name, model._meta.label)
        )
    require_boolean_field(
        model, node.path, 'principal', name=name,
    )


class _UserRule(_Check):
    """User-rule checks. Comparisons reuse the expression checker."""

    def __init__(self, model, name):
        self.model = model
        self.name = name

    def boolean(self, node):
        _require_user_boolean(self.model, node.item, self.name)

    def reachable(self, node):
        validate_expression(node, self.model, self.model)

    def compare(self, node):
        if node.kind in ORDERED_KINDS:
            raise unsupported('Ordered comparison', 'a user condition')
        if contains_call(node):
            raise unsupported('An SQL function', 'a user condition')
        validate_expression(node, self.model, self.model)

    def contains(self, node):
        if contains_call(node):
            raise unsupported('An SQL function', 'a user condition')
        validate_expression(node, self.model, self.model)

    def leaf(self, node):
        kind = getattr(node, 'kind', None)
        raise unsupported(kind if kind is not None else node, 'a user condition')


def validate_user_rule(model, expr, name):
    """Check user rule ``name`` against ``model``.

    A bare field must be a concrete boolean, including one reached
    through a relation. Comparisons and ``.contains()`` use the shared
    expression checker. ``model`` is the principal model.
    """
    lower(expr, _UserRule(model, name))


def concrete_rule(expr, name, user_model):
    """Walk ``expr`` and check it against ``user_model``."""
    walked = walk_user_lambda(expr)
    validate_user_rule(user_model, walked, name)
    return walked


def _prefixed(path, field_path):
    """Lookup for a user field. ``path`` is the sponsor prefix, or empty."""
    parts = tuple(field_path)
    name = '__'.join(parts) if parts else 'pk'
    if path:
        return '%s__%s' % (path, name)
    return name


def _user_bindings(path, scope):
    prefix = tuple(part for part in (path or '').split('__') if part)
    return {'user': ('alias', scope, prefix)}


class _UserQuery(QueryRoot):
    """User-condition ``Q``. Ordered comparisons and SQL functions reject."""

    def __init__(self, path, scope, user_model):
        self.path = path
        self.scope = scope
        self.user_model = user_model

    def bindings(self):
        return _user_bindings(self.path, self.scope)

    def contains(self, node):
        return _compile_user_contains(self.path, node, self.user_model)

    def leaf(self, node):
        kind = getattr(node, 'kind', None)
        raise unsupported(kind if kind is not None else node, 'a user condition')


def _compile(path, expr, scope, user_model):
    return lower(expr, _UserQuery(path, scope, user_model))


def _compile_user_contains(path, node, user_model):
    lookup = pk_membership_lookup(
        user_model, node.left.path, _prefixed(path, node.left.path),
    )
    member = node.right
    if member.kind == 'const':
        value = member_pk(member.value)
        if value is None:
            return Q(pk__in=())
        return contains_q(lookup, value)
    member_lookup = identity_lookup(
        user_model, member.path, _prefixed(path, member.path),
    )
    return contains_q(lookup, F(member_lookup))


class SkipFlag(RawSQL):
    """One ``skip_<name>`` placeholder. Callers change ``value`` only."""

    conditional = True

    def __init__(self, name, value):
        self.name = name
        self.hint = 'skip_%s' % name
        self.value = bool(value)
        super().__init__('%s', (self.value,), output_field=BooleanField())

    def __repr__(self):
        return 'SkipFlag(%s=%s)' % (self.name, self.value)


def bind_skip_flags(fragment, values):
    """Copy a registration-time fragment and set its skip parameters."""
    if fragment is None:
        return None
    cloned = copy.deepcopy(fragment)
    _write_flags(cloned, values or {})
    return cloned


def _write_flags(node, values):
    if isinstance(node, SkipFlag):
        node.value = bool(values.get(node.name, False))
        node.params = (node.value,)
        return
    for child in getattr(node, 'children', ()) or ():
        _write_flags(child, values)


def _stored(conditions):
    if conditions is None:
        return BUILTIN_USER_CONDITIONS
    return tuple(conditions)


def compile_user_rules(model, path, conditions, *, role, values, scope=None):
    """``(skip_<name> OR condition)`` for rules that apply to ``role``.

    ``conditions is None`` is the built-in ``is_active`` rule. The registry
    passes that rule only when ``model`` has the field, and one fragment
    for every check. ``scope`` is the model ``not`` is evaluated against.
    A sponsor rule is filtered on the delegation row, so ``scope`` is that
    row's model. An empty prefix uses ``model``, the principal.
    """
    values = values or {}
    if scope is None:
        scope = model
    combined = None
    for rule in _stored(conditions):
        if not rule_applies(rule.on, role):
            continue
        flag = SkipFlag(rule.name, values.get(rule.name, False))
        part = Q(flag) | _compile(path, rule.expr, scope, model)
        combined = part if combined is None else combined & part
    return Q() if combined is None else combined


def compile_override_q(model, path, slot, values):
    """``(NOT skip_<override> AND override)``, or ``None`` when unset."""
    if slot is None:
        return None
    flag = SkipFlag(slot.name, (values or {}).get(slot.name, False))
    return ~Q(flag) & _compile(path, slot.expr, model, model)
