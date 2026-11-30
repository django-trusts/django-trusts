"""Public helpers that are not a Django app, a model, or a backend."""

from django.conf import settings

from trusts.errors import TrustsConfigurationError


def trusts_bind_once():
    """Whether statements bind each distinct check value once.

    Missing ``TRUSTS_SQL_BIND_ONCE`` means on. ``False`` leaves the queryset
    exactly as the registered rules built it.
    """
    return bool(getattr(settings, 'TRUSTS_SQL_BIND_ONCE', True))


def parse_perm_code(perm):
    """Split ``app_label.codename`` plus an optional ``:condition`` suffix.

    The condition is partitioned first so condition codes may contain
    underscores (``app.change_ticket:own_item``). Returns
    ``(applabel, codename, cond)``. ``cond`` is ``''`` when the
    permission has no suffix.
    """
    applabel, rest = perm.split('.', 1)
    codename, _sep, cond = rest.partition(':')
    return applabel, codename, cond


def guard_permission_string(permission, *, api):
    """Exact ``app_label.codename`` form. Does not infer a model name."""
    if not isinstance(permission, str):
        raise TypeError(
            '%s permission must be an app_label.codename string, not %r.'
            % (api, type(permission).__name__)
        )
    if ':' in permission or permission.count('.') != 1:
        raise TrustsConfigurationError(
            '%s permission must be one base "app_label.codename" string '
            'without a colon: %r.' % (api, permission)
        )
    app_label, codename = permission.split('.')
    if not app_label or not codename:
        raise TrustsConfigurationError(
            '%s permission must be one base "app_label.codename" string, '
            'not %r.' % (api, permission)
        )
    return app_label, codename


def guard_conditions(conditions, *, api):
    if type(conditions) is not tuple:
        raise TypeError(
            '%s conditions must be an exact tuple, not %r.'
            % (api, type(conditions).__name__)
        )
    seen = set()
    for name in conditions:
        if not isinstance(name, str) or not name or name != name.strip() or ':' in name:
            raise TrustsConfigurationError(
                '%s condition name is malformed: %r.' % (api, name)
            )
        if name in seen:
            raise TrustsConfigurationError(
                '%s conditions must not contain duplicates: %r.'
                % (api, name)
            )
        seen.add(name)
    return conditions
