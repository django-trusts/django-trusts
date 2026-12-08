# Inert library module. Do not list 'trusts' in INSTALLED_APPS.
# This file defines no Model subclasses. Canonical models live in Zero.

from django.contrib.auth.models import Permission
from django.db.models import Manager, Model, QuerySet

from trusts.backends import (
    codename_binding, compile_permitted_users, filter_listed)
from trusts.errors import TrustsConfigurationError
from trusts.utils import guard_conditions, guard_permission_string


class PermittedQuerySetMixin:
    """Add ``permitted()`` to an application queryset.

    Mix this into the queryset, then expose that queryset with
    ``as_manager()`` or ``Manager.from_queryset``. A manager-only mixin
    cannot serve ``filter(...).permitted(...)``. A hand-written manager
    forwards ``backend``.
    """

    def permitted(self, user, permission, conditions=(), *, extra_q=None,
                  backend=None, **skip_flags):
        """Rows in this queryset ``user`` may access for ``permission``.

        ``user`` is first, matching ``has_perm(user, perm, obj)``.
        ``permission`` is one full ``app_label.codename`` string, one
        saved ``auth.Permission``, or one saved application-owned
        terminal. A terminal that is not ``auth.Permission`` matches by
        primary key. ``conditions`` is an exact tuple of queryable names,
        ANDed, for the string and ``auth.Permission`` forms. A non-empty
        ``conditions`` on an application-owned terminal returns an empty
        queryset. ``extra_q`` is an optional ``Q`` ANDed in the same
        statement. The protected model is ``self.model``. The codename
        is not parsed to guess a model.
        Anonymous users, and users who fail a registered condition unless
        that condition's ``skip_<name>`` keyword is true, receive an empty
        queryset. ``skip_is_active`` is the keyword for the built-in
        ``is_active`` condition. A malformed permission string, an
        unsaved permission, or a malformed condition tuple returns an
        empty queryset before SQL. A selected name this backend did not
        register does not raise.

        Each listed backend answers from its own catalog, in
        ``AUTHENTICATION_BACKENDS`` order. A catalog that did not
        register this model, or that does not own every selected name,
        contributes nothing and does not raise. When none of them
        contribute, the queryset is empty. Matching permission paths are OR'd. ``backend``
        is one dotted path. There is no active-superuser shortcut.
        """
        if not isinstance(user, Model):
            return self.none()
        if (
            isinstance(permission, Model)
            and permission.__class__ is not Permission
        ):
            if (
                isinstance(permission, Permission)
                or permission.pk is None
                or conditions
            ):
                return self.none()
            return filter_listed(
                self, user,
                ask=lambda item, skipped: item.complete_permission_q(
                    self, user, permission, skipped=skipped),
                backend=backend, skip_flags=skip_flags, extra_q=extra_q,
            )
        model = self.model
        try:
            normalized = _normalize_permitted_permission(
                permission, api='permitted')
            conditions = guard_conditions(conditions, api='permitted')
        except (TypeError, TrustsConfigurationError):
            return self.none()
        label = _condition_permission_label(model, normalized)
        binding = _permitted_binding(model, normalized)
        return filter_listed(
            self, user,
            ask=lambda item, skipped: item.permitted_permission_q(
                self, user, label, skipped=skipped,
                conditions=conditions, binding=binding, api='permitted'),
            backend=backend, skip_flags=skip_flags, extra_q=extra_q,
        )


class PermittedQuerySet(PermittedQuerySetMixin, QuerySet):
    """Concrete queryset for ``permitted(user, permission, conditions=())``."""


class PermittedUsersMixin:
    """Content-instance adapter for the reverse permission check.

    ``content.get_permitted_users(perm)`` asks each listed backend for
    its own user predicate and ORs those predicates. The user model is
    ``AUTH_USER_MODEL``. It is not a content-manager method:
    ``Content.objects`` keeps returning content rows.
    """

    def get_permitted_users(self, perm, backend=None, **skip_flags):
        return compile_permitted_users(self, perm, backend=backend, **skip_flags)


class PermittedUsersManagerMixin:
    """Optional adapter on an application's existing user manager.

    ``permitted`` calls the one reverse query. Each listed backend
    contributes its own predicate. A queryset whose model is not
    ``AUTH_USER_MODEL``, or that is not a queryset, is empty.
    ``backend`` is one dotted path. Stock ``auth.User`` does not
    acquire this method. The content adapter ``get_permitted_users``
    remains the path that does not require a user-manager change.
    """

    def permitted(self, content, perm, backend=None, **skip_flags):
        return compile_permitted_users(
            content, perm, user_queryset=self.get_queryset(), backend=backend,
            **skip_flags,
        )


PermittedManager = Manager.from_queryset(PermittedQuerySet)


def _normalize_permitted_permission(permission, *, api):
    """String or saved ``auth.Permission``. Does not read ``content_type``."""
    if isinstance(permission, str):
        app_label, codename = guard_permission_string(permission, api=api)
        return ('string', app_label, codename, permission)
    if permission.__class__ is Permission:
        if permission.pk is None:
            raise TrustsConfigurationError(
                '%s permission must be a saved auth.Permission instance.' % api)
        codename = permission.codename
        if (
            not isinstance(codename, str) or not codename
            or codename != codename.strip() or ':' in codename
        ):
            raise TrustsConfigurationError(
                '%s permission codename is malformed: %r.' % (api, codename))
        return ('instance', permission, codename)
    raise TypeError(
        '%s permission must be an app_label.codename string or a saved '
        'auth.Permission instance, not %r.'
        % (api, type(permission).__name__))


def _permitted_binding(model, normalized):
    if normalized[0] == 'string':
        return codename_binding(model, normalized[1], normalized[2])
    return normalized[1]


def _condition_permission_label(model, normalized):
    """``app_label.codename`` passed to condition ``compile_q``."""
    if normalized[0] == 'string':
        return normalized[3]
    return '%s.%s' % (model._meta.app_label, normalized[2])
