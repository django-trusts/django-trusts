# Migrating from django-trusts 1.0 to 1.1

This guide records only changes from a released version that require
applications to change their code, settings, or data when they upgrade. An
API that was previously refused and is now supported does not need an
entry, because no application could have depended on it. It is not a
development log. New features and changes that require no application action
belong in [What's new](whats-new.md); development history belongs in
[development history](../dev/development.md).

## Request-time input fails closed

`.permitted()` and `filter_by_permitted_content` return an empty queryset
when the caller passes the wrong kind of object. Registration and
`ready()` still raise `TrustsConfigurationError`.

| | Old | New |
| --- | --- | --- |
| `.permitted(user, permission)` when `permission` is not a permission string or a saved permission | `TrustsConfigurationError` on `.authorized(user, permission)` (`permission must be a model instance`) | empty queryset |
| `.permitted(user, permission)` when `user` is not a model instance | `TrustsConfigurationError` on `.authorized(user, permission)` (`user must be a model instance`) | empty queryset |
| `filter_authorized_scopes` when the queryset is not a `QuerySet`, or `user` or `permission` is not a model instance | `TrustsConfigurationError` | `filter_by_permitted_content` returns an empty queryset |

Migration-bot checklist:

- `except TrustsConfigurationError`
- `assertRaises`
- `.authorized(`
- `filter_authorized_scopes(`
- `filter_by_permitted_content(`

## Conditions use SQL three-valued logic

Previously, NULL and missing related rows could affect conditions
differently depending on the expression. Conditions now combine using SQL
three-valued logic: Unknown is distinct from False, and only a final True
grants permission. Review conditions that rely on how missing values were
handled and test the permissions they should grant after upgrading. See
[supported lambda expressions](index.rst#supported-lambda-expressions).

## One condition error (#333)

`PermissionConditionError` is now the only condition error, and it is a
`TrustsConfigurationError`. `register(condition=...)`, named filters, and
user rules raise it for every unsupported operator, unsupported node, and
missing field. The messages name the API, for example
"'|' is not supported in a relation condition."
Named filters use the [supported lambda expressions](index.rst#supported-lambda-expressions).

| | Old | New |
| --- | --- | --- |
| Python `and` / `or` / `not`, chained comparison | `PermissionConditionBooleanError` | `PermissionConditionError` |
| Unsupported operator or constant | `PermissionConditionUnsupported` | `PermissionConditionError` |
| `PermissionConditionNotQueryable` (a `ValueError`, never raised) | importable | removed |
| Base class of `PermissionConditionError` | `Exception` | `TrustsConfigurationError` |
| Missing field on a `user=`, `permission=`, or `content=` path | `TrustsConfigurationError` | `PermissionConditionError` (still caught by `except TrustsConfigurationError`) |
| Second `add_named_filter` with the same model and code | replaced the first filter | `PermissionConditionError`. The first filter remains registered |

An `except TrustsConfigurationError` block now also catches condition
errors. Catch `PermissionConditionError` first to tell them apart.

Migration-bot checklist:

- `PermissionConditionBooleanError`
- `PermissionConditionUnsupported`
- `PermissionConditionNotQueryable`
- `except PermissionConditionError`

## `trusts.conditions` removed

The package is gone. `PermissionConditionError` lives on `trusts.errors`.
The condition suffix is the third item from `trusts.utils.parse_perm_code`.

| | Old | New |
| --- | --- | --- |
| Condition error | `from trusts.conditions import PermissionConditionError` | `from trusts.errors import PermissionConditionError` |
| Condition suffix | `permission_has_condition(perm)` / `permission_condition_code(perm)` | `parse_perm_code(perm)[2]` |
| Model label | `trusts.utils.get_short_model_name_lower(klass)` | removed. `trusts.utils` has no replacement |

`trusts.E001` no longer re-checks a named filter after registration. Drop
`trusts.E001` from `SILENCED_SYSTEM_CHECKS`.

Migration-bot checklist:

- `trusts.conditions`
- `permission_has_condition`
- `permission_condition_code`
- `get_short_model_name_lower`
- `trusts.E001`

## Test-only names removed

These names were importable and unused by the authorization runtime.
Use the public check methods instead.

| | Old | New |
| --- | --- | --- |
| Permission rows | `RelationPlan.common_permissions(user, content)` | `user.get_all_permissions(content)` |
| Condition object check | `ConditionRegistry.evaluate_permission_condition(...)` | `qs.permitted(user, permission, conditions=(code,))` |
| Compiler failure type | `TrustsCompilerError` | `TrustsConfigurationError` |

Migration-bot checklist:

- `common_permissions`
- `evaluate_permission_condition`
- `TrustsCompilerError`

## `Meta.permission_conditions` removed (#330)

Named filters are not a model `Meta` option. In `AppConfig.ready()`,
`registry = Backend().get_registry()`, then
`registry.add_named_filter(...)` before `super().ready()`. See
[Named filters](index.rst#named-filters).

| | Old | New |
| --- | --- | --- |
| Named filter | `class Meta: permission_conditions = (('name', predicate),)` | `registry.add_named_filter(Model, "name", predicate=predicate)` before `super().ready()` |

django-trusts does not append `permission_conditions` to
`django.db.models.options.DEFAULT_NAMES`.

Migration-bot checklist:

- `permission_conditions`

## Implementation config (#330)

`TrustsImplementationConfig` is gone. Subclass `TrustsConfigMixin`.
List the backend's dotted path in `AUTHENTICATION_BACKENDS`. That
module must live in the app whose config extends `TrustsConfigMixin`.
Call `Backend().get_registry().register(...)` and
`get_registry().add_named_filter(...)` before `super().ready()`.
`ready()` finishes registration. A call after
`super().ready()` raises `TrustsConfigurationError`. An app with
registrations and no listed backend raises `TrustsConfigurationError`
from `ready()`.

| | Old | New |
| --- | --- | --- |
| App config | `class DocumentsConfig(TrustsImplementationConfig)` | `class DocumentsConfig(TrustsConfigMixin, AppConfig)` |
| Which backend | `trusts_backend_paths = ("documents.backends.DocumentBackend",)` | Delete `trusts_backend_paths`. The same path belongs in `AUTHENTICATION_BACKENDS`. |
| Registration | `backend = self.configured_backend()` then `backend.register(...)` | `Backend().get_registry().register(...)` before `super().ready()` |
| Handle list | `configured_handles()` | Gone. Each listed Trusts backend answers from its own registrations. |
| `trusts.apps` lookup helpers | `configured_implementation_handles`, `implementation_configs`, `implementation_for_path`, `implementation_for_class` | removed |
| `trusts.core` | Importable. `TrustsConfigurationError`, `TrustsRegistry`, `BackendHandle`, and `granted` lived here. | Module removed. `from trusts.errors import TrustsConfigurationError`. Register through `Backend().get_registry()`. |
| `permission_condition_met` | Method on `TrustModelBackendMixin`. `has_perm` called it for a `:condition` on one object. | Removed. An override on the backend subclass is not called. |
| Config does not extend the mixin | Ownership was `trusts_backend_paths` on `TrustsImplementationConfig` | Constructing the backend does not check the mixin. `manage.py check` reports `trusts.E012` when that app config has no `get_or_create_config` (`Extend TrustsConfigMixin on the app config.` or `Move the backend into an app whose config extends TrustsConfigMixin.`). |
| Backend does not construct | Import or construction failure inside `ready()` | `trusts.E011`: `Authentication backend %s could not be built`. Hint: `Fix AUTHENTICATION_BACKENDS so the backend constructs.` |
| Queryset classes | `from trusts.query import AuthorizedQuerySet, AuthorizedManagerMixin, AuthorizedManager` | `from trusts.models import PermittedQuerySet, PermittedQuerySetMixin, PermittedManager`. `trusts.query` is gone. The `Authorized*` names are removed. |
| `is_active_principal` | `trusts.query.is_active_principal` | Removed with that module. |
| `is_active` | The backend denied inactive users itself, through `is_active_principal`, on `has_perm`, `get_all_permissions`, and `get_group_permissions` | The default user condition is `is_active`. Replace or remove it with `registry.set_user_condition(...)` before `register()`. See [User conditions and overrides](index.rst#user-conditions-and-overrides). Anonymous and unauthenticated users are still denied. |
| `has_perm` permission string | `parse_perm_code` raises `ValueError` when the string cannot be split. A non-string raises `AttributeError`. | `False` |
| Backend compiler | `query_compiler = PlanQueryCompiler()` on the backend class. `compiler_for_class` required `complete_exists` and `group_exists`. | An optional `query_compiler` belongs on the backend class (`None` uses the default). `QueryCompiler`, `PlanQueryCompiler`, and `compiler_for_class` are not importable. |
| Compiler check | `trusts.E004` from `check_query_compilers` | Removed. Drop `trusts.E004` from `SILENCED_SYSTEM_CHECKS`. |
| Family override | `_authorization_family` on `TrustsImplementationConfig` | `family` on the backend class (default `'relationship'`) |
| `permission_required` (was `authorization_required`) when no listed backend has a registration for the model, or the selected condition names are not owned | `TrustsConfigurationError` at request time for a missing registration or condition | `PermissionDenied` when the row exists, `Http404` when it does not. A backend that did not register the model, or that does not own every selected name, contributes nothing and does not raise. The result is an empty queryset. `trusts.E008` is removed. There is no system check for decorator condition names. |

```python
# Old
class DocumentsConfig(TrustsImplementationConfig):
    name = "documents"
    trusts_backend_paths = (
        "documents.backends.DocumentBackend",
    )

    def ready(self):
        super().ready()
        backend = self.configured_backend()
        backend.register(
            trust=DocumentPermission,
            user=lambda t: t.user,
            permission=lambda t: t.permission,
            content=lambda t: t.document,
        )

# New
class DocumentsConfig(TrustsConfigMixin, AppConfig):
    name = "documents"

    def ready(self):
        DocumentBackend().get_registry().register(
            trust=DocumentPermission,
            user=lambda t: t.user,
            permission=lambda t: t.permission,
            content=lambda t: t.document,
        )
        super().ready()
```

Migration-bot checklist:

- `TrustsImplementationConfig`
- `trusts_backend_paths`
- `configured_backend(`
- `configured_handles(`
- `from trusts.query import`
- `trusts.query`
- `is_active_principal`
- `from trusts.core import`
- `implementation_for_path`
- `implementation_for_class`
- `configured_implementation_handles`
- `implementation_configs`
- `permission_condition_met`
- `query_compiler`
- `compiler_for_class`
- `check_query_compilers`
- `trusts.E004`
- `_authorization_family`
- `trusts.E011`
- `trusts.E012`
- `TrustsMixinRequired`
- `TrustsConfigMixin`
- `Backend().get_registry().register(`

## `filter_authorized_scopes` removed (#302)

`filter_authorized_scopes` is deleted. There is no alias and no
deprecation wrapper. Call `filter_by_permitted_content` in
`trusts.decorators`.

| | Old | New |
| --- | --- | --- |
| Rows with permitted content under them | `trusts.core.filter_authorized_scopes(queryset, user, permission, *, content, handles=None)` | `trusts.decorators.filter_by_permitted_content(queryset, user, permission, *, content, backend=None)` |
| Which backends | `handles=None` is every relationship-family implementation handle. An explicit list is filtered to that family. | Omit `backend` to OR every listed Trusts backend. `backend` is one dotted `AUTHENTICATION_BACKENDS` path. `handles=` is not a parameter. |
| Unknown content, or no listed backend grants | `queryset.none()` | `queryset.none()` |

Migration-bot checklist:

- `filter_authorized_scopes(`
- `handles=`

## Superuser bypass (#273)

Trusts superuser bypass now requires an explicit `set_user_override()`.
See [User conditions and overrides](index.rst#user-conditions-and-overrides).

## Permission string resolution (#268)

Permission codes are matched by codename on the checked object's content
model. Codenames that do not follow ``action_model`` now work on
``has_perm`` and ``get_permitted_users`` the same way they already did on
``.permitted()``. Code that relied on inferring the model from the
codename suffix must use the content model of the object being checked.

Public ``trusts.utils.parse_perm_code`` no longer splits the codename into
action and model name. It returned
``(app_label, model_name, action, condition)``; it now returns
``(app_label, codename, condition)``.

```python
# Old
app_label, model_name, action, condition = parse_perm_code(perm)
base = "%s.%s_%s" % (app_label, action, model_name)

# New
app_label, codename, condition = parse_perm_code(perm)
base = "%s.%s" % (app_label, codename)
```

Migration-bot checklist:

- `has_perm(`
- `get_permitted_users(`
- `parse_perm_code(`
- `parse_perm_code(perm)[3]` (condition suffix index before the tuple change)

## Permission content type must match the object (#267)

`1.0.0 → 1.1.0`. Crossed `auth.Permission.content_type` positives are
1.0.0 behavior. Denial is 1.1.0 behavior.

| | 1.0.0 | 1.1.0 |
| --- | --- | --- |
| Permission row used on a different model than `Permission.content_type`, including a group that contains both | Grant on `has_perm`, enumeration, and `.authorized()` that matched `permission_id` only | Denial: `False` / empty on `has_perm`, enumeration, and `.permitted()`. The shared grant joins `content_type` and requires the protected object's `app_label` and `model` |
| `permission_required` (was `authorization_required`) for that pair | Already `PermissionDenied` for an ordinary user | Same denial |
| Same-model grant, including a custom codename that does not end with the model name | Grant on instance projections | Unchanged grant |
| Permission terminal that is not `auth.Permission`, including a custom model with a `content_type` foreign key | Primary-key identity | Unchanged |

For an ordinary owner of one organization, the shared owner group used to
grant both content types on both objects. Enumeration and `.permitted()`
follow the same split: the crossed permission drops out, and the same-model
permission stays.

```python
# Old (crossed group permissions matched by permission_id only)
owner.has_perm("gh_permissions.read_repository", organization)  # True
owner.has_perm("gh_permissions.manage_organization", repository)  # True

# New (Permission.content_type must match the object)
owner.has_perm("gh_permissions.read_repository", organization)  # False
owner.has_perm("gh_permissions.manage_organization", repository)  # False

# Same-model cases unchanged
owner.has_perm("gh_permissions.manage_organization", organization)  # True
owner.has_perm("gh_permissions.read_repository", repository)  # True
```

No schema migration. Existing crossed positives become denials.
`auth.Permission` grants now also match the protected object's content type.

Migration-bot checklist:

- `has_perm(`
- `get_all_permissions(`
- `.authorized(`
- `get_permitted_users(`
- `.permitted(`
- `authorization_required(`
- `content_type`

## Permission check and content-list query (#302)

`1.0.0 → 1.1.0`. There is no alias. rc1 is not a release, so none of
these names exist under an rc1 spelling.

| | 1.0.0 | 1.1.0 |
| --- | --- | --- |
| View guard | `authorization_required(model, permission, conditions=(), backend=None, **skip_flags)` from `trusts.decorators` | `permission_required(...)` with the same arguments, from `trusts.decorators` |
| Content-list query | `.authorized(user, permission, ...)` and `.permitted(permission, user, ...)` | `.permitted(user, permission, conditions=(), *, extra_q=None, backend=None, **skip_flags)` |
| Queryset classes | `AuthorizedQuerySet`, `AuthorizedManagerMixin`, `AuthorizedManager` | Removed. `PermittedQuerySet`, `PermittedQuerySetMixin`, and `PermittedManager` |
| Row filter | `filter_authorized(...)` | `filter_permitted(queryset, user, permission, ...)` |
| Chained queryset | The list method is not on `QuerySet` | `Repository.objects.filter(...).permitted(user, permission)` when the queryset mixes in `PermittedQuerySetMixin` and is supplied with `as_manager()` or `from_queryset` |

Zero's legacy `permission_required(perm, **fieldlookups)` is a separate decorator. Import it from `trusts.zero.decorators`, not `trusts.decorators`. `User.objects.permitted(content, perm)` is unchanged. Zero's `ContentQuerySet.permitted(perm, user)` keeps its permission-first argument order.

```python
# Old
Document.objects.authorized(user, "documents.change_document")
Document.objects.permitted("documents.change_document", user)

# New
Document.objects.permitted(user, "documents.change_document")
```

Migration-bot checklist:

- `authorization_required(`
- `.authorized(`
- `AuthorizedQuerySet`
- `AuthorizedManagerMixin`
- `AuthorizedManager`
- `filter_authorized(`
- `.permitted(`

## Unused `get_short_model_name` helper (#217)

| | Old | New |
| --- | --- | --- |
| `trusts.utils.get_short_model_name` | Existed on the historical/pre-1.0 API | schema-neutral django-trusts does not provide it |

0.x applications must follow [django-trusts-zero's migration guide](https://github.com/django-trusts/django-trusts-zero/blob/dev/migrates.md); django-trusts offers no replacement recipe. Detailed Old-behavior, replacement, and casing guidance are on [django-trusts-zero#39](https://github.com/django-trusts/django-trusts-zero/pull/39).

Migration-bot checklist:

- detect `get_short_model_name` imports/calls and send them to the Zero checklist

## Relationship condition language (#210)

| | Old | New |
| --- | --- | --- |
| Public condition | `All(permission_in("team__allowed_operations"), Equal("team__organization", "repository__organization"))` | `lambda t: t.team.allowed_operations.contains(t.operation) & (t.team.organization == t.repository.organization)` |
| Membership | `permission_in("team__allowed_operations")` | collection-rooted `.contains(member)` whose member is this registration's `permission=` path |
| Equality | `Equal("team__organization", "repository__organization")` | `t.team.organization == t.repository.organization` |
| Conjunction | `All(...)` | `p & q`; see [supported lambda expressions](index.rst#supported-lambda-expressions) |
| `predicate=` | n/a | reserved; unsupported in 1.0 (`TypeError` unexpected keyword) |

```python
# Old public handle (prebuilt nodes)
backend.register(
    trust=TeamDocumentPermission,
    user="team__members",
    permission="permission",
    content="document",
    condition=All(
        permission_in("team__allowed_operations"),
        Equal("team__organization", "document__organization"),
    ),
)

# New public handle (one symbolic callable)
registry.register(
    trust=TeamDocumentPermission,
    user=lambda t: t.team.members,
    permission=lambda t: t.permission,
    content=lambda t: t.document,
    condition=lambda t: (
        t.team.allowed_operations.contains(t.permission)
        & (t.team.organization == t.document.organization)
    ),
)
```

The expression grammar is the
[supported lambda expressions](index.rst#supported-lambda-expressions).
Public `register(condition=...)` rejects
prebuilt `All` / `Equal` / `permission_in` values (`TypeError`).
`All`, `Equal`, `PermissionIn`, `permission_in`, `Ref`, and `Along` are not
importable.

`.contains` is a reserved method on the condition proxy. A model field
actually named `contains` cannot be walked in `condition=`. Path lambdas
(`user=` / `permission=` / `content=`) do not grow `.contains`.

Consumer Zero group-ceiling registrations and the GH conjunction stay on the
post-#208 / #210 consumer train. Do not migrate them in the django-trusts
slice.

Migration-bot checklist:

- `condition=All(`
- `condition=Equal(`
- `condition=permission_in(`
- `permission_in(`
- `Equal(`
- `.contains(`
- ` in `
- `predicate=`
- `condition=lambda`
- `Python 'in' is unsupported`
- reserved field name `contains` on a condition proxy walk

## Application-owned AuthorizedManagerMixin (#209)

`AuthorizedManagerMixin` and `AuthorizedManager` are removed. Mix
`PermittedQuerySetMixin` into the queryset and expose it with
`as_manager()` or `Manager.from_queryset`. See
[Permission check and content-list query](#permission-check-and-content-list-query).

Migration-bot checklist:

- `AuthorizedManager(`
- `AuthorizedManagerMixin`
- `.authorized(`

## Permission check from content to users (#255)

| | Old | New |
| --- | --- | --- |
| Users who hold one permission on one content object | No public check for users from content | `content.get_permitted_users(perm)` from `PermittedUsersMixin`. Optionally `User.objects.permitted(content, perm)` from `PermittedUsersManagerMixin` on the application's existing user manager |

No mandatory consumer change to adopt this adapter. Stock `auth.User` does not
grow the manager method, and a content manager still returns content rows.
The registered permission row is the identity used in SQL. A permission string
is resolved inside that statement, not by a construction-time query. User
conditions and overrides apply as described above.

Migration-bot checklist:

- `PermittedUsersMixin`
- `PermittedUsersManagerMixin`
- `get_permitted_users(`
- `User.objects.permitted(`

## Archaeology

The pre-1.0 development migration record is preserved for historical reference
at the
[archive tag](https://github.com/django-trusts/django-trusts/blob/migration-archive-pre-1.0/migrates.md)
and an
[immutable commit](https://github.com/django-trusts/django-trusts/blob/7414886263faafb6edfb44c0c5fcf9fc8fa14e79/migrates.md).
Those records describe unpublished development transitions; they are not an alternative 0.x migration path.

## Migrating to django-trusts 1.0

django-trusts 1.0 is a step change from django-trusts 0.x. It is not API,
model, or schema compatible with the 0.x package. Version 1.0 is a
schema-neutral authorization library and does not provide a direct migration
path for applications using the historical Trust and Content implementation.

The compatibility layer for django-trusts 0.x is
[django-trusts-zero](https://github.com/django-trusts/django-trusts-zero).
Existing 0.x applications should install that package and follow its
[migration guide](https://github.com/django-trusts/django-trusts-zero/blob/dev/migrates.md).
That is the supported 0.x migration path.

Applications adopting schema-neutral django-trusts 1.0 as a new integration
should follow the
[usage guide](https://django-trusts.readthedocs.io/en/dev/).
