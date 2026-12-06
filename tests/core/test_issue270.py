from tests.support import listed_relationship, replay_recorder, unbound_named_filters, compiler
"""#270: queryset.permitted(user, permission, conditions=())."""
from contextlib import contextmanager
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser, Permission
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import connection, models
from django.http import Http404, HttpRequest
from django.test import SimpleTestCase, TestCase, TransactionTestCase
from django.test.utils import isolate_apps
from tests.core import KernelHostRequiredMixin
from tests.myapp.apps import DOCUMENT_BACKEND
from tests.myapp.models import Document, DocumentGrant

from trusts.errors import TrustsConfigurationError
from trusts.decorators import permission_required
import trusts.models as query_mod
from trusts.models import PermittedManager, PermittedQuerySet, PermittedQuerySetMixin

def _request(user):
    request = HttpRequest()
    request.user = user
    request.META['SERVER_NAME'] = 'testserver'
    request.META['SERVER_PORT'] = '80'
    return request

def _pks(queryset):
    return set(queryset.values_list('pk', flat=True))

def _view_allows(view, user, pk):
    try:
        return view(_request(user), pk=pk) == 'ok'
    except (PermissionDenied, Http404):
        return False

@permission_required(Document, 'myapp.change_document')
def _edit(request, pk):
    return 'ok'

@permission_required(Document, 'myapp.change_document', ('non_confidential',))
def _edit_open(request, pk):
    return 'ok'

@permission_required(Document, 'myapp.can_publish')
def _publish(request, pk):
    return 'ok'

class PermittedQuerySetSurfaceTest(SimpleTestCase):

    def test_public_attachment_is_the_queryset_mixin(self):
        self.assertTrue(issubclass(PermittedQuerySet, PermittedQuerySetMixin))
        self.assertIs(PermittedManager._queryset_class, PermittedQuerySet)
        self.assertFalse(hasattr(query_mod, 'PermittedManagerMixin'))
        self.assertFalse(hasattr(query_mod, 'AuthorizedQuerySet'))
        self.assertFalse(hasattr(query_mod, 'AuthorizedManager'))
        self.assertFalse(hasattr(query_mod, 'AuthorizedManagerMixin'))
        self.assertTrue(hasattr(PermittedQuerySet, 'permitted'))
        self.assertTrue(hasattr(PermittedManager, 'permitted'))
        self.assertFalse(hasattr(PermittedQuerySet, 'authorized'))

        class OwnedQuerySet(PermittedQuerySetMixin, models.QuerySet):

            def application_method(self):
                return self.filter(title='owned')

        class OwnedManager(models.Manager.from_queryset(OwnedQuerySet)):

            def application_label(self):
                return 'owned'
        manager = OwnedQuerySet.as_manager()
        self.assertTrue(callable(manager.permitted))
        self.assertTrue(callable(manager.application_method))
        self.assertTrue(callable(OwnedManager.permitted))
        self.assertTrue(callable(OwnedManager.application_label))
        chained = OwnedQuerySet(model=Document).filter(title='owned')
        self.assertIsInstance(chained, OwnedQuerySet)
        self.assertTrue(callable(chained.permitted))

    def test_permitted_signature_is_user_first(self):
        import inspect
        parameters = inspect.signature(PermittedQuerySet.permitted).parameters
        self.assertEqual(list(parameters), [
            'self', 'user', 'permission', 'conditions', 'extra_q', 'backend',
            'skip_flags',
        ])
        self.assertEqual(parameters['conditions'].default, ())
        self.assertIsNone(parameters['extra_q'].default)
        self.assertIsNone(parameters['backend'].default)
        self.assertEqual(parameters['extra_q'].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(parameters['backend'].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(parameters['skip_flags'].kind, inspect.Parameter.VAR_KEYWORD)
        self.assertNotIn('skip_is_active', parameters)

class PermittedQuerySetTest(KernelHostRequiredMixin, TestCase):

    def setUp(self):
        User = get_user_model()
        self.alice = User.objects.create_user('alice-270', password='x')
        self.bob = User.objects.create_user('bob-270', password='x')
        self.inactive = User.objects.create_user('inactive-270', password='x')
        self.inactive.is_active = False
        self.inactive.save(update_fields=['is_active'])
        self.superuser = User.objects.create_superuser('root-270', password='x', email='root-270@example.com')
        self.change = _permission('change_document', 'Can change document')
        self.publish = _permission('can_publish', 'Can publish document')
        self.open_doc = Document.objects.create(title='open', confidential=False)
        self.secret = Document.objects.create(title='secret', confidential=True)
        self.plain = Document.objects.create(title='plain', confidential=False)
        DocumentGrant.objects.create(document=self.open_doc, user=self.alice, permission=self.change)
        DocumentGrant.objects.create(document=self.secret, user=self.alice, permission=self.change)
        DocumentGrant.objects.create(document=self.open_doc, user=self.alice, permission=self.publish)
        DocumentGrant.objects.create(document=self.open_doc, user=self.inactive, permission=self.change)
        self.docs = PermittedManager()
        self.docs.model = Document

    def test_string_and_instance_grant_before_pagination(self):
        expected = {self.open_doc.pk, self.secret.pk}
        for permission in ('myapp.change_document', self.change):
            with self.subTest(permission=permission):
                with self.assertNumQueries(0):
                    chosen = self.docs.permitted(self.alice, permission)
                self.assertIsInstance(chosen, PermittedQuerySet)
                self.assertIsNone(chosen._result_cache)
                with self.assertNumQueries(1):
                    self.assertEqual(_pks(chosen), expected)
                self.assertNotIn(self.plain.pk, _pks(chosen))
                self.assertEqual(_pks(self.docs.permitted(self.bob, permission)), set())

    def test_owned_condition_is_an_and_overlay(self):
        for permission in ('myapp.change_document', self.change):
            with self.subTest(permission=permission):
                with self.assertNumQueries(0):
                    chosen = self.docs.permitted(self.alice, permission, conditions=('non_confidential',))
                with self.assertNumQueries(1):
                    self.assertEqual(_pks(chosen), {self.open_doc.pk})

    def test_instance_construction_does_not_read_content_type(self):
        fresh = Permission.objects.only('id', 'codename').get(pk=self.change.pk)
        self.assertNotIn('content_type', fresh._state.fields_cache)
        ContentType.objects.clear_cache()
        with self.assertNumQueries(0):
            chosen = self.docs.permitted(self.alice, fresh, conditions=('non_confidential',))
        with self.assertNumQueries(1):
            self.assertEqual(_pks(chosen), {self.open_doc.pk})

    def test_same_codename_on_another_model_is_empty(self):
        foreign = Permission.objects.create(content_type=ContentType.objects.get_for_model(get_user_model()), codename='change_document', name='Foreign change document')
        self.assertEqual(_pks(self.docs.permitted(self.alice, foreign)), set())
        self.assertEqual(_pks(self.docs.permitted(self.alice, self.change)), {self.open_doc.pk, self.secret.pk})
        with self.assertNumQueries(0):
            other_app = self.docs.permitted(self.alice, 'auth.change_document')
        with self.assertNumQueries(1):
            self.assertEqual(list(other_app), [])
        grant_ct = ContentType.objects.get_for_model(DocumentGrant)
        Permission.objects.get_or_create(content_type=grant_ct, codename='change_documentgrant', defaults={'name': 'Can change document grant'})
        self.assertEqual(list(self.docs.permitted(self.alice, 'myapp.change_documentgrant')), [])

    def test_custom_codename_matches_every_projection(self):
        self.assertTrue(self.alice.has_perm('myapp.can_publish', self.open_doc))
        self.assertTrue(_view_allows(_publish, self.alice, self.open_doc.pk))
        self.assertFalse(_view_allows(_publish, self.alice, self.secret.pk))
        for permission in ('myapp.can_publish', self.publish):
            with self.subTest(permission=permission):
                self.assertEqual(_pks(self.docs.permitted(self.alice, permission)), {self.open_doc.pk})
                self.assertIn(self.alice.pk, set(self.open_doc.get_permitted_users(permission).values_list('pk', flat=True)))

    def test_parity_with_permission_required(self):
        cases = ((_edit, 'myapp.change_document', (), self.alice, self.open_doc, True), (_edit, 'myapp.change_document', (), self.bob, self.open_doc, False), (_edit, 'myapp.change_document', (), self.alice, self.secret, True), (_edit_open, 'myapp.change_document', ('non_confidential',), self.alice, self.open_doc, True), (_edit_open, 'myapp.change_document', ('non_confidential',), self.alice, self.secret, False), (_edit_open, 'myapp.change_document', ('non_confidential',), self.bob, self.open_doc, False), (_publish, 'myapp.can_publish', (), self.alice, self.open_doc, True), (_publish, 'myapp.can_publish', (), self.bob, self.open_doc, False))
        for view, permission, conditions, user, document, allowed in cases:
            with self.subTest(permission=permission, user=user.username, document=document.title):
                self.assertIs(_view_allows(view, user, document.pk), allowed)
                chosen = self.docs.permitted(user, permission, conditions=conditions)
                self.assertIs(document.pk in _pks(chosen), allowed)

    def test_anonymous_and_inactive_are_empty_after_validation(self):
        anonymous = AnonymousUser()
        with self.assertNumQueries(0):
            anonymous_qs = self.docs.permitted(anonymous, self.change)
            inactive_qs = self.docs.permitted(self.inactive, 'myapp.change_document')
        self.assertEqual(list(anonymous_qs), [])
        self.assertEqual(list(inactive_qs), [])
        self.assertEqual(_pks(Document.objects.permitted(self.inactive, self.change)), set())
        self.assertEqual(_pks(Document.objects.permitted(self.inactive, self.change, skip_is_active=True)), {self.open_doc.pk})
        self.assertEqual(list(Document.objects.permitted(self.inactive, 'myapp.change_document')), [])

    def test_projections_do_not_overgrant(self):
        from django.conf import settings
        from django.utils.module_loading import import_string

        anonymous = AnonymousUser()
        cases = (
            (self.alice, 'myapp.change_document', self.change, self.open_doc, True),
            (self.alice, 'myapp.change_document', self.change, self.plain, False),
            (self.alice, 'myapp.change_document', self.change, self.secret, True),
            (self.bob, 'myapp.change_document', self.change, self.open_doc, False),
            (self.inactive, 'myapp.change_document', self.change, self.open_doc, False),
            (anonymous, 'myapp.change_document', self.change, self.open_doc, False),
            (self.alice, 'myapp.can_publish', self.publish, self.secret, False),
            (self.alice, 'myapp.can_publish', self.publish, self.open_doc, True),
        )
        paths = tuple(settings.AUTHENTICATION_BACKENDS)
        for user, code, perm, obj, allowed in cases:
            label = getattr(user, 'username', 'anonymous')
            with self.subTest(surface='has_perm', user=label, code=code, obj=obj.title):
                self.assertIs(bool(user.has_perm(code, obj)), allowed)
            for path in paths:
                owns = path == DOCUMENT_BACKEND
                expect = allowed if owns else False
                backend = import_string(path)()
                with self.subTest(backend=path, user=label, code=code, obj=obj.title):
                    self.assertIs(bool(backend.has_perm(user, code, obj)), expect)
                    for permission in (code, perm):
                        listed = obj.pk in _pks(Document.objects.permitted(
                            user, permission, backend=path,
                        ))
                        self.assertIs(listed, expect)
                        if getattr(user, 'pk', None) is None:
                            self.assertEqual(_pks(Document.objects.permitted(
                                user, permission, backend=path,
                            )), set())
                            continue
                        found = user.pk in set(obj.get_permitted_users(
                            permission, backend=path,
                        ).values_list('pk', flat=True))
                        self.assertIs(found, expect)
            for permission in (code, perm):
                listed = obj.pk in _pks(Document.objects.permitted(user, permission))
                self.assertIs(listed, allowed)

    def test_active_superuser_has_no_shortcut(self):
        self.assertTrue(self.superuser.has_perm('myapp.change_document', self.open_doc))
        self.assertEqual(list(self.docs.permitted(self.superuser, 'myapp.change_document')), [])
        self.assertEqual(list(self.docs.permitted(self.superuser, self.change)), [])

    def test_malformed_input_is_empty_before_sql_and_before_the_principal(self):
        anonymous = AnonymousUser()
        cases = (None, 123, ['myapp.change_document'], 'change_document', 'myapp.change_document:non_confidential', 'myapp.', '.change_document', '.', 'myapp.change.document', '')
        for permission in cases:
            with self.subTest(permission=permission):
                with self.assertNumQueries(0):
                    self.assertEqual(list(self.docs.permitted(self.alice, permission)), [])
                    self.assertEqual(list(self.docs.permitted(anonymous, permission)), [])

    def test_unsaved_permission_instance_is_empty_at_zero_sql(self):
        unsaved = Permission(codename='change_document', name='unsaved')
        with self.assertNumQueries(0):
            self.assertEqual(list(self.docs.permitted(self.alice, unsaved)), [])
            self.assertEqual(list(self.docs.permitted(AnonymousUser(), unsaved)), [])

    def test_condition_shape_and_missing_names_are_empty_at_zero_sql(self):
        anonymous = AnonymousUser()
        cases = ('non_confidential', ['non_confidential'], {'non_confidential'}, frozenset(('non_confidential',)), None, ('',), (' padded ',), ('has:colon',), (None,), ('non_confidential', 'non_confidential'))
        for conditions in cases:
            with self.subTest(conditions=conditions):
                with self.assertNumQueries(0):
                    self.assertEqual(list(self.docs.permitted(self.alice, 'myapp.change_document', conditions=conditions)), [])
                    self.assertEqual(list(self.docs.permitted(anonymous, self.change, conditions=conditions)), [])
        with self.assertNumQueries(0):
            missing = self.docs.permitted(self.alice, 'myapp.change_document', conditions=('missing_270',))
            missing_anonymous = self.docs.permitted(anonymous, self.change, conditions=('missing_270',))
        self.assertEqual(list(missing), [])
        self.assertEqual(list(missing_anonymous), [])

    def test_runtime_missing_name_is_empty_and_registers_no_check(self):
        from django.core.checks import run_checks
        with self.assertNumQueries(0):
            missing = self.docs.permitted(AnonymousUser(), self.change, conditions=('missing_e008_270',))
        self.assertEqual(list(missing), [])
        messages = [message for message in run_checks() if getattr(message, 'id', None) == 'trusts.E008']
        self.assertEqual(messages, [])

    def test_model_without_an_auth_permission_plan_is_empty(self):
        manager = PermittedManager()
        manager.model = DocumentGrant
        with self.assertNumQueries(0):
            missing = manager.permitted(self.alice, 'myapp.change_documentgrant')
            anonymous = manager.permitted(AnonymousUser(), 'myapp.change_documentgrant')
        self.assertEqual(list(missing), [])
        self.assertEqual(list(anonymous), [])

    def test_unbound_filter_lookup_is_empty_before_the_principal(self):
        from tests.myapp.backends import DocumentBackend

        with unbound_named_filters(DocumentBackend):
            with self.assertNumQueries(0):
                empty = self.docs.permitted(self.alice, 'myapp.change_document', conditions=('non_confidential',))
                empty_anonymous = self.docs.permitted(AnonymousUser(), self.change, conditions=('non_confidential',))
            self.assertEqual(list(empty), [])
            self.assertEqual(list(empty_anonymous), [])
        self.assertEqual(_pks(self.docs.permitted(self.alice, 'myapp.change_document', conditions=('non_confidential',))), {self.open_doc.pk})

    def test_filter_permitted_filter_chains(self):

        class DocumentQuerySet(PermittedQuerySetMixin, models.QuerySet):

            def open_rows(self):
                return self.filter(confidential=False)

        class DocumentManager(models.Manager.from_queryset(DocumentQuerySet)):

            def application_label(self):
                return 'owned'
        manager = DocumentManager()
        manager.model = Document
        self.assertEqual(manager.application_label(), 'owned')
        chosen = manager.open_rows().permitted(self.alice, 'myapp.change_document')
        self.assertIsInstance(chosen, DocumentQuerySet)
        self.assertEqual(_pks(chosen), {self.open_doc.pk})
        narrowed = manager.permitted(self.alice, self.change).filter(title=self.secret.title)
        self.assertEqual(_pks(narrowed), {self.secret.pk})

    def test_distinct_and_pagination_stay_in_sql(self):
        DocumentGrant.objects.create(document=self.open_doc, user=self.alice, permission=self.change)
        for index in range(4):
            document = Document.objects.create(title='page-%s' % index)
            DocumentGrant.objects.create(document=document, user=self.alice, permission=self.change)
        chosen = self.docs.permitted(self.alice, 'myapp.change_document').order_by('pk')
        self.assertIn('DISTINCT', str(chosen.query).upper())
        window = chosen[1:3]
        self.assertIn('LIMIT', str(window.query).upper())
        with self.assertNumQueries(1):
            rows = list(window)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({row.pk for row in rows}), 2)
        self.assertEqual(_pks(chosen.filter(pk=self.open_doc.pk)), {self.open_doc.pk})
        page = Paginator(chosen, 2).page(1)
        self.assertEqual(len(page.object_list), 2)

    def test_no_catalog_contributes_nothing(self):
        with listed_relationship(()):
            with self.assertNumQueries(0):
                empty = self.docs.permitted(self.alice, 'myapp.change_document')
            self.assertEqual(list(empty), [])

def _permission(codename, name):
    permission, _created = Permission.objects.get_or_create(content_type=ContentType.objects.get_for_model(Document), codename=codename, defaults={'name': name})
    return permission

def _extra_models():
    User = get_user_model()

    class ExtraDocumentGrant(models.Model):
        document = models.ForeignKey(Document, on_delete=models.CASCADE)
        user = models.ForeignKey(User, on_delete=models.CASCADE)
        permission = models.ForeignKey(Permission, on_delete=models.CASCADE)

        class Meta:
            app_label = 'trusts_tests'
            db_table = 'issue270_extra_document_grant'

    class OtherPermission(models.Model):
        label = models.CharField(max_length=40, blank=True)

        class Meta:
            app_label = 'trusts_tests'
            db_table = 'issue270_other_permission'

    class OtherPermissionGrant(models.Model):
        document = models.ForeignKey(Document, on_delete=models.CASCADE)
        user = models.ForeignKey(User, on_delete=models.CASCADE)
        permission = models.ForeignKey(OtherPermission, on_delete=models.CASCADE)

        class Meta:
            app_label = 'trusts_tests'
            db_table = 'issue270_other_permission_grant'
    return (ExtraDocumentGrant, OtherPermission, OtherPermissionGrant)

def _handle(path):
    return compiler(path=path)

def _document_factory():
    """Replay the document recorder onto a factory this test owns."""
    from tests.myapp.backends import DocumentBackend

    from tests.support import config_for_class, read_family
    from trusts.compile.compilers import Compiler

    factory = compiler(
        path=DOCUMENT_BACKEND,
        family=read_family(config_for_class(DocumentBackend)),
        query_compiler=Compiler.default_query_compiler(),
        user_model=get_user_model(),
    )
    return replay_recorder(factory, DocumentBackend)

@contextmanager
def _tables(*model_classes):
    with connection.schema_editor() as editor:
        for model in model_classes:
            editor.create_model(model)
    try:
        yield
    finally:
        with connection.schema_editor() as editor:
            for model in reversed(model_classes):
                editor.delete_model(model)

class PermittedQuerySetOwnershipTest(KernelHostRequiredMixin, TransactionTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ExtraDocumentGrant, cls.OtherPermission, cls.OtherPermissionGrant = _extra_models()

    @classmethod
    def tearDownClass(cls):
        from django.apps import apps as django_apps
        for model in (cls.ExtraDocumentGrant, cls.OtherPermissionGrant, cls.OtherPermission):
            django_apps.all_models[model._meta.app_label].pop(model._meta.model_name, None)
        django_apps.clear_cache()
        super().tearDownClass()

    def setUp(self):
        User = get_user_model()
        self.alice = User.objects.create_user('alice-270b', password='x')
        self.bob = User.objects.create_user('bob-270b', password='x')
        self.change = _permission('change_document', 'Can change document')
        self.open_doc = Document.objects.create(title='open', confidential=False)
        self.secret = Document.objects.create(title='secret', confidential=True)
        self.plain = Document.objects.create(title='plain', confidential=False)
        DocumentGrant.objects.create(document=self.open_doc, user=self.alice, permission=self.change)
        DocumentGrant.objects.create(document=self.secret, user=self.alice, permission=self.change)
        self.docs = PermittedManager()
        self.docs.model = Document

    def test_split_and_foreign_terminal_conditions_are_empty(self):
        handle_a = _handle('tests.core.issue270-split-a')
        handle_b = _handle('tests.core.issue270-split-b')
        for handle in (handle_a, handle_b):
            handle.register(trust=self.ExtraDocumentGrant, user='user', permission='permission', content='document')
        handle_a.add_named_filter(Document, 'split_a_270', lambda u, p, o: o.confidential != True)
        handle_b.add_named_filter(Document, 'split_b_270', lambda u, p, o: o.confidential != True)
        foreign = _handle('tests.core.issue270-other-name')
        foreign.register(trust=self.OtherPermissionGrant, user='user', permission='permission', content='document')
        foreign.add_named_filter(Document, 'only_other_270', lambda u, p, o: o.confidential != True)
        primary = _document_factory()
        with listed_relationship((handle_a, handle_b)):
            with self.assertNumQueries(0):
                split = self.docs.permitted(self.alice, 'myapp.change_document', conditions=('split_a_270', 'split_b_270'))
                split_anonymous = self.docs.permitted(AnonymousUser(), self.change, conditions=('split_a_270', 'split_b_270'))
            self.assertEqual(list(split), [])
            self.assertEqual(list(split_anonymous), [])
        with listed_relationship((primary, foreign)):
            with self.assertNumQueries(0):
                foreign_only = self.docs.permitted(self.alice, self.change, conditions=('only_other_270',))
            self.assertEqual(list(foreign_only), [])

    def test_non_owner_grant_is_omitted_and_two_names_are_anded(self):
        primary = _document_factory()
        extra = _handle('tests.core.issue270-extra-grant')
        extra.register(trust=self.ExtraDocumentGrant, user='user', permission='permission', content='document')
        owned = _handle('tests.core.issue270-both-names')
        owned.register(trust=self.ExtraDocumentGrant, user='user', permission='permission', content='document')
        owned.add_named_filter(Document, 'open_title_270', lambda u, p, o: o.title == 'open')
        owned.add_named_filter(Document, 'not_secret_270', lambda u, p, o: o.confidential != True)
        with _tables(self.ExtraDocumentGrant):
            self.ExtraDocumentGrant.objects.create(document=self.secret, user=self.alice, permission=self.change)
            self.ExtraDocumentGrant.objects.create(document=self.open_doc, user=self.alice, permission=self.change)
            self.ExtraDocumentGrant.objects.create(document=self.plain, user=self.alice, permission=self.change)
            with listed_relationship((primary,)):
                self.assertEqual(_pks(self.docs.permitted(self.alice, 'myapp.change_document', conditions=('non_confidential',))), {self.open_doc.pk})
            with listed_relationship((extra,)):
                with self.assertNumQueries(0):
                    omitted = self.docs.permitted(self.alice, 'myapp.change_document', conditions=('non_confidential',))
                self.assertEqual(list(omitted), [])
            with listed_relationship((owned,)):
                self.assertEqual(_pks(self.docs.permitted(self.alice, self.change, conditions=('open_title_270', 'not_secret_270'))), {self.open_doc.pk})

    def test_custom_terminal_pk_collision_does_not_grant(self):
        primary = _document_factory()
        extra = _handle('tests.core.issue270-other-perm')
        extra.register(trust=self.OtherPermissionGrant, user='user', permission='permission', content='document')
        with _tables(self.OtherPermission, self.OtherPermissionGrant):
            self.OtherPermission.objects.create(pk=self.change.pk, label='collide')
            self.OtherPermissionGrant.objects.create(document=self.open_doc, user=self.bob, permission_id=self.change.pk)
            for permission in ('myapp.change_document', self.change):
                with self.subTest(permission=type(permission).__name__):
                    with listed_relationship((primary,)):
                        denied = self.docs.permitted(self.bob, permission)
                        self.assertNotIn('issue270_other_permission', str(denied.query))
                        self.assertEqual(list(denied), [])
                        self.assertEqual(_pks(self.docs.permitted(self.alice, permission)), {self.open_doc.pk, self.secret.pk})

@isolate_apps('django.contrib.auth')
class PermittedPermissionExactnessTest(KernelHostRequiredMixin, TestCase):

    def setUp(self):
        User = get_user_model()
        self.alice = User.objects.create_user('alice-270c', password='x')
        self.change = _permission('change_document', 'Can change document')
        self.docs = PermittedManager()
        self.docs.model = Document

        class ExactnessProxy(Permission):

            class Meta:
                proxy = True
                app_label = 'auth'
        self.proxy_model = ExactnessProxy

    def test_proxy_permission_is_rejected_at_zero_sql(self):
        row = self.proxy_model(pk=self.change.pk, codename='change_document')
        with self.assertNumQueries(0):
            self.assertEqual(list(self.docs.permitted(self.alice, row)), [])

