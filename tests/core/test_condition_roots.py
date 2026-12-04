"""One matrix for condition roots: compare, contains, and NULL.

Object and user roots are named filters. The row root is a relation
condition and an along step. The hop root is a via step. Each case
checks ``has_perm``, ``.permitted()``, and ``get_permitted_users``.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.db import connection, models
from django.test import TransactionTestCase, override_settings
from django.test.utils import isolate_apps

from tests.core.test_via_walk import _add_user_column, _attach_manager
from tests.support import compiler, published_class_catalog
from trusts.backends import TrustModelBackendMixin
from trusts.models import PermittedQuerySet, PermittedUsersMixin


class _RootBackend(TrustModelBackendMixin, ModelBackend):
    pass


BACKEND = 'tests.core.test_condition_roots._RootBackend'


def _permission(model):
    content_type = ContentType.objects.get_for_model(model)
    permission, _created = Permission.objects.get_or_create(
        content_type=content_type,
        codename='change_rootitem',
        defaults={'name': 'Can change root item'},
    )
    return permission


@isolate_apps('tests', 'django.contrib.auth', 'django.contrib.contenttypes')
class ConditionRootOutcomeTest(TransactionTestCase):
    """Compare and contains, including NULL, agree on every root."""

    def setUp(self):
        super().setUp()
        User = get_user_model()
        _attach_manager(self, User)
        _add_user_column(
            self, User, 'root_mark', models.BooleanField(null=True),
        )

        class Tag(models.Model):
            class Meta:
                app_label = 'trusts_tests'
                db_table = 'rootcond_tag'

        class ItemQuerySet(PermittedQuerySet):
            pass

        class Item(PermittedUsersMixin, models.Model):
            rank = models.IntegerField(null=True)
            parent = models.ForeignKey(
                'self', null=True, related_name='children',
                on_delete=models.CASCADE,
            )
            tags = models.ManyToManyField(Tag, related_name='+')
            objects = models.Manager.from_queryset(ItemQuerySet)()

            class Meta:
                app_label = 'trusts_tests'
                db_table = 'rootcond_item'

        class Grant(models.Model):
            user = models.ForeignKey(
                User, on_delete=models.CASCADE, related_name='+',
            )
            item = models.ForeignKey(Item, on_delete=models.CASCADE)
            permission = models.ForeignKey(
                Permission, on_delete=models.CASCADE, related_name='+',
            )

            class Meta:
                app_label = 'trusts_tests'
                db_table = 'rootcond_grant'

        self.User = User
        self.Item = Item
        self.Grant = Grant
        self.Tag = Tag
        with connection.schema_editor() as editor:
            editor.create_model(Tag)
            editor.create_model(Item)
            editor.create_model(Grant)
        self.addCleanup(self._drop, Grant, Item, Tag)
        self.change = _permission(Item)
        self.code = '%s.%s' % (
            self.change.content_type.app_label, self.change.codename,
        )
        self.alice = User.objects.create_user('root-alice', password='x')
        self.bob = User.objects.create_user('root-bob', password='x')
        self.alice.root_mark = None
        self.alice.save(update_fields=['root_mark'])
        self.bob.root_mark = False
        self.bob.via_manager = self.alice
        self.bob.save()
        self.held = Group.objects.create(name='root-held')
        self.alice.groups.add(self.held)
        self.tag = Tag.objects.create()
        self.blank = self._item(None)
        self.one = self._item(1)
        self.child = self._item(1, self.blank)
        self.blank.tags.add(self.tag)
        for item in (self.blank, self.one, self.child):
            self.Grant.objects.create(
                user=self.alice, item=item, permission=self.change,
            )

    def _drop(self, *model_classes):
        with connection.schema_editor() as editor:
            for model in model_classes:
                editor.delete_model(model)

    def _item(self, rank, parent=None):
        return self.Item.objects.create(rank=rank, parent=parent)

    def _open(self, name, **kwargs):
        handle = compiler(path='tests.core.condition-roots.%s' % name)
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item', **kwargs,
        )
        return handle

    def _listed(self, handle):
        return published_class_catalog(_RootBackend, handle)

    def _agree(self, handle, perm, expected, *, conditions=()):
        """``expected`` maps a user to the item pks that user may see."""
        base = perm.split(':', 1)[0]
        with self._listed(handle), override_settings(
            AUTHENTICATION_BACKENDS=(BACKEND,),
        ):
            items = tuple(self.Item.objects.order_by('pk'))
            for user, want in expected.items():
                for item in items:
                    allowed = item.pk in want
                    with self.subTest(
                        perm=perm, user=user.username, item=item.pk,
                        api='has_perm',
                    ):
                        self.assertIs(user.has_perm(perm, item), allowed)
                with self.subTest(
                    perm=perm, user=user.username, api='permitted',
                ):
                    found = set(self.Item.objects.permitted(
                        user, base, conditions=conditions,
                    ).values_list('pk', flat=True))
                    self.assertEqual(found, want)
            for item in items:
                want_users = {
                    user.pk for user, pks in expected.items() if item.pk in pks
                }
                with self.subTest(perm=perm, item=item.pk, api='users'):
                    found = set(item.get_permitted_users(
                        perm,
                    ).values_list('pk', flat=True))
                    self.assertEqual(found, want_users)

    def test_object_and_user_compare_and_contains(self):
        tag = self.tag
        held = self.held
        filters = {
            'rank_one': (
                lambda u, p, o: o.rank == 1,
                {self.one.pk, self.child.pk},
                {self.one.pk, self.child.pk},
            ),
            'rank_null': (
                lambda u, p, o: o.rank == None,  # noqa: E711
                {self.blank.pk},
                {self.blank.pk},
            ),
            'rank_set': (
                lambda u, p, o: o.rank != None,  # noqa: E711
                {self.one.pk, self.child.pk},
                {self.one.pk, self.child.pk},
            ),
            'tagged': (
                lambda u, p, o, mark=tag.pk: o.tags.contains(mark),
                {self.blank.pk},
                {self.blank.pk},
            ),
            'tag_null': (
                lambda u, p, o: o.tags.contains(None),
                set(),
                set(),
            ),
            'mark_null': (
                lambda u, p, o: u.root_mark == None,  # noqa: E711
                {self.blank.pk, self.one.pk, self.child.pk},
                set(),
            ),
            'mark_set': (
                lambda u, p, o: u.root_mark != None,  # noqa: E711
                set(),
                {self.blank.pk, self.one.pk, self.child.pk},
            ),
            'grouped': (
                lambda u, p, o, group=held: u.groups.contains(group),
                {self.blank.pk, self.one.pk, self.child.pk},
                set(),
            ),
            'group_null': (
                lambda u, p, o: u.groups.contains(None),
                set(),
                set(),
            ),
        }
        # Bob has no grant. A user-side filter cannot create one, so his
        # expected sets stay empty except where a later case says otherwise.
        # Give bob the same grants so a false user filter is visible.
        for item in (self.blank, self.one, self.child):
            self.Grant.objects.create(
                user=self.bob, item=item, permission=self.change,
            )
        handle = compiler(path='tests.core.condition-roots.filters')
        for code, (builder, _alice, _bob) in filters.items():
            handle.add_named_filter(self.Item, code, builder)
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
        )
        for code, (_builder, alice_pks, bob_pks) in filters.items():
            self._agree(
                handle, '%s:%s' % (self.code, code),
                {self.alice: alice_pks, self.bob: bob_pks},
                conditions=(code,),
            )

    def test_user_condition_null_compare(self):
        for item in (self.blank, self.one):
            self.Grant.objects.create(
                user=self.bob, item=item, permission=self.change,
            )
        handle = compiler(path='tests.core.condition-roots.user-null')
        handle.set_user_condition(
            'mark', lambda u: u.root_mark == None,  # noqa: E711
        )
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
        )
        self._agree(handle, self.code, {
            self.alice: {self.blank.pk, self.one.pk, self.child.pk},
            self.bob: set(),
        })

    def test_row_compare_null_and_contains(self):
        nulls = self._open(
            'row-null', condition=lambda row: row.item.rank == None,  # noqa: E711
        )
        self._agree(nulls, self.code, {
            self.alice: {self.blank.pk},
            self.bob: set(),
        })
        present = self._open(
            'row-set', condition=lambda row: row.item.rank != None,  # noqa: E711
        )
        self._agree(present, self.code, {
            self.alice: {self.one.pk, self.child.pk},
            self.bob: set(),
        })
        tag = self.tag
        tagged = self._open(
            'row-tag',
            condition=lambda row, mark=tag.pk: row.item.tags.contains(mark),
        )
        self._agree(tagged, self.code, {
            self.alice: {self.blank.pk},
            self.bob: set(),
        })
        empty = self._open(
            'row-empty', condition=lambda row: row.item.tags.contains(None),
        )
        self._agree(empty, self.code, {self.alice: set(), self.bob: set()})

    def test_along_and_via_null_and_contains(self):
        tag = self.tag.pk
        held = self.held
        # The grant is the parent. The step lands on the child, so the
        # child's rank and tags are what the condition reads.
        self.blank.rank = 1
        self.blank.tags.clear()
        self.blank.save(update_fields=['rank'])
        self.child.rank = None
        self.child.save(update_fields=['rank'])
        self.child.tags.add(self.tag)
        self.Grant.objects.exclude(user=self.alice, item=self.blank).delete()
        along_null = self._open('along-null', along=(
            lambda row: (row.item.rank == None) & row.item.parent,  # noqa: E711
            4,
        ))
        self._agree(along_null, self.code, {
            self.alice: {self.blank.pk, self.child.pk},
            self.bob: set(),
        })
        along_stop = self._open('along-stop', along=(
            lambda row: (row.item.rank != None) & row.item.parent,  # noqa: E711
            4,
        ))
        self._agree(along_stop, self.code, {
            self.alice: {self.blank.pk},
            self.bob: set(),
        })
        along_tag = self._open('along-tag', along=(
            lambda row, mark=tag: (
                row.item.tags.contains(mark) & row.item.parent
            ),
            4,
        ))
        self._agree(along_tag, self.code, {
            self.alice: {self.blank.pk, self.child.pk},
            self.bob: set(),
        })
        along_miss = self._open('along-miss', along=(
            lambda row: row.item.tags.contains(None) & row.item.parent,
            4,
        ))
        self._agree(along_miss, self.code, {
            self.alice: {self.blank.pk},
            self.bob: set(),
        })
        # Bob holds the grant. Alice reports to him, so a step reads
        # Alice's mark and groups.
        self.alice.via_manager = self.bob
        self.alice.save(update_fields=['via_manager'])
        self.Grant.objects.all().delete()
        self.Grant.objects.create(
            user=self.bob, item=self.blank, permission=self.change,
        )
        reached = {self.blank.pk}
        via_null = self._open('via-null', via=(
            lambda row: (row.user.root_mark == None) & row.user.via_manager,  # noqa: E711
            4,
        ))
        self._agree(via_null, self.code, {
            self.alice: reached,
            self.bob: reached,
        })
        via_set = self._open('via-set', via=(
            lambda row: (row.user.root_mark != None) & row.user.via_manager,  # noqa: E711
            4,
        ))
        self._agree(via_set, self.code, {
            self.alice: set(),
            self.bob: reached,
        })
        via_group = self._open('via-group', via=(
            lambda row, group=held: (
                row.user.groups.contains(group) & row.user.via_manager
            ),
            4,
        ))
        self._agree(via_group, self.code, {
            self.alice: reached,
            self.bob: reached,
        })
        via_empty = self._open('via-empty', via=(
            lambda row: (
                row.user.groups.contains(None) & row.user.via_manager
            ),
            4,
        ))
        self._agree(via_empty, self.code, {
            self.alice: set(),
            self.bob: reached,
        })
