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
from trusts.errors import PermissionConditionError, TrustsConfigurationError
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

    def test_null_rank_negation_does_not_grant(self):
        """``rank != 1`` is the negation of ``rank == 1``.

        A NULL rank is unknown, so the row must not gain the permission.
        ``~(rank == 1)`` is rejected: Python ``not (None == 1)`` is true.
        """
        two = self._item(2)
        self.Grant.objects.create(
            user=self.alice, item=two, permission=self.change,
        )
        handle = compiler(path='tests.core.condition-roots.ne-rank')
        handle.add_named_filter(
            self.Item, 'not_one', lambda u, p, o: o.rank != 1,
        )
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
        )
        self._agree(
            handle, '%s:not_one' % self.code,
            {self.alice: {two.pk}, self.bob: set()},
            conditions=('not_one',),
        )
        row = self._open(
            'row-ne-rank', condition=lambda row: row.item.rank != 1,
        )
        self._agree(row, self.code, {
            self.alice: {two.pk},
            self.bob: set(),
        })
        # The grant row is always included. The NULL child is not.
        self.blank.rank = 1
        self.blank.save(update_fields=['rank'])
        self.child.rank = None
        self.child.save(update_fields=['rank'])
        self.Grant.objects.exclude(user=self.alice, item=self.blank).delete()
        low = self._item(2, self.blank)
        along = self._open('along-ne-rank', along=(
            lambda row: (row.item.rank != 1) & row.item.parent,
            4,
        ))
        self._agree(along, self.code, {
            self.alice: {self.blank.pk, low.pk},
            self.bob: set(),
        })
        rejected = compiler(path='tests.core.condition-roots.tilde-rank')
        with self.assertRaises(PermissionConditionError) as caught:
            rejected.add_named_filter(
                self.Item, 'tilde', lambda u, p, o: ~(o.rank == 1),
            )
        self.assertIn("'~' on a comparison", str(caught.exception))

    def test_or_with_a_null_side(self):
        two = self._item(2)
        self.Grant.objects.create(
            user=self.alice, item=two, permission=self.change,
        )
        for item in (self.blank, self.one, self.child, two):
            self.Grant.objects.create(
                user=self.bob, item=item, permission=self.change,
            )
        handle = compiler(path='tests.core.condition-roots.or-null')
        handle.add_named_filter(
            self.Item, 'one_or_null',
            lambda u, p, o: (o.rank == 1) | (o.rank == None),  # noqa: E711
        )
        handle.add_named_filter(
            self.Item, 'one_or_two',
            lambda u, p, o: (o.rank == 1) | (o.rank == 2),
        )
        handle.add_named_filter(
            self.Item, 'mark_or_null',
            lambda u, p, o: (u.root_mark == True) | (u.root_mark == None),  # noqa: E712, E711
        )
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
        )
        seen = {self.blank.pk, self.one.pk, self.child.pk, two.pk}
        self._agree(
            handle, '%s:one_or_null' % self.code,
            {self.alice: {self.blank.pk, self.one.pk, self.child.pk},
             self.bob: {self.blank.pk, self.one.pk, self.child.pk}},
            conditions=('one_or_null',),
        )
        self._agree(
            handle, '%s:one_or_two' % self.code,
            {self.alice: {self.one.pk, self.child.pk, two.pk},
             self.bob: {self.one.pk, self.child.pk, two.pk}},
            conditions=('one_or_two',),
        )
        self._agree(
            handle, '%s:mark_or_null' % self.code,
            {self.alice: seen, self.bob: set()},
            conditions=('mark_or_null',),
        )
        row = self._open('row-or-null', condition=lambda row: (
            (row.item.rank == 1) | (row.item.rank == None)  # noqa: E711
        ))
        self._agree(row, self.code, {
            self.alice: {self.blank.pk, self.one.pk, self.child.pk},
            self.bob: {self.blank.pk, self.one.pk, self.child.pk},
        })
        self.blank.rank = 2
        self.blank.save(update_fields=['rank'])
        self.child.rank = None
        self.child.save(update_fields=['rank'])
        self.Grant.objects.all().delete()
        self.Grant.objects.create(
            user=self.alice, item=self.blank, permission=self.change,
        )
        along = self._open('along-or-null', along=(
            lambda row: (
                ((row.item.rank == 1) | (row.item.rank == None))  # noqa: E711
                & row.item.parent
            ),
            4,
        ))
        self._agree(along, self.code, {
            self.alice: {self.blank.pk, self.child.pk},
            self.bob: set(),
        })

    def test_ordered_compare_against_null(self):
        zero = self._item(0)
        two = self._item(2)
        for item in (zero, two):
            self.Grant.objects.create(
                user=self.alice, item=item, permission=self.change,
            )
        handle = compiler(path='tests.core.condition-roots.ordered')
        builders = {
            'lt': (lambda u, p, o: o.rank < 1, {zero.pk}),
            'le': (lambda u, p, o: o.rank <= 1, {zero.pk, self.one.pk, self.child.pk}),
            'gt': (lambda u, p, o: o.rank > 1, {two.pk}),
            'ge': (lambda u, p, o: o.rank >= 1, {self.one.pk, self.child.pk, two.pk}),
        }
        for code, (builder, _want) in builders.items():
            handle.add_named_filter(self.Item, code, builder)
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
        )
        for code, (_builder, want) in builders.items():
            self._agree(
                handle, '%s:%s' % (self.code, code),
                {self.alice: want, self.bob: set()},
                conditions=(code,),
            )
        rejected = compiler(path='tests.core.condition-roots.ordered-null')
        with self.assertRaises(PermissionConditionError) as caught:
            rejected.add_named_filter(
                self.Item, 'lt_none', lambda u, p, o: o.rank < None,
            )
        self.assertIn('NULL does not grant', str(caught.exception))
        user_rule = compiler(path='tests.core.condition-roots.ordered-user')
        with self.assertRaises(PermissionConditionError) as caught:
            user_rule.set_user_condition('young', lambda u: u.id < 1)
        self.assertIn('Ordered comparison', str(caught.exception))
        self.Grant.objects.exclude(user=self.alice, item=self.blank).delete()
        self.blank.rank = 5
        self.blank.save(update_fields=['rank'])
        self.child.rank = None
        self.child.save(update_fields=['rank'])
        low = self._item(0, self.blank)
        along = self._open('along-lt', along=(
            lambda row: (row.item.rank < 1) & row.item.parent,
            4,
        ))
        self._agree(along, self.code, {
            self.alice: {self.blank.pk, low.pk},
            self.bob: set(),
        })

    def test_via_or_that_does_not_mention_user(self):
        self.alice.via_manager = self.bob
        self.alice.save(update_fields=['via_manager'])
        self.Grant.objects.all().delete()
        self.Grant.objects.create(
            user=self.bob, item=self.one, permission=self.change,
        )
        pruned = compiler(path='tests.core.condition-roots.via-or-object')
        pruned.add_named_filter(
            self.Item, 'ranks',
            lambda u, p, o: (o.rank == 1) | (o.rank == 2),
        )
        pruned.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
            via=(lambda row: row.user.via_manager, 4),
        )
        reached = {self.one.pk}
        self._agree(
            pruned, '%s:ranks' % self.code,
            {self.alice: reached, self.bob: reached},
            conditions=('ranks',),
        )
        mixed = compiler(path='tests.core.condition-roots.via-or-mixed')
        mixed.add_named_filter(
            self.Item, 'mixed',
            lambda u, p, o: (o.rank == 1) | (u.root_mark == None),  # noqa: E711
        )
        with self.assertRaises(TrustsConfigurationError) as caught:
            mixed.register(
                trust=self.Grant, user='user', permission='permission',
                content='item',
                via=(lambda row: row.user.via_manager, 4),
            )
        self.assertIn('via named filter', str(caught.exception))

    def test_reverse_or_keeps_a_live_arm_when_contains_is_empty(self):
        for item in (self.blank, self.one, self.child):
            self.Grant.objects.create(
                user=self.bob, item=item, permission=self.change,
            )
        handle = compiler(path='tests.core.condition-roots.reverse-empty')
        handle.add_named_filter(
            self.Item, 'or_empty',
            lambda u, p, o: (
                u.groups.contains(None) | (u.root_mark == None)  # noqa: E711
            ),
        )
        handle.add_named_filter(
            self.Item, 'and_empty',
            lambda u, p, o: (
                u.groups.contains(None) & (u.root_mark == None)  # noqa: E711
            ),
        )
        handle.register(
            trust=self.Grant, user='user', permission='permission',
            content='item',
        )
        seen = {self.blank.pk, self.one.pk, self.child.pk}
        self._agree(
            handle, '%s:or_empty' % self.code,
            {self.alice: seen, self.bob: set()},
            conditions=('or_empty',),
        )
        self._agree(
            handle, '%s:and_empty' % self.code,
            {self.alice: set(), self.bob: set()},
            conditions=('and_empty',),
        )

    def test_relation_ne_against_the_requested_permission(self):
        other = Permission.objects.create(
            content_type=self.change.content_type,
            codename='view_rootitem',
            name='Can view root item',
        )

        class Bridge(models.Model):
            item = models.ForeignKey(self.Item, on_delete=models.CASCADE)
            delegate = models.ForeignKey(
                self.User, on_delete=models.CASCADE, related_name='+',
            )
            sponsor = models.ForeignKey(
                self.User, on_delete=models.CASCADE, related_name='+',
            )
            mark = models.ForeignKey(
                Permission, null=True, on_delete=models.CASCADE,
                related_name='+',
            )

            class Meta:
                app_label = 'trusts_tests'
                db_table = 'rootcond_bridge'

        with connection.schema_editor() as editor:
            editor.create_model(Bridge)
        self.addCleanup(self._drop, Bridge)
        Bridge.objects.create(
            item=self.blank, delegate=self.bob, sponsor=self.alice, mark=None,
        )
        Bridge.objects.create(
            item=self.one, delegate=self.bob, sponsor=self.alice, mark=other,
        )
        Bridge.objects.create(
            item=self.child, delegate=self.bob, sponsor=self.alice,
            mark=self.change,
        )
        handle = self._open('row-ne-perm')
        handle.register(
            trust=Bridge, delegate='delegate', sponsor='sponsor',
            content='item',
            condition=lambda row, permission: row.mark != permission,
        )
        held = {self.blank.pk, self.one.pk, self.child.pk}
        self._agree(handle, self.code, {
            self.alice: held,
            self.bob: {self.one.pk},
        })

    def test_validation_reports_the_first_error_on_a_node(self):
        handle = compiler(path='tests.core.condition-roots.errors')
        with self.assertRaises(PermissionConditionError) as caught:
            handle.add_named_filter(
                self.Item, 'missing_and_null',
                lambda u, p, o: o.missing < None,
            )
        self.assertIn("missing field 'missing'", str(caught.exception))
        self.assertNotIn('NULL does not grant', str(caught.exception))
        with self.assertRaises(PermissionConditionError) as caught:
            handle.add_named_filter(
                self.Item, 'left_then_right',
                lambda u, p, o: o.missing == o.gone,
            )
        self.assertIn("missing field 'missing'", str(caught.exception))
        self.assertNotIn('gone', str(caught.exception))
        with self.assertRaises(PermissionConditionError) as caught:
            handle.set_user_condition('young', lambda u: u.missing < 1)
        self.assertIn('Ordered comparison', str(caught.exception))
        self.assertNotIn('missing', str(caught.exception))
        with self.assertRaises(PermissionConditionError) as caught:
            self._open(
                'row-first-error',
                condition=lambda row: row.item.nope < None,
            )
        self.assertIn("path 'nope'", str(caught.exception))
        self.assertNotIn('NULL does not grant', str(caught.exception))
