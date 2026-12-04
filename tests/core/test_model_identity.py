"""Behavior of ``trusts.plan.identity.ModelIdentity``."""

from django.contrib.auth import get_user_model
from django.test import TestCase

from trusts.plan.identity import ModelIdentity


class ModelIdentityBehaviorTest(TestCase):
    def test_equality_against_model_instance(self):
        user = get_user_model().objects.create_user('model-identity-eq')
        meta = user._meta.concrete_model._meta
        ident = ModelIdentity(meta.app_label, meta.model_name, user.pk)
        self.assertEqual(ident, user)
        self.assertEqual(user, ident)

    def test_non_model_with_meta_is_not_equal(self):
        ident = ModelIdentity('auth', 'user', 1)

        class _Meta(object):
            app_label = 'auth'
            model_name = 'user'

            @property
            def concrete_model(self):
                return self

        class _Fake(object):
            _meta = _Meta()
            pk = 1

        fake = _Fake()
        self.assertIs(ident.__eq__(fake), NotImplemented)
        self.assertNotEqual(ident, fake)

    def test_repr_is_stable(self):
        ident = ModelIdentity('auth', 'user', 7)
        self.assertEqual(repr(ident), "ModelIdentity('auth', 'user', 7)")