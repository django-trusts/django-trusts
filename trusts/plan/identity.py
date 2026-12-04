from django.db.models import Model


class ModelIdentity(object):
    """Durable saved-instance constant: ``(app_label, model_name, pk)``.

    Stored instead of a live model instance so later mutation or
    ``refresh_from_db()`` cannot change the registered rules.
    """

    __slots__ = ('app_label', 'model_name', 'pk')

    def __init__(self, app_label, model_name, pk):
        self.app_label = app_label
        self.model_name = model_name
        self.pk = pk

    def __eq__(self, other):
        if isinstance(other, Model):
            meta = other._meta.concrete_model._meta
            return (
                meta.app_label == self.app_label
                and meta.model_name == self.model_name
                and other.pk == self.pk
            )
        return NotImplemented

    def __hash__(self):
        return hash(self.as_tuple())

    def __repr__(self):
        return 'ModelIdentity(%r, %r, %r)' % (
            self.app_label, self.model_name, self.pk,
        )

    def as_tuple(self):
        return (self.app_label, self.model_name, self.pk)
