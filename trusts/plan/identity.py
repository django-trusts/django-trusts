class ModelIdentity(object):
    __slots__ = ('app_label', 'model_name', 'pk')

    def __init__(self, app_label, model_name, pk):
        self.app_label = app_label
        self.model_name = model_name
        self.pk = pk

    def __eq__(self, other):
        meta = getattr(other, '_meta', None)
        if meta is not None:
            meta = meta.concrete_model._meta
            return (
                meta.app_label == self.app_label
                and meta.model_name == self.model_name
                and other.pk == self.pk
            )
        return NotImplemented

    def __hash__(self):
        return hash((self.app_label, self.model_name, self.pk))

    def as_tuple(self):
        return (self.app_label, self.model_name, self.pk)