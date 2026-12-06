"""apps.py imports nothing from trusts.

``TrustsConfigMixin`` is what a host app config subclasses. Importing
the library from that module pulls trusts in while Django is still
loading the app.
"""

import ast
import pathlib

from django.test import SimpleTestCase


_APPS = pathlib.Path(__file__).resolve().parents[2] / 'trusts' / 'apps.py'

_FIX = 'apps.py imports nothing from trusts. Move the import out of apps.py.'


class AppsImportTests(SimpleTestCase):
    def test_apps_py_imports_nothing_from_trusts(self):
        tree = ast.parse(_APPS.read_text(encoding='utf-8'), filename='trusts/apps.py')
        hits = _trusts_imports(tree)
        if hits:
            self.fail('\n'.join('%s %s' % (_FIX, hit) for hit in hits))

    def test_errors_import_from_apps_is_rejected(self):
        # f7a151c trusts/apps.py imported trusts at module level and again
        # inside ready().
        source = (
            'from trusts.errors import TrustsConfigurationError\n'
            'def ready(self):\n'
            '    from trusts.compile.catalogs import Catalog\n'
            '    import trusts.inspect.checks\n'
        )
        hits = _trusts_imports(ast.parse(source))
        self.assertEqual(
            ['%s %s' % (_FIX, hit) for hit in hits],
            [
                'apps.py imports nothing from trusts. Move the import '
                'out of apps.py. from trusts.errors import '
                'TrustsConfigurationError',
                'apps.py imports nothing from trusts. Move the import '
                'out of apps.py. from trusts.compile.catalogs import Catalog',
                'apps.py imports nothing from trusts. Move the import '
                'out of apps.py. import trusts.inspect.checks',
            ],
        )


def _trusts_imports(tree):
    hits = []

    class Walker(ast.NodeVisitor):
        def visit_Import(self, node):
            for alias in node.names:
                root = alias.name.split('.')[0]
                if root == 'trusts':
                    hits.append('import %s' % alias.name)
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            if node.level or (node.module or '').split('.')[0] == 'trusts':
                hits.append(_describe(node))
            self.generic_visit(node)

    Walker().visit(tree)
    return hits


def _describe(node):
    names = ', '.join(
        alias.name if alias.asname is None else '%s as %s' % (alias.name, alias.asname)
        for alias in node.names
    )
    if node.level:
        return 'from %s%s import %s' % ('.' * node.level, node.module or '', names)
    return 'from %s import %s' % (node.module, names)
