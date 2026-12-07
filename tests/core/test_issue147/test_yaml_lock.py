"""Canonical YAML lock bytes, constant spelling, and composition."""

import datetime
import importlib.util
import os
import subprocess
import sys
import threading
import uuid
from decimal import Decimal
from pathlib import Path

import yaml
from django.test import SimpleTestCase

from tests.core.test_issue147.test_sql_export import (
    DocumentPermission,
    HiddenDocument,
    HiddenGrant,
    PolicyActorGrant,
    TeamDocumentPermission,
    _document_handle,
    _handle,
    golden_lock_bytes,
)
from trusts.plan.identity import ModelIdentity
from trusts.errors import TrustsConfigurationError
from trusts.inspect.snapshot import (
    _json_const,
)
from trusts.inspect.yaml import (
    LockfileYamlDumper,
    dump_lockfile_yaml,
)
from tests.support import render_configured_lockfile


ROOT = Path(__file__).resolve().parents[3]
GOLDEN_DOCUMENT = (
    Path(__file__).with_name('golden_document_sqlite.yaml').read_bytes()
)
GOLDEN_COMPOSITION = (
    Path(__file__).with_name('golden_composition_sqlite.yaml').read_bytes()
)

_PROBE = r"""
import hashlib, sys
from trusts.inspect.yaml import dump_lockfile_yaml
doc = {
    "schema_version": 1,
    "database": {"engine": "django.db.backends.sqlite3"},
    "flag": True,
    "other": False,
    "empty": None,
    "count": 1,
    "neg": -2,
    "amount": 1.5,
    "one": 1.0,
    "negzero": -0.0,
    "sci": 1e16,
    "small": 1e-7,
    "label": "yes",
    "day": "2024-03-04",
    "sql": "SELECT \"t\".\"id\" FROM \"t\" WHERE \"t\".\"id\" = %s",
    "params": [
        {"const": {"type": "decimal", "value": "12.50"}},
        {"bind": "user.id"},
    ],
    "trusts": [],
}
first = dump_lockfile_yaml(doc)
second = dump_lockfile_yaml(doc)
if first != second:
    sys.exit("repeat mismatch")
sys.stdout.write(hashlib.sha256(first).hexdigest())
"""


class LockfileYamlCodecTest(SimpleTestCase):
    def test_dumper_is_the_pure_safe_dumper(self):
        self.assertIs(LockfileYamlDumper.__mro__[1], yaml.dumper.SafeDumper)
        self.assertTrue(LockfileYamlDumper.__mro__[1].__module__.startswith(
            'yaml.dumper',
        ))
        self.assertFalse(any(
            cls.__module__.startswith('yaml._yaml')
            for cls in LockfileYamlDumper.__mro__
        ))
        # pyproject.toml declares PyYAML>=6.0.3. Dump bytes stay pinned by
        # the representers and the golden lockfiles, not by one micro version.
        major, minor, micro = (int(part) for part in yaml.__version__.split('.'))
        self.assertGreaterEqual((major, minor, micro), (6, 0, 3))

    def test_every_const_form_round_trips_without_yaml_tags(self):
        values = (
            None,
            True,
            False,
            'alpha',
            'true',
            'null',
            'yes',
            'no',
            'on',
            '2024-03-04',
            '1',
            '00ff',
            '12.50',
            '',
            0,
            1,
            -2,
            0.0,
            -0.0,
            1.0,
            1.5,
            1e16,
            1e-7,
            float('nan'),
            float('inf'),
            float('-inf'),
            b'',
            b'\x00\xff',
            Decimal('12.50'),
            Decimal('NaN'),
            Decimal('Infinity'),
            Decimal('-Infinity'),
            uuid.UUID('12345678-1234-5678-1234-567812345678'),
            datetime.date(2024, 3, 4),
            datetime.time(5, 6, 7),
            datetime.time(5, 6, 7, 8),
            datetime.datetime(2024, 3, 4, 5, 6, 7),
            datetime.datetime(
                2024, 3, 4, 5, 6, 7, tzinfo=datetime.timezone.utc,
            ),
            datetime.timedelta(days=1, seconds=2, microseconds=3),
            datetime.timedelta(days=-1, seconds=2, microseconds=3),
            ModelIdentity('auth', 'user', 7),
            ModelIdentity(
                'auth', 'user',
                uuid.UUID('12345678-1234-5678-1234-567812345678'),
            ),
            ModelIdentity('app', 'row', ModelIdentity('auth', 'user', 7)),
        )
        document = {
            'params': [{'const': _json_const(value)} for value in values],
        }
        first = dump_lockfile_yaml(document)
        second = dump_lockfile_yaml(document)
        self.assertEqual(first, second)
        self.assertNotIn(b'!!', first)
        self.assertNotIn(b'\n---', first)
        text = first.decode('utf-8')
        self.assertTrue(text.startswith('params: [') and text.endswith(']\n'))
        self.assertNotIn('\n', text[:-1])
        self.assertIn('{const: -0.0}', text)
        self.assertIn('{const: 1.0}', text)
        self.assertIn('{const: 1.0e+16}', text)
        self.assertIn('value: "2024-03-04"', text)
        self.assertIn('value: "NaN"', text)
        self.assertIn('value: "12.50"', text)
        self.assertIn('hex: "00ff"', text)
        self.assertNotIn('const: yes', text)
        self.assertNotIn('const: 2024-03-04', text)
        self.assertEqual(yaml.safe_load(first)['params'][0], {'const': None})
        self.assertIs(yaml.safe_load(first)['params'][1]['const'], True)
        self.assertIs(yaml.safe_load(first)['params'][2]['const'], False)

    def test_writer_emits_block_collections_and_strip_literals(self):
        block_map = dump_lockfile_yaml({'a': {'b': 1}})
        block_seq = dump_lockfile_yaml({'items': [1, 2]})
        literal = dump_lockfile_yaml({'sql': 'SELECT 1'})
        self.assertEqual(yaml.safe_load(block_map), {'a': {'b': 1}})
        self.assertEqual(yaml.safe_load(block_map.decode('utf-8')), {'a': {'b': 1}})
        self.assertEqual(yaml.safe_load(block_seq), {'items': [1, 2]})
        self.assertEqual(yaml.safe_load(literal), {'sql': 'SELECT 1'})
        self.assertIn(b'\n  b: 1\n', block_map)
        self.assertNotIn(b'{', block_map)
        self.assertIn(b'\n  - 1\n', block_seq)
        self.assertNotIn(b'[', block_seq)
        self.assertIn(b'sql: |-\n', literal)

    def test_hash_seed_and_locale_do_not_change_bytes(self):
        env = os.environ.copy()
        env['PYTHONPATH'] = str(ROOT) + os.pathsep + env.get('PYTHONPATH', '')
        env['PYTHONHASHSEED'] = '0'
        env['LC_ALL'] = 'C'
        env['LANG'] = 'C'
        baseline = subprocess.run(
            [sys.executable, '-c', _PROBE],
            check=True, capture_output=True, env=env, text=True,
        ).stdout
        for seed, locale in (
            ('1', 'C'),
            ('random', 'C'),
            ('random', 'C.UTF-8'),
            ('random', 'en_US.UTF-8'),
        ):
            probe_env = dict(env)
            probe_env['PYTHONHASHSEED'] = seed
            probe_env['LC_ALL'] = locale
            probe_env['LANG'] = locale
            result = subprocess.run(
                [sys.executable, '-c', _PROBE],
                check=False, capture_output=True, env=probe_env, text=True,
            )
            if result.returncode != 0 and 'locale' in (result.stderr or '').lower():
                continue
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, baseline)


class LockfileCompositionTest(SimpleTestCase):
    def test_renderer_does_not_replace_sqlcompiler_execute_sql(self):
        from django.db.models.sql.compiler import SQLCompiler

        import trusts.inspect.snapshot as lockfile_mod

        self.assertIsNone(importlib.util.find_spec('trusts.policy_composition'))
        self.assertIsNone(importlib.util.find_spec(
            'tests.core.test_issue147.composition_evidence',
        ))
        source = Path(lockfile_mod.__file__).read_text(encoding='utf-8')
        self.assertNotIn('SQLCompiler.execute_sql', source)
        original = SQLCompiler.execute_sql
        samples = []
        stop = threading.Event()

        def watch():
            while not stop.is_set():
                current = SQLCompiler.execute_sql
                if current is not original:
                    samples.append(current)

        watcher = threading.Thread(target=watch)
        watcher.start()
        try:
            payload = render_configured_lockfile(*self._handles())
        finally:
            stop.set()
            watcher.join()
        self.assertEqual(
            golden_lock_bytes(payload), golden_lock_bytes(GOLDEN_COMPOSITION),
        )
        self.assertEqual(samples, [])
        self.assertIs(SQLCompiler.execute_sql, original)

    def _handles(self):
        or_handle = _handle('documents.backends.OrBackend')
        or_handle.register(
            trust=DocumentPermission,
            user='user',
            permission='permission',
            content='document',
        )
        or_handle.register(
            trust=TeamDocumentPermission,
            user='team__members',
            permission='permission',
            content='document',
        )
        return [_document_handle(), or_handle]

    def test_lockfile_composition_matches_golden(self):
        payload = render_configured_lockfile(*self._handles())
        self.assertEqual(
            golden_lock_bytes(payload), golden_lock_bytes(GOLDEN_COMPOSITION),
        )
        self.assertEqual(payload, render_configured_lockfile(*self._handles()))
        document = yaml.safe_load(payload)
        self.assertEqual(document['schema_version'], 1)
        self.assertNotIn('lockfile', document)
        self.assertNotIn('role', document)
        for backend in document['backends']:
            for content in backend['contents']:
                model_prefix = content['model'].replace('.', '__') + '__'
                for trust_row in content.get('trusts', ()):
                    self.assertNotIn('.', trust_row['id'])
                for named_row in content.get('named_filters', ()):
                    self.assertNotIn('.', named_row['id'])
                    self.assertTrue(named_row['id'].startswith(model_prefix))
                    keys = list(named_row)
                    self.assertEqual(keys[:3], ['id', 'params', 'sql'])
                    if len(keys) > 3:
                        self.assertEqual(keys, ['id', 'params', 'sql', 'has_perm', 'permitted'])
        guide = document['backends'][0]['contents'][0]
        trust = guide['trusts'][0]
        named = guide['named_filters'][0]
        self.assertNotIn('sql', trust)
        self.assertNotIn('documents_documentpermission', named['sql'])
        self.assertNotIn('composition', document['backends'][0])
        self.assertNotIn('{{', payload.decode('utf-8'))
        self.assertNotIn('change_document', payload.decode('utf-8'))
        self.assertEqual(list(guide['has_perm']), ['params', 'sql'])
        self.assertIn('EXISTS (', guide['has_perm']['sql'])
        self.assertIn('documents_documentpermission', guide['has_perm']['sql'])
        self.assertIn('$permission.codename', guide['has_perm']['params'])
        self.assertNotIn('$permission.id', guide['has_perm']['params'])
        self.assertNotIn('permitted_by_codename', guide)
        self.assertNotIn('get_permitted_users_by_codename', guide)
        self.assertIn('$permission.codename', guide['permitted']['params'])
        self.assertIn('$user.id', guide['has_perm']['params'])
        self.assertEqual(list(guide['permitted']), ['params', 'sql'])
        self.assertIn('documents_documentpermission', guide['permitted']['sql'])
        self.assertNotIn('confidential" IS NULL', guide['permitted']['sql'])
        self.assertNotIn('confidential" = %s', guide['permitted']['sql'])
        self.assertEqual(named['id'], 'documents__Document__non_confidential')
        self.assertEqual(list(named), ['id', 'params', 'sql', 'has_perm', 'permitted'])
        self.assertIn('documents_documentpermission', named['has_perm']['sql'])
        self.assertIn('confidential', named['has_perm']['sql'])
        self.assertIn('confidential', named['sql'])
        self.assertEqual(list(guide['get_all_permissions']), ['params', 'sql'])
        self.assertIn('auth_permission', guide['get_all_permissions']['sql'])
        combined = document['backends'][1]['contents'][0]
        self.assertIs(combined['trusts'][0]['or_group'], True)
        self.assertIs(combined['trusts'][1]['or_group'], True)
        self.assertRegex(combined['permitted']['sql'], r'\bOR\b')
        self.assertIn('documents_documentpermission', combined['permitted']['sql'])
        self.assertIn('"documents_team"', combined['permitted']['sql'])
        self.assertNotIn('named_filters', combined)

    def test_document_lockfile_includes_content_sql(self):
        payload = render_configured_lockfile(_document_handle())
        self.assertEqual(
            golden_lock_bytes(payload), golden_lock_bytes(GOLDEN_DOCUMENT),
        )
        text = payload.decode('utf-8')
        self.assertNotIn('composition-evidence', text)
        self.assertNotIn('composition:', text)
        self.assertNotIn('fragments:', text)
        self.assertNotIn('{{', text)
        self.assertIn('\n        permitted:\n', text)
        self.assertIn('\n        has_perm:\n', text)
        self.assertIn('\n        get_all_permissions:\n', text)
        document = yaml.safe_load(payload)
        content = document['backends'][0]['contents'][0]
        trust = content['trusts'][0]
        self.assertEqual(
            trust['id'], 'documents__DocumentPermission__document',
        )
        self.assertNotIn('sql', trust)
        self.assertIn('sql', content['permitted'])

    def test_model_without_objects_manager_still_composes(self):
        self.assertFalse(hasattr(HiddenDocument, 'objects'))
        self.assertIs(
            HiddenDocument._meta.concrete_model._default_manager,
            HiddenDocument._default_manager,
        )
        handle = _handle('documents.backends.HiddenBackend')
        handle.register(
            trust=HiddenGrant,
            user='user',
            permission='permission',
            content='document',
        )
        document = yaml.safe_load(
            render_configured_lockfile(handle),
        )
        content = document['backends'][0]['contents'][0]
        trust = content['trusts'][0]
        self.assertNotIn('sql', trust)
        self.assertIn('documents_hiddendocument', content['permitted']['sql'])
        self.assertIn('documents_hiddendocument', content['has_perm']['sql'])
        self.assertEqual(list(content['has_perm']), ['params', 'sql'])

    def test_mixed_user_models_fail_closed(self):
        handle = _handle('documents.backends.MixedBackend')
        handle.register(
            trust=DocumentPermission,
            user='user',
            permission='permission',
            content='document',
        )
        handle.register(
            trust=PolicyActorGrant,
            user='user',
            permission='permission',
            content='document',
        )
        with self.assertRaises(TrustsConfigurationError) as ctx:
            render_configured_lockfile(handle)
        self.assertIn('one user model', str(ctx.exception))
