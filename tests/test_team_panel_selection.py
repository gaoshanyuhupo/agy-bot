"""Offline TP1–4 selection and TP6 opaque callback security contracts.

No Telegram/runtime daemon imports, credentials, live filesystem policy, network,
or import hooks are needed: policy and ingress runtime use temporary synthetic
registries, while Bot Bus roster/job reads are explicit in-memory dependencies.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bridge"), str(ROOT)]
import team_mirror_runtime as runtime
import team_mirrors as policy
import team_panel as panel


class TestTeamPanelSelection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.doc = {
            'bots': {'alpha_bot': {}, 'beta_bot': {}, 'gamma_bot': {}},
            'team_mirrors': {
                'default': self.binding(-101, 11),
                'red': self.binding(-101, 22),
            },
            'team_mirror_admins': [{'bot_key': 'alpha_bot', 'user_id': 11}],
        }
        self.federation = {'teams': {'red': {'members': ['alpha_bot', 'gamma_bot']}}}
        self.rows = [
            {'handle': 'alpha_bot', 'online': False, 'allowed_chats': [-101, -102]},
            {'handle': 'beta_bot', 'online': False, 'allowed_chats': [-102]},
            {'handle': 'gamma_bot', 'online': True, 'allowed_chats': [-103]},
            {'handle': 'outsider_bot', 'online': True, 'allowed_chats': [-102], 'federated': True},
        ]
        self.jobs = []
        self.bus = SimpleNamespace(
            _effective_bus_dir=lambda: str(self.root),
            normalize_handle=lambda s: str(s).strip().lstrip('@').lower(),
            load_team_config=lambda: copy.deepcopy(self.doc),
            list_local_bot_handles=lambda: set(self.doc['bots']) | {
                str(row['handle']).strip().lstrip('@').lower() for row in self.rows
                if not row.get('federated')},
            list_roster=lambda include_offline: copy.deepcopy(self.rows),
            list_jobs=lambda limit: copy.deepcopy(self.jobs),
        )
        self.host = SimpleNamespace(
            bot_bus=self.bus, team_mirror_runtime=runtime,
            _current_bot_handle=lambda: '@' + 'Alpha_Bot', ALLOWED={-101, -102},
            _is_authorized=lambda cid: cid in {-101, -102},
            PROJECTS_DIR=str(self.root / 'projects'),
        )
        self.write()

    @staticmethod
    def binding(chat_id, thread_id):
        return {'chat_id': chat_id, 'thread_id': thread_id, 'enabled': True,
                'binding_generation': 1,
                'acl': {'read': [{'bot_key': 'alpha_bot', 'user_id': 12}],
                        'write': [{'bot_key': 'alpha_bot', 'user_id': 13}]}}

    def write(self):
        (self.root / 'team_config.json').write_text(json.dumps(self.doc))
        (self.root / 'federation').mkdir(exist_ok=True)
        (self.root / 'federation' / 'teams.json').write_text(json.dumps(self.federation))

    def resolve(self, chat=-101, thread=11, user=12, view='default'):
        return panel.resolve(self.host, chat, thread, user, view)

    def denied(self, **kwargs):
        with self.assertRaises(panel.PanelDenied):
            self.resolve(**kwargs)

    def test_tp1_exact_pair_and_authoritative_membership(self):
        first = self.resolve()
        second = self.resolve(thread=22)
        self.assertEqual(('default', ('alpha_bot', 'beta_bot', 'gamma_bot')), (first.team_id, first.members))
        self.assertEqual(('red', ('alpha_bot', 'gamma_bot')), (second.team_id, second.members))
        self.assertNotIn('outsider_bot', [r['handle'] for r in first.roster])
        for thread in (None, 33):
            selected = self.resolve(thread=thread)
            self.assertIsNone(selected.team_id)
            self.assertFalse(selected.global_view)
        for thread in (0, False, '11', -1):
            with self.subTest(thread=thread):
                self.denied(thread=thread)

    def test_tp1_read_and_write_acl_succeed_without_execution_defaults(self):
        self.assertEqual('default', self.resolve(user=12).team_id)
        self.assertEqual('default', self.resolve(user=13).team_id)
        for user in (14, True, '12', 0):
            with self.subTest(user=user):
                self.denied(user=user)
        self.host._current_bot_handle = lambda: 'beta_bot'
        self.denied()

    def test_tp1_genuine_runtime_digest_context_is_accepted(self):
        self.doc['team_mirrors']['default']['default_project'] = 'sandbox'
        self.doc['team_mirrors']['default']['default_workdir'] = str(self.root)
        self.write()
        with mock.patch.object(policy, 'load_project_whitelist', return_value={'sandbox': str(self.root)}):
            context = runtime.for_pair(self.host, -101, 11, 13)
            self.assertIsInstance(context['binding_generation'], str)
            self.assertEqual('default', self.resolve(user=13).team_id)

    def test_tp1_missing_heartbeat_local_member_remains_visible(self):
        self.rows = [row for row in self.rows if row['handle'] != 'alpha_bot']
        selected = self.resolve()
        alpha = next(r for r in selected.roster if r['handle'] == 'alpha_bot')
        self.assertFalse(alpha['online'])
        with self.assertRaises(TypeError):
            alpha['handle'] = 'outsider_bot'
        with self.assertRaises(dataclasses.FrozenInstanceError):
            selected.team_id = 'red'

    def test_tp2_ordinary_group_offline_exact_allowlists(self):
        selected = self.resolve(chat=-102, thread=None)
        self.assertIsNone(selected.team_id)
        self.assertEqual(('alpha_bot', 'beta_bot'), selected.members)
        self.assertTrue(all(not row['online'] for row in selected.roster))
        self.assertFalse(selected.global_view)
        self.assertEqual('Group', selected.label)

    def test_tp2_missing_and_malformed_allowlists_deny(self):
        for value in (None, {}, '-102', ['-102'], [True], [700002], []):
            with self.subTest(value=value):
                self.rows[0]['allowed_chats'] = value
                self.denied(chat=-102, thread=None)
        self.rows[0]['allowed_chats'] = [-102]
        for value in (None, {}, '-102', ['-102'], [], {12}):
            with self.subTest(host_allow=value):
                self.host.ALLOWED = value
                self.denied(chat=-102, thread=None)
        self.host.ALLOWED = {-102}
        self.rows = self.rows[1:]
        self.denied(chat=-102, thread=None)

    def test_tp2_roster_uses_local_heartbeat_authority_and_exact_chat(self):
        self.rows.extend([{'handle': 'gamma_bot', 'allowed_chats': ['-102']},
                          {'handle': 'unregistered_bot', 'allowed_chats': [-102]}])
        self.assertEqual(('alpha_bot', 'beta_bot', 'unregistered_bot'),
                         self.resolve(chat=-102, thread=None).members)
        self.doc['bots'].pop('alpha_bot')
        self.write()
        self.assertIn('alpha_bot', self.resolve(chat=-102, thread=None).members)
        self.rows = [row for row in self.rows if row['handle'] != 'alpha_bot']
        self.denied(chat=-102, thread=None)

    def test_tp2_unavailable_and_malformed_roster_jobs_fail_closed(self):
        for value in (None, {}, 'malformed'):
            with self.subTest(roster=value):
                with mock.patch.object(self.bus, 'list_roster', return_value=value):
                    self.denied(chat=-102, thread=None)
            with self.subTest(jobs=value):
                with mock.patch.object(self.bus, 'list_jobs', return_value=value):
                    self.denied()
        with mock.patch.object(self.bus, 'list_roster', side_effect=PermissionError('private detail')):
            with self.assertRaisesRegex(panel.PanelDenied, '^Panel roster unavailable$'):
                self.resolve()
        with mock.patch.object(self.bus, 'list_jobs', side_effect=PermissionError('private detail')):
            with self.assertRaisesRegex(panel.PanelDenied, '^Panel jobs unavailable$'):
                self.resolve()

    def test_tp3_unreadable_corrupt_and_duplicate_json_deny_without_bus_data(self):
        config = self.root / 'team_config.json'
        for content in ('{', '[]', '{"team_mirrors": {}, "team_mirrors": {}}'):
            with self.subTest(content=content):
                config.write_text(content)
                with mock.patch.object(self.bus, 'list_roster', side_effect=AssertionError('roster read')):
                    self.denied()
        self.write()
        actual_open = policy.os.open
        def permission_denied(path, *args, **kwargs):
            if path == 'team_config.json':
                raise PermissionError('synthetic unreadable policy')
            return actual_open(path, *args, **kwargs)
        with mock.patch.object(policy.os, 'open', side_effect=permission_denied):
            self.denied()

    def test_tp3_invalid_binding_schema_and_duplicate_pair_deny_global_too(self):
        mutations = [
            lambda: self.doc['team_mirrors']['default'].update(unsupported=True),
            lambda: self.doc['team_mirrors']['default'].update(enabled='true'),
            lambda: self.doc['team_mirrors']['default'].update(acl={'read': [12]}),
            lambda: self.doc['team_mirrors']['red'].update(thread_id=11),
        ]
        original = copy.deepcopy(self.doc)
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.doc = copy.deepcopy(original)
                mutate()
                self.write()
                self.denied()
                self.denied(chat=11, thread=None, user=11, view='all')

    def test_tp3_disabled_retired_and_deleted_namespace_fail_closed(self):
        self.resolve()
        self.doc['team_mirrors']['default']['enabled'] = False
        self.write()
        self.denied()
        self.doc['team_mirrors'].pop('default')
        self.doc['team_mirror_retired_pairs'] = [{'chat_id': -101, 'thread_id': 11}]
        self.write()
        self.denied()
        self.doc.pop('team_mirrors')
        self.doc.pop('team_mirror_retired_pairs')
        self.write()
        self.denied()
        (self.root / 'team_config.json').unlink()
        self.denied()

    def test_tp3_historical_pair_cannot_recover_as_ordinary_group(self):
        self.resolve()
        self.doc['team_mirrors'].pop('default')
        self.write()
        self.denied()
        # Same binding restored through an explicit current policy is usable.
        self.doc['team_mirrors']['default'] = self.binding(-101, 11)
        self.write()
        self.assertEqual('default', self.resolve().team_id)

    def test_tp3_policy_revalidation_change_denies_before_roster(self):
        snap = runtime.snapshot(self.host)
        self.doc['team_mirrors']['default']['binding_generation'] += 1
        self.write()
        with mock.patch.object(runtime, 'snapshot', return_value=snap):
            with mock.patch.object(self.bus, 'list_roster', side_effect=AssertionError('roster read')):
                self.denied()

    def legacy_policy(self):
        self.doc.pop('team_mirrors', None)
        self.doc.pop('team_mirror_admins', None)
        self.host._get_user_role = mock.Mock(side_effect=lambda cid, **kw:
            {11: 'admin', 12: 'readonly'}.get(kw['from_user']['id'], 'denied'))
        self.write()

    def test_round2_nonmirror_global_exact_rbac_and_jobs(self):
        self.legacy_policy()
        self.jobs = [{'job_id': 'legacy-local', 'from_bot': 'alpha_bot',
                      'target_bot': 'beta_bot', 'origin_chat_id': -102},
                     {'job_id': 'mirror-job', 'team_id': 'default', 'from_bot': 'alpha_bot'},
                     {'job_id': 'unrelated', 'from_bot': 'remote_only'}]
        for chat, view in ((11, 'default'), (-101, 'all')):
            selected = self.resolve(chat=chat, thread=None, user=11, view=view)
            self.assertTrue(selected.global_view)
            self.assertIn('全局', selected.label)
            self.assertEqual(['legacy-local'], [j['job_id'] for j in selected.jobs])
            self.assertEqual(set(row['handle'] for row in self.rows), set(selected.members))
        self.assertTrue(self.resolve(chat=12, thread=None, user=12).global_view)
        self.denied(chat=-101, thread=None, user=12, view='all')
        self.denied(chat=99, thread=None, user=99)
        self.denied(chat=-101, thread=None, user=99, view='all')
        for call in self.host._get_user_role.call_args_list:
            self.assertIs(call.kwargs['allow_uid_fallback'], False)

    def test_round2_nonmirror_unreadable_and_activation_fail_closed(self):
        self.legacy_policy()
        self.resolve(chat=11, thread=None, user=11)
        for broken in ('{', '[]'):
            (self.root / 'team_config.json').write_text(broken)
            self.denied(chat=11, thread=None, user=11)
            self.denied(chat=-101, thread=None, user=11, view='all')
        self.write()
        self.doc['team_mirrors'] = {}
        self.write()
        self.denied(chat=11, thread=None, user=11)
        self.denied(chat=-101, thread=None, user=11, view='all')
        self.doc.pop('team_mirrors')
        self.write()
        self.denied(chat=11, thread=None, user=11)

    def test_round2_heartbeat_only_members_and_normalized_handles(self):
        self.doc['bots'] = {}
        self.federation['teams']['default'] = {'members': ['alpha_bot', 'beta_bot', 'gamma_bot']}
        self.rows[0]['handle'] = ' Alpha_Bot '
        self.rows[1]['handle'] = ' Beta_Bot '
        self.write()
        self.assertIn('alpha_bot', self.resolve().members)
        selected = self.resolve(chat=-102, thread=None)
        self.assertTrue({'alpha_bot', 'beta_bot'} <= set(selected.members))
        selected = self.resolve(chat=11, thread=None, user=11)
        self.assertIn('beta_bot', selected.members)

    def test_tp4_dm_and_explicit_all_require_exact_global_admin(self):
        for chat, thread, view in ((12, None, 'default'), (-101, 11, 'all'), (-102, None, 'all')):
            with self.subTest(chat=chat, view=view):
                self.denied(chat=chat, thread=thread, view=view)
        selected = self.resolve(chat=11, thread=None, user=11)
        self.assertTrue(selected.global_view)
        selected = self.resolve(user=11, view='all')
        self.assertTrue(selected.global_view)
        self.assertIsNone(selected.team_id)
        self.assertEqual('全局团队 (All)', selected.label)
        self.host._current_bot_handle = lambda: 'beta_bot'
        self.denied(chat=11, thread=None, user=11)

    def test_tp4_global_roster_includes_unteamed_local_and_federated_bots(self):
        self.doc['team_mirrors']['default']['enabled'] = False
        self.write()
        selected = self.resolve(chat=11, thread=None, user=11, view='all')
        self.assertIn('beta_bot', selected.members)
        self.doc['bots']['unteamed_bot'] = {}
        self.write()
        self.rows.append({'handle': 'unteamed_bot', 'online': False})
        self.rows.append({'handle': 'federated_bot', 'federated': True})
        selected = self.resolve(chat=11, thread=None, user=11, view='all')
        self.assertTrue({'unteamed_bot', 'federated_bot'} <= set(selected.members))
        self.assertIn('unteamed_bot', [r['handle'] for r in selected.roster])
        self.assertIn('federated_bot', [r['handle'] for r in selected.roster])
        self.denied(chat=12, thread=None)

    def test_tp4_job_scope_team_chat_topic_and_member_are_exact(self):
        good = {'job_id': 'synthetic-good', 'team_id': 'default', 'origin_chat_id': -101,
                'origin_thread_id': 11, 'from_bot': 'alpha_bot', 'target_bot': 'beta_bot'}
        self.jobs = [good]
        for changes in ({'team_id': 'red'}, {'team_id': None}, {'origin_chat_id': -102},
                        {'origin_chat_id': '-101'}, {'origin_thread_id': 22},
                        {'origin_thread_id': '11'}, {'origin_thread_id': True},
                        {'from_bot': 'outsider_bot', 'target_bot': 'outsider_bot'}):
            self.jobs.append(dict(good, job_id='synthetic-denied', **changes))
        self.assertEqual(['synthetic-good'], [j['job_id'] for j in self.resolve().jobs])
        self.jobs[0]['nested'] = {'labels': ['a']}
        selected = self.resolve()
        with self.assertRaises(TypeError):
            selected.jobs[0]['nested']['labels'][0] = 'b'

    def test_tp4_ordinary_jobs_reject_team_and_malformed_null_topic(self):
        good = {'job_id': 'local', 'origin_chat_id': -102,
                'origin_thread_id': None, 'from_bot': 'alpha_bot', 'target_bot': 'beta_bot'}
        self.jobs = [good] + [dict(good, job_id='denied', **change) for change in (
            {'team_id': 'default'}, {'origin_thread_id': 0}, {'origin_thread_id': False},
            {'origin_thread_id': '0'}, {'origin_chat_id': '-102'},
            {'from_bot': 'gamma_bot', 'target_bot': 'outsider_bot'})]
        self.assertEqual(['local'], [j['job_id'] for j in self.resolve(chat=-102, thread=None).jobs])

    def test_tp4_global_jobs_require_enabled_valid_team_and_own_pair(self):
        base = {'from_bot': 'alpha_bot', 'target_bot': 'gamma_bot', 'origin_chat_id': -101}
        self.jobs = [dict(base, job_id='default-ok', team_id='default', origin_thread_id=11),
                     dict(base, job_id='red-ok', team_id='red', origin_thread_id=22),
                     dict(base, job_id='wrong-pair', team_id='red', origin_thread_id=11),
                     dict(base, job_id='missing-team', origin_thread_id=11),
                     dict(base, job_id='unknown-team', team_id='unknown', origin_thread_id=11)]
        selected = self.resolve(chat=11, thread=None, user=11, view='all')
        self.assertEqual(['default-ok', 'red-ok'], [j['job_id'] for j in selected.jobs])
        self.doc['team_mirrors']['red']['enabled'] = False
        self.write()
        selected = self.resolve(chat=11, thread=None, user=11, view='all')
        self.assertEqual(['default-ok'], [j['job_id'] for j in selected.jobs])

    def test_tp4_zero_chat_and_private_topic_are_not_global_backdoors(self):
        self.denied(chat=0, thread=None)
        self.denied(chat=11, thread=11, user=11)

    def test_tp3_mid_read_revocation_denies_selection(self):
        def revoke_then_read(*, limit):
            self.doc['team_mirrors']['default']['enabled'] = False
            self.write()
            return []
        with mock.patch.object(self.bus, 'list_jobs', side_effect=revoke_then_read):
            self.denied()

    def test_import_does_not_install_hooks(self):
        before = tuple(sys.meta_path)
        subprocess.run([sys.executable, "-c",
                        "import sys; before=tuple(sys.meta_path); "
                        "from bridge import team_panel; assert tuple(sys.meta_path)==before"],
                       check=True, cwd=str(Path(__file__).resolve().parents[1]))
        self.assertEqual(before, tuple(sys.meta_path))


class TestPanelRegistry(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.registry = panel.PanelRegistry(clock=lambda: self.now)
        self.selection = panel.PanelSelection('synthetic', -101, 11, 12, 'default',
                                              'alpha_bot', ('alpha_bot',), (), (),
                                              'synthetic-fingerprint', 'Synthetic')
        self.keyboard = {'inline_keyboard': [[
            {'text': 'Dispatch', 'callback_data': 'team:dispatch',
             '_panel_target': {'handle': 'beta_bot', 'scopes': ['synthetic']}},
            {'text': 'Docs', 'url': 'https://example.test/', '_panel_target': 'private'},
        ]]}

    def prepare(self, **scope):
        message_id = scope.pop('message_id', 901)
        token = self.registry.create_scope(self.selection, **scope)
        keyboard = self.registry.wrap_keyboard(token, self.keyboard)
        data = keyboard['inline_keyboard'][0][0]['callback_data']
        self.registry.bind_message(token, message_id)
        return token, data, keyboard

    def unwrap(self, data, **overrides):
        values = dict(chat_id=-101, thread_id=11, message_id=901, user_id=12,
                      view='default', page=0, current_fingerprint='synthetic-fingerprint',
                      authorize=lambda selection, uid, target, action: True)
        values.update(overrides)
        return self.registry.unwrap_callback(data, **values)

    def test_tp6_roundtrip_opaque_keyboard_and_immutable_target(self):
        token, data, keyboard = self.prepare()
        self.assertLessEqual(len(data.encode()), 64)
        self.assertNotIn('beta_bot', data)
        self.assertNotIn('team:dispatch', data)
        self.assertEqual('team:dispatch', self.keyboard['inline_keyboard'][0][0]['callback_data'])
        self.assertNotIn('_panel_target', keyboard['inline_keyboard'][0][0])
        self.assertNotIn('_panel_target', keyboard['inline_keyboard'][0][1])
        action = self.unwrap(data)
        self.assertEqual('team:dispatch', action.original_data)
        self.assertEqual('beta_bot', action.target['handle'])
        with self.assertRaises(TypeError):
            action.target['handle'] = 'outsider_bot'
        self.assertEqual(('synthetic',), action.target['scopes'])
        context = self.registry.callback_context(data)
        self.assertEqual(('default', 0, 'synthetic-fingerprint'),
                         (context.view, context.page, context.policy_fingerprint))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            context.page = 2
        self.registry.bind_message(token, 901)

    def test_tp6_each_cross_scope_and_stale_policy_denies_before_authorization(self):
        _, data, _ = self.prepare()
        for overrides in ({'chat_id': -102}, {'chat_id': '-101'}, {'thread_id': 22},
                          {'thread_id': None}, {'message_id': 902}, {'message_id': True},
                          {'view': 'all'}, {'page': 1}, {'page': True},
                          {'current_fingerprint': 'revoked'}, {'user_id': False},
                          {'user_id': 0}, {'user_id': '12'}):
            with self.subTest(overrides=overrides):
                authorize = mock.Mock(return_value=True)
                with self.assertRaises(panel.PanelDenied):
                    self.unwrap(data, authorize=authorize, **overrides)
                authorize.assert_not_called()

    def test_tp6_current_authorization_required_per_click(self):
        _, data, _ = self.prepare()
        authorize = mock.Mock(return_value=True)
        action = self.unwrap(data, user_id=13, authorize=authorize)
        authorize.assert_called_once_with(self.selection, 13, action.target, 'team:dispatch')
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(data, authorize=lambda *args: False)
        def revoked(*args):
            raise PermissionError('synthetic revoked')
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(data, authorize=revoked)

    def test_tp6_binding_new_panel_replaces_old_same_message_only(self):
        old_token, old_data, _ = self.prepare()
        new_selection = dataclasses.replace(self.selection, policy_fingerprint='next-fingerprint')
        new_token = self.registry.create_scope(new_selection, view='default', page=1)
        new_keyboard = self.registry.wrap_keyboard(new_token, self.keyboard)
        new_data = new_keyboard['inline_keyboard'][0][0]['callback_data']
        self.registry.bind_message(new_token, 901)
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(old_data)
        self.unwrap(new_data, current_fingerprint='next-fingerprint', page=1)
        # Same message ID in a different Telegram topic remains independent.
        other_selection = dataclasses.replace(self.selection, thread_id=22,
                                               policy_fingerprint='other-fingerprint')
        other_token = self.registry.create_scope(other_selection)
        other_keyboard = self.registry.wrap_keyboard(other_token, self.keyboard)
        other_data = other_keyboard['inline_keyboard'][0][0]['callback_data']
        self.registry.bind_message(other_token, 901)
        self.unwrap(other_data, thread_id=22, current_fingerprint='other-fingerprint')
        # A different chat with the same message ID also remains independent.
        chat_selection = dataclasses.replace(self.selection, chat_id=-102,
                                              policy_fingerprint='chat-fingerprint')
        chat_token = self.registry.create_scope(chat_selection)
        chat_keyboard = self.registry.wrap_keyboard(chat_token, self.keyboard)
        chat_data = chat_keyboard['inline_keyboard'][0][0]['callback_data']
        self.registry.bind_message(chat_token, 901)
        self.unwrap(chat_data, chat_id=-102,
                        current_fingerprint='chat-fingerprint')

    def test_tp6_unbound_rebind_postbind_wrap_denied(self):
        token = self.registry.create_scope(self.selection)
        keyboard = self.registry.wrap_keyboard(token, self.keyboard)
        data = keyboard['inline_keyboard'][0][0]['callback_data']
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(data)
        self.registry.bind_message(token, 901)
        with self.assertRaises(panel.InvalidPanelToken):
            self.registry.bind_message(token, 902)
        with self.assertRaises(panel.InvalidPanelToken):
            self.registry.wrap_keyboard(token, self.keyboard)

    def test_tp6_ttl_clear_and_lru_capacity(self):
        self.registry = panel.PanelRegistry(max_scopes=2, ttl_seconds=2, clock=lambda: self.now)
        _, first, _ = self.prepare()
        self.now = 102.0
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(first)
        with self.assertRaises(panel.InvalidPanelToken):
            self.registry.callback_context(first)
        self.now = 200.0
        _, first, _ = self.prepare(message_id=901)
        _, second, _ = self.prepare(message_id=902)
        self.registry.callback_context(first)
        _, third, _ = self.prepare(message_id=903)
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(first)
        self.unwrap(second, message_id=902)
        self.unwrap(third, message_id=903)
        self.registry.clear()
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(third)

    def test_tp6_tokens_cannot_mix_scopes_or_invent_actions(self):
        _, first, _ = self.prepare()
        _, second, _ = self.prepare(view='all', page=2)
        prefix, action = second.split('.', 1)
        for data in (None, '', 'team:dispatch', '~tp', '~tp.', '~tpbad.fake',
                     first.split('.', 1)[0] + '.' + action, prefix + '.invented',
                     '~tp' + 'x' * 100):
            with self.subTest(data=data):
                with self.assertRaises(panel.InvalidPanelToken):
                    self.unwrap(data)
                with self.assertRaises(panel.InvalidPanelToken):
                    self.registry.callback_context(data)
        context = self.registry.callback_context(second)
        self.assertEqual(('all', 2), (context.view, context.page))
        self.unwrap(second, view='all', page=2)

    def test_tp6_revocation_and_expiration_during_authorization_deny(self):
        _, data, _ = self.prepare()
        def revoke(*args):
            self.registry.clear()
            return True
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(data, authorize=revoke)
        _, data, _ = self.prepare()
        def expire(*args):
            self.now += 901
            return True
        with self.assertRaises(panel.InvalidPanelToken):
            self.unwrap(data, authorize=expire)

    def test_tp6_bounds_and_malformed_keyboard(self):
        for kw in ({'max_scopes': 0}, {'max_scopes': True}, {'ttl_seconds': 0},
                   {'ttl_seconds': True}, {'ttl_seconds': 3601}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                panel.PanelRegistry(**kw)
        for kw in ({'page': -1}, {'page': True}, {'page': 100001}, {'view': ''},
                   {'view': 'x' * 33}, {'ttl_seconds': 0}, {'ttl_seconds': 3601}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.registry.create_scope(self.selection, **kw)
        for keyboard in (None, {}, {'inline_keyboard': ()}, {'inline_keyboard': [None]},
                         {'inline_keyboard': [[None]]},
                         {'inline_keyboard': [[{'callback_data': True}]]},
                         {'inline_keyboard': [[{'callback_data': ''}]]},
                         {'inline_keyboard': [[{'callback_data': '界' * 22}]]},
                         {'inline_keyboard': [[{'callback_data': 'a'}] * 129]}):
            with self.subTest(keyboard=keyboard):
                token = self.registry.create_scope(self.selection)
                with self.assertRaises(ValueError):
                    self.registry.wrap_keyboard(token, keyboard)
        token = self.registry.create_scope(self.selection)
        for mid in (True, 0, '901'):
            with self.assertRaises(ValueError):
                self.registry.bind_message(token, mid)


if __name__ == '__main__':
    unittest.main()
