import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture/dashboard'))
import auth


class DashboardRoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = auth.AUTH_DB
        self.old_password = os.environ.get('HCMA_DASH_ADMIN_PASSWORD')
        auth.AUTH_DB = str(Path(self.tmp.name) / 'auth.db')
        os.environ['HCMA_DASH_ADMIN_PASSWORD'] = 'test-password'
        auth.init()

    def tearDown(self):
        auth.AUTH_DB = self.old_db
        if self.old_password is None:
            os.environ.pop('HCMA_DASH_ADMIN_PASSWORD', None)
        else:
            os.environ['HCMA_DASH_ADMIN_PASSWORD'] = self.old_password
        self.tmp.cleanup()

    def test_new_and_legacy_roles_keep_permissions(self):
        auth.create_user('new_user', 'password1', 'user')
        auth.create_user('new_viewer', 'password1', 'viewer')
        auth.create_user('old_client', 'password1', 'usuario')
        self.assertEqual(auth.user('old_client')['role'], 'user')
        self.assertTrue(auth.can_act(auth.user('new_user')['role']))
        self.assertTrue(auth.can_act('usuario'))
        self.assertFalse(auth.can_act(auth.user('new_viewer')['role']))
        self.assertFalse(auth.can_act('visor'))
        self.assertFalse(auth.can_act('unknown'))
        self.assertEqual(auth.authenticate('new_user', 'password1')['role'], 'user')
        auth.record_attempt('new_user', success=True)
        self.assertEqual(auth.login_attempts('new_user')[0]['username'], 'new_user')

    def test_existing_database_rows_and_updates(self):
        auth.create_user('old_user', 'password1', 'user')
        auth.create_user('old_viewer', 'password1', 'viewer')
        with sqlite3.connect(auth.AUTH_DB) as db:
            db.execute("UPDATE users SET role='usuario' WHERE username='old_user'")
            db.execute("UPDATE users SET role='visor' WHERE username='old_viewer'")
        roles = {entry['username']: entry['role'] for entry in auth.list_users()}
        self.assertEqual(roles['old_user'], 'user')
        self.assertEqual(roles['old_viewer'], 'viewer')
        self.assertTrue(auth.can_act(auth.user('old_user')['role']))
        self.assertFalse(auth.can_act(auth.user('old_viewer')['role']))
        auth.update_user('old_user', allowed_ips='127.0.0.1')
        auth.update_user('old_viewer', role='usuario')
        self.assertEqual(auth.user('old_user')['role'], 'user')
        self.assertEqual(auth.user('old_viewer')['role'], 'user')
        with sqlite3.connect(auth.AUTH_DB) as db:
            self.assertEqual(db.execute("SELECT role FROM users WHERE username='old_user'").fetchone()[0], 'user')

    def test_unknown_role_is_rejected(self):
        with self.assertRaises(ValueError):
            auth.create_user('invalid', 'password1', 'operator')


if __name__ == '__main__':
    unittest.main()
