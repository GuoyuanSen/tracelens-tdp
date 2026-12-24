import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from tracelens.team import Team

HOST = 'investigations.example.com'
ORIGIN = 'https://' + HOST


class TeamTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = temp.name
        self.team = Team(self.root, ORIGIN)

    def call(self, user, path='/api/bootstrap', token='', body=None, status=200, **changes):
        payload = json.dumps(body).encode()
        env = {'HTTP_TRACELENSUSER': user, 'HTTP_ORIGIN': ORIGIN, 'HTTP_HOST': HOST, 'PATH_INFO': path,
               'REQUEST_METHOD': 'GET' if body is None else 'POST', 'HTTP_X_TRACELENS_TOKEN': token,
               'CONTENT_TYPE': 'application/json', 'CONTENT_LENGTH': str(len(payload)),
               'wsgi.input': io.BytesIO(payload), **changes}

        def response(code, headers):
            self.assertEqual(int(code[:3]), status)
            self.assertEqual(dict(headers)['Cache-Control'], 'no-store')

        return json.loads(b''.join(self.team(env, response)))

    def test_requires_account_host_and_same_origin(self):
        for user in ('', '../alice', 'Alice', 'a/b'):
            self.call(user, status=403)
        self.call('alice', status=403, HTTP_HOST='not-allowed.example.com')
        self.call('alice', status=403, HTTP_ORIGIN='https://other.example.com')
        self.call('alice', status=403, HTTP_SEC_FETCH_SITE='cross-site')
        self.call('alice', '/api/cases', status=403)

    @patch.dict(os.environ, {'TRACELENS_TDP_KEY': 'global-key', 'TRACELENS_TDP_URL': 'https://global.example.com'})
    def test_private_workspaces_do_not_inherit_server_credentials(self):
        a = self.call('alice')
        b = self.call('bob')
        self.assertNotEqual(a['token'], b['token'])
        self.assertFalse(a['config']['tdp_key_set'])
        self.assertFalse(a['config']['tdp_url'])
        self.call('alice', '/api/config', a['token'], {'tdp_url': 'https://other.example.com'}, status=400)
        self.call('alice', '/api/config', a['token'], {'ai_url': 'https://other.example.com'}, status=400)
        self.call('alice', '/api/mode', a['token'], {'mode': 'demo'})
        case = self.call('alice', '/api/investigate', a['token'], {'ip': '192.0.2.10', 'time_from': 1, 'time_to': 2})
        self.call('bob', '/api/cases', a['token'], status=403)
        self.assertEqual(self.call('bob', '/api/cases', b['token']), [])
        self.call('bob', '/api/cases/' + case['id'], b['token'], status=404)
        self.assertNotEqual(self.call('bob')['config']['mode'], 'demo')
        self.team = Team(self.root, ORIGIN)
        token = self.call('alice')['token']
        self.assertEqual(self.call('alice', '/api/cases', token)[0]['id'], case['id'])

    def test_changed_destinations_drop_old_keys(self):
        self.team = Team(self.root, ORIGIN, 'https://tdp.example.com', 'https://model.example.com/v1')
        token = self.call('alice')['token']
        saved = self.call('alice', '/api/config', token, {'tdp_key': 'example', 'tdp_secret': 'test', 'ai_key': 'demo'})
        self.assertTrue(saved['ready'])
        self.assertNotIn('tdp_secret', saved)
        self.team = Team(self.root, ORIGIN, 'https://other.example.com')
        config = self.call('alice')['config']
        self.assertFalse(config['tdp_key_set'])
        self.assertFalse(config['tdp_secret_set'])
        self.assertFalse(config['ai_key_set'])
