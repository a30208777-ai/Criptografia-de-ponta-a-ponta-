import os, unittest
from unittest import mock
import keymanager as km, e2ee

class T(unittest.TestCase):
    def test_rotate_revoga_cria_entrega_e_avisa(self):
        calls, sent = [], []
        def fake_db(m, p, b=None):
            calls.append((m, p.split("?")[0], b))
            return [{"company_id": "c1", "companies": {"name": "acme", "email": "dono@x", "deliver_url": "https://prod"}}] if m == "GET" else [{}]
        with mock.patch.object(km, "db", fake_db), mock.patch.object(km, "mail", lambda *a: sent.append(a)), mock.patch.object(km, "conf", lambda k: "https://site"), \
             mock.patch.object(km, "deliver", lambda u, p: sent.append(("dlv", u, p)) or True):
            km.rotate("old1")
        self.assertEqual([c[0] for c in calls], ["GET", "PATCH", "POST", "PATCH"])
        self.assertEqual(calls[1][2]["status"], "revoked"); self.assertEqual(calls[3][2]["replaced_by"], calls[2][2]["key_id"])
        dlv = next(s for s in sent if s[0] == "dlv")
        priv = e2ee.priv_parse(dlv[2]["private_key"]); pub = e2ee.load(priv)[4]
        self.assertEqual(dlv[2]["key_id"], e2ee.key_id(pub)); self.assertEqual(calls[2][2]["key_id"], dlv[2]["key_id"])
        mailtxt = next(s for s in sent if s[0] == "dono@x")[2]
        self.assertIn("old1", mailtxt); self.assertIn("https://site", mailtxt); self.assertNotIn(dlv[2]["private_key"], mailtxt); self.assertNotIn("E2EE-PRIV", mailtxt)

    def test_daily_so_troca_se_a_producao_aceitar(self):
        for aceita in (False, True):
            calls = []
            def fake_db(m, p, b=None):
                calls.append((m, p.split("?")[0], b)); return [{"key_id": "old1", "company_id": "c1", "companies": {"name": "a", "deliver_url": "https://prod"}}] if m == "GET" else [{}]
            with mock.patch.object(km, "db", fake_db), mock.patch.object(km, "deliver", lambda u, p: aceita):
                if aceita: km.daily()
                else:
                    with self.assertRaises(SystemExit): km.daily()
            if not aceita: self.assertEqual([c[0] for c in calls], ["GET"])  # nada foi alterado
            else:
                self.assertEqual([c[0] for c in calls], ["GET", "PATCH", "POST", "PATCH"])
                self.assertEqual(calls[1][2]["revoke_reason"], "daily"); self.assertEqual(calls[3][2]["replaced_by"], calls[2][2]["key_id"])

    def test_scan_ignora_o_proprio_repo(self):
        os.environ["GITHUB_REPOSITORY"] = "me/repo"
        with mock.patch.object(km, "http", lambda *a, **k: {"items": [{"repository": {"full_name": "me/repo"}}]}), mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t"}):
            self.assertFalse(km.exposta("k"))
        with mock.patch.object(km, "http", lambda *a, **k: {"items": [{"repository": {"full_name": "outro/x"}}]}), mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t"}):
            self.assertTrue(km.exposta("k"))
if __name__ == "__main__": unittest.main()
