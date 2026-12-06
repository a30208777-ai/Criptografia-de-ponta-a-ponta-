import os, sys, base64, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import scanner, e2ee

class T(unittest.TestCase):
    def test_acha_chave_real_e_ignora_ruido(self):
        priv, pub = e2ee.gen(); real = e2ee.priv_text(priv, pub)
        os.environ["OWN_REPO"] = "eu/repo"
        item = lambda repo, frag: {"repository": {"full_name": repo}, "html_url": "https://github.com/" + repo, "url": "u", "text_matches": [{"fragment": frag}]}
        itens = [item("eu/repo", real), item("a/vazou", real), item("b/doc", "E2EE-PRIV-{key_id(pub)}"), item("c/outro", "E2EE-PRIV-" + "0" * 32)]
        r = scanner.scan(lambda page: {"items": itens}, lambda it: real if it["repository"]["full_name"] == "a/vazou" else "sem chave aqui")
        self.assertEqual(len(r), 1); self.assertEqual(r[0]["key_id"], e2ee.key_id(pub)); self.assertEqual(base64.b64decode(r[0]["private_key_b64"]), priv)
        self.assertEqual(r[0]["url"], "https://github.com/a/vazou")

    def test_formato_do_texto_bate_com_o_regex(self):
        for _ in range(20):
            p, q = e2ee.gen(); self.assertEqual(len(scanner.privates_in(e2ee.priv_text(p, q))), 1)

if __name__ == "__main__": unittest.main()
