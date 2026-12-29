"""Session security tests. Run from the repo root (needs webca/requirements.txt):

    python3 test/test_sessions.py

Uses a throwaway CA in a temp directory; never touches real config or CA data.
"""
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest

TMP = tempfile.mkdtemp(prefix="ssca-test-")
unittest.addModuleCleanup(shutil.rmtree, TMP, ignore_errors=True)
os.environ["SUPERSIMPLECA_CONFIG"] = os.path.join(TMP, "config.yaml")
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webca"))

import config as configmod  # noqa: E402
configmod.INSTANCE_DIR = os.path.join(TMP, "instance")
configmod.FLASK_SECRET_PATH = os.path.join(configmod.INSTANCE_DIR, "flask_secret")
configmod.PERSIST_KEY_PATH = os.path.join(configmod.INSTANCE_DIR, "persist.key")
from werkzeug.security import generate_password_hash  # noqa: E402
_cfg = configmod.load_config()
_cfg["ca_root"] = TMP
configmod.save_config(_cfg)

import app as webapp  # noqa: E402
import auth  # noqa: E402

PW, CA_PW = "old-password", "ca-passphrase"


def setUpModule():
    dn = {"country": "US", "state": "State", "locality": "City", "organization": "Example",
          "organizational_unit": "Test", "common_name": "Test CA", "email": "admin@example.com"}
    webapp.ops.init_ca(dn, passphrase=CA_PW, key_bits=2048)


class SessionTests(unittest.TestCase):
    def setUp(self):
        webapp.cfg["auth"]["password_hash"] = generate_password_hash(PW)
        webapp.cfg.update(on_restart="relogin", require_login=True)
        auth._SESSIONS["store"].revoke_all()
        auth.configure(auth._SESSIONS["store"], webapp.cfg, "boot-1")
        auth._VAULT.clear()
        auth._FAILS.clear()
        webapp._disable_autounlock()

    # helpers
    def post(self, client, url, **data):
        with client.session_transaction() as s:
            data["csrf_token"] = s.get("csrf_token", "")
        return client.post(url, data=data)

    def login(self, pw=PW, url="/login"):
        client = webapp.app.test_client()
        client.get("/login")
        resp = self.post(client, url, password=pw)
        client.get("/settings")   # as a browser would: load a page, get the new CSRF token
        return client, resp

    def signed_in(self, client):
        return client.get("/settings").status_code == 200

    def cookie(self, client):
        return client.get_cookie("session").value

    def replay(self, value):
        client = webapp.app.test_client()
        client.set_cookie("session", value)
        return client

    def unlock(self, client):
        self.post(client, "/unlock", passphrase=CA_PW)

    def change_pw(self, client, new="new-password"):
        return self.post(client, "/settings/login-password",
                         current=PW, new=new, new_confirm=new)

    def age(self, column, seconds):
        conn = sqlite3.connect(webapp.ops.layout.sqlite_db)
        with conn:
            conn.execute(f"UPDATE web_sessions SET {column}={column}-?", (seconds,))
        conn.close()

    # password change
    def test_password_change_ends_other_sessions_and_unlocks(self):
        a, b = self.login()[0], self.login()[0]
        self.unlock(a)
        self.unlock(b)
        self.assertEqual(len(auth._VAULT), 2)
        old_a = self.cookie(a)
        self.change_pw(a)
        self.assertTrue(self.signed_in(a))
        self.assertFalse(self.signed_in(b))
        self.assertFalse(self.signed_in(self.replay(old_a)))
        with a.session_transaction() as s:
            self.assertEqual(list(auth._VAULT), [s["sid"]])   # caller stays unlocked
        self.assertFalse(self.signed_in(self.login(PW)[0]))
        self.assertTrue(self.signed_in(self.login("new-password")[0]))

    def test_old_session_cannot_write_after_password_change(self):
        a, b = self.login()[0], self.login()[0]
        self.change_pw(a)
        r = self.post(b, "/settings/notifications", default_notify_days="99")
        self.assertIn("/login", r.headers["Location"])
        self.assertNotEqual(webapp.cfg["notifications"]["default_notify_days"], 99)

    def test_failed_password_change_keeps_sessions(self):
        a, b = self.login()[0], self.login()[0]
        self.post(a, "/settings/login-password", current="wrong", new="abcdef", new_confirm="abcdef")
        self.change_pw(a, new="abc")   # too short
        self.assertTrue(self.signed_in(a) and self.signed_in(b))

    def test_out_of_band_password_reset_ends_sessions(self):
        webapp.cfg["on_restart"] = "keep"
        a, _ = self.login()
        webapp.cfg["auth"]["password_hash"] = generate_password_hash("reset-by-setup")
        self.assertFalse(self.signed_in(a))

    def test_password_change_rewraps_autounlock(self):
        a, _ = self.login()
        self.post(a, "/settings/autounlock", action="enable", login_password=PW, ca_passphrase=CA_PW)
        self.assertTrue(webapp._autounlock_enabled())
        self.change_pw(a)
        self.login("new-password")
        self.assertEqual(len(auth._VAULT), 2)

    # logout
    def test_logout_kills_copied_cookie_and_unlock(self):
        a, _ = self.login()
        self.unlock(a)
        copied = self.cookie(a)
        self.assertTrue(self.signed_in(self.replay(copied)))
        self.post(a, "/logout")
        self.assertFalse(self.signed_in(self.replay(copied)))
        self.assertFalse(auth._VAULT)

    def test_logout_needs_post_and_csrf(self):
        a, _ = self.login()
        self.assertEqual(a.get("/logout").status_code, 405)
        self.assertEqual(a.post("/logout").status_code, 400)
        self.assertTrue(self.signed_in(a))

    # expiry and restart
    def test_idle_and_absolute_timeouts(self):
        for column, seconds in (("last_seen", 61 * 60), ("created_at", 13 * 3600)):
            a, _ = self.login()
            self.unlock(a)
            self.age(column, seconds)
            self.assertFalse(self.signed_in(a), column)
            self.assertFalse(auth._VAULT, column)

    def test_polling_does_not_extend_session(self):
        a, _ = self.login()
        self.age("last_seen", 40 * 60)
        self.assertEqual(a.get("/notifications/unread").status_code, 200)
        self.age("last_seen", 21 * 60)
        self.assertFalse(self.signed_in(a))

    def test_activity_extends_session(self):
        a, _ = self.login()
        self.age("last_seen", 40 * 60)
        self.assertTrue(self.signed_in(a))
        self.age("last_seen", 40 * 60)
        self.assertTrue(self.signed_in(a))

    def test_restart_modes(self):
        for mode, survives in (("relogin", False), ("keep", True), ("persist", True)):
            webapp.cfg["on_restart"] = mode
            a, _ = self.login()
            auth.configure(auth._SESSIONS["store"], webapp.cfg, "boot-" + mode)
            self.assertEqual(self.signed_in(a), survives, mode)

    # cookies
    def test_old_style_and_forged_cookies_are_rejected(self):
        for value in ({"logged_in": True, "inst": "boot-1"}, {"sid": "guess"}, {"sid": 1}):
            c = webapp.app.test_client()
            with c.session_transaction() as s:
                s.update(value)
            self.assertFalse(self.signed_in(c), value)

    def test_login_rotates_session_and_csrf(self):
        a, _ = self.login()
        with a.session_transaction() as s:
            sid, csrf = s["sid"], s["csrf_token"]
        old = self.cookie(a)
        self.post(a, "/login", password=PW)
        a.get("/settings")
        with a.session_transaction() as s:
            self.assertNotEqual(s["sid"], sid)
            self.assertNotEqual(s["csrf_token"], csrf)
        self.assertFalse(self.signed_in(self.replay(old)))

    def test_session_id_is_not_stored_in_clear(self):
        a, _ = self.login()
        with a.session_transaction() as s:
            sid = s["sid"]
        conn = sqlite3.connect(webapp.ops.layout.sqlite_db)
        rows = conn.execute("SELECT * FROM web_sessions").fetchall()
        conn.close()
        self.assertEqual(len(rows), 1)
        self.assertNotIn(sid, str(rows))

    # misc hardening
    def test_ca_passphrase_change_locks_other_sessions(self):
        a, b = self.login()[0], self.login()[0]
        self.unlock(a)
        self.unlock(b)
        try:
            self.post(a, "/settings/ca-passphrase", action="change", current=CA_PW,
                      new="other-ca-pass", new_confirm="other-ca-pass")
            self.assertEqual([v[0] for v in auth._VAULT.values()], ["other-ca-pass"])
        finally:
            webapp.ops.encrypt_ca_key(CA_PW, current_passphrase="other-ca-pass")

    def test_password_guessing_inside_session_is_throttled(self):
        a, _ = self.login()
        for _ in range(5):
            self.post(a, "/settings/login-password", current="x", new="abcdef", new_confirm="abcdef")
        self.change_pw(a)   # correct password, but locked out
        self.assertTrue(auth.verify_password(webapp.cfg["auth"]["password_hash"], PW))

    # root key export
    EXPORT = "/settings/two-tier/export-root"

    def test_root_key_export_needs_login_password(self):
        a, _ = self.login()
        self.assertEqual(a.get(self.EXPORT).status_code, 405)
        self.assertEqual(a.post(self.EXPORT, data={"login_password": PW}).status_code, 400)
        for data in ({}, {"login_password": "wrong"}):
            r = self.post(a, self.EXPORT, **data)
            self.assertEqual(r.status_code, 302)
            self.assertNotIn(b"PRIVATE KEY", r.data)
        r = self.post(a, self.EXPORT, login_password=PW)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"ENCRYPTED", r.data)

    def test_root_key_export_guessing_is_throttled(self):
        a, _ = self.login()
        for _ in range(5):
            self.post(a, self.EXPORT, login_password="wrong")
        self.assertEqual(self.post(a, self.EXPORT, login_password=PW).status_code, 302)

    def test_unencrypted_root_key_is_never_exported(self):
        a, _ = self.login()
        webapp.ops.remove_ca_key_passphrase(CA_PW)
        try:
            r = self.post(a, self.EXPORT, login_password=PW)
            self.assertEqual(r.status_code, 302)
            self.assertNotIn(b"PRIVATE KEY", r.data)
        finally:
            webapp.ops.encrypt_ca_key(CA_PW)

    def test_two_tier_pages_and_export(self):
        """Runs against its own CA: both pages offer the form and it works."""
        page_ops, root = webapp.ops, os.path.join(TMP, "two-tier")
        webapp.ops = webapp.CaOps(root, defaults=webapp.cfg["cert_defaults"])
        dn = {"country": "US", "state": "State", "locality": "City", "organization": "Example",
              "organizational_unit": "Test", "common_name": "Two Tier", "email": "admin@example.com"}
        try:
            webapp.ops.init_ca(dn, passphrase=CA_PW, key_bits=2048)
            webapp.ops.create_intermediate(dict(dn, common_name="Intermediate"), 365,
                                           root_passphrase=CA_PW, int_passphrase=None)
            a, _ = self.login()
            for wizard, page, back in ((False, "/settings", "/settings#cakey"), (True, "/setup", "/setup")):
                webapp._setup_cfg()["wizard_active"] = wizard
                self.assertIn(b'action="/settings/two-tier/export-root"', a.get(page).data, page)
                r = self.post(a, self.EXPORT, login_password="wrong")
                self.assertEqual(r.headers["Location"], back)
                self.assertIn(b"ENCRYPTED", self.post(a, self.EXPORT, login_password=PW).data)
        finally:
            webapp._setup_cfg()["wizard_active"] = False
            webapp.ops = page_ops

    def test_next_redirect_stays_on_site(self):
        for bad in ("https://evil.example", "//evil.example", "/%5Cevil.example",
                    "/%09/evil.example", "javascript:alert(1)"):
            _, r = self.login(url="/login?next=" + bad)
            self.assertEqual(r.headers["Location"], "/", bad)
        _, r = self.login(url="/login?next=/settings")
        self.assertEqual(r.headers["Location"], "/settings")

    def test_require_login_false_still_works(self):
        webapp.cfg["require_login"] = False
        c = webapp.app.test_client()
        c.get("/login")
        self.assertTrue(self.signed_in(c))


if __name__ == "__main__":
    unittest.main()
