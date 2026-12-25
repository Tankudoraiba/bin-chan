import base64
import json
import os
import sqlite3
import tempfile
import threading
import unittest

import app as binchan


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class PasteApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        binchan.app.config.update(TESTING=True, DATABASE=os.path.join(self.tmp.name, "test.sqlite3"), RATE_LIMIT=1000, READ_RATE_LIMIT=1000, MAX_PASTE_BYTES=512 * 1024)
        binchan.app._db_ready = False
        self.client = binchan.app.test_client()
        self.payload = {"ciphertext": b64(b"x" * 32), "iv": b64(b"i" * 12), "salt": None, "password_protected": False, "key_mode": "fragment", "expires_in": 600, "burn_after_reading": False, "custom_id": ""}

    def tearDown(self):
        self.tmp.cleanup()

    def create(self, **updates):
        payload = dict(self.payload)
        payload.update(updates)
        return self.client.post("/api/pastes", json=payload)

    def test_create_and_get_returns_only_ciphertext_metadata(self):
        created = self.create()
        self.assertEqual(created.status_code, 201)
        self.assertEqual(len(created.json["id"]), 32)
        fetched = self.client.get("/api/pastes/" + created.json["id"])
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json["ciphertext"], self.payload["ciphertext"])
        self.assertEqual(fetched.json["key_mode"], "fragment")
        self.assertNotIn("key", fetched.json)
        self.assertNotIn("password", fetched.json)

    def test_custom_link_is_preserved_and_unique(self):
        created = self.create(custom_id="my_custom-paste", key_mode="name")
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json["id"], "my_custom-paste")
        self.assertEqual(self.client.get("/my_custom-paste").status_code, 200)
        self.assertEqual(self.create(custom_id="my_custom-paste", key_mode="name").status_code, 409)
        for invalid in ("ab", "has space", "bad/name", "x" * 41, "not-found"):
            self.assertEqual(self.create(custom_id=invalid, key_mode="name").status_code, 400)

    def test_database_has_no_plaintext_keys_or_passwords(self):
        secret = "PLAINTEXT-MUST-NEVER-BE-SENT"
        created = self.create(ciphertext=b64(secret.encode()))
        with sqlite3.connect(binchan.app.config["DATABASE"]) as db:
            stored = db.execute("SELECT ciphertext FROM pastes").fetchone()[0]
            columns = {row[1] for row in db.execute("PRAGMA table_info(pastes)")}
        self.assertNotIn(secret, stored)
        self.assertEqual(columns, {"id", "ciphertext", "iv", "salt", "password_protected", "key_mode", "expires_at", "burn_after_reading"})

    def test_password_metadata_requires_salt_and_accepts_it(self):
        self.assertEqual(self.create(password_protected=True, key_mode="password").status_code, 400)
        result = self.create(password_protected=True, key_mode="password", salt=b64(b"s" * 16))
        self.assertEqual(result.status_code, 201)

    def test_key_mode_must_match_password_and_custom_link(self):
        self.assertEqual(self.create(key_mode="name").status_code, 400)
        self.assertEqual(self.create(custom_id="named-link").status_code, 400)
        self.assertEqual(self.create(password_protected=True, key_mode="name", custom_id="named-link", salt=b64(b"s" * 16)).status_code, 400)

    def test_existing_paste_table_gets_key_mode_column(self):
        path = os.path.join(self.tmp.name, "pre-key-mode.sqlite3")
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE pastes (id TEXT PRIMARY KEY, ciphertext TEXT NOT NULL, iv TEXT NOT NULL, salt TEXT, password_protected INTEGER NOT NULL, expires_at INTEGER NOT NULL, burn_after_reading INTEGER NOT NULL)")
            db.execute("INSERT INTO pastes VALUES ('old-password', 'cipher', 'iv', 'salt', 1, 9999999999, 0)")
        previous = binchan.app.config["DATABASE"]
        try:
            binchan.app.config["DATABASE"] = path
            with binchan.app.app_context():
                binchan.init_db()
                row = binchan.get_db().execute("SELECT key_mode FROM pastes WHERE id='old-password'").fetchone()
                self.assertEqual(row["key_mode"], "password")
        finally:
            binchan.app.config["DATABASE"] = previous
            binchan.app._db_ready = False

    def test_rejects_malformed_and_extra_fields(self):
        for updates in ({"iv": "short"}, {"ciphertext": "!"}, {"expires_in": 59}, {"expires_in": 604801}, {"password": "secret"}):
            with self.subTest(updates=updates):
                self.assertEqual(self.create(**updates).status_code, 400)
        self.assertEqual(self.client.post("/api/pastes", data="[]", content_type="application/json").status_code, 400)

    def test_empty_plaintext_ciphertext_is_valid_gcm_payload(self):
        self.assertEqual(self.create(ciphertext=b64(b"a" * 16)).status_code, 201)

    def test_ciphertext_over_configured_size_is_rejected(self):
        binchan.app.config["MAX_PASTE_BYTES"] = 128
        self.assertEqual(self.create(ciphertext=b64(b"x" * 145)).status_code, 400)

    def test_expiry_and_cleanup(self):
        created = self.create(expires_in=60)
        paste_id = created.json["id"]
        with sqlite3.connect(binchan.app.config["DATABASE"]) as db:
            db.execute("UPDATE pastes SET expires_at=0 WHERE id=?", (paste_id,))
        self.assertEqual(self.client.get("/api/pastes/" + paste_id).status_code, 404)
        with binchan.app.app_context():
            binchan.get_db().execute("DELETE FROM pastes WHERE expires_at<=strftime('%s','now')")

    def test_burn_after_reading_is_single_use_under_concurrency(self):
        created = self.create(burn_after_reading=True)
        paste_id = created.json["id"]
        barrier = threading.Barrier(2)
        statuses = []
        def retrieve():
            client = binchan.app.test_client()
            barrier.wait()
            statuses.append(client.get("/api/pastes/" + paste_id).status_code)
        workers = [threading.Thread(target=retrieve) for _ in range(2)]
        for worker in workers: worker.start()
        for worker in workers: worker.join(timeout=10)
        self.assertEqual(sorted(statuses), [200, 404])

    def test_metadata_lookup_does_not_consume_burn_after_reading_paste(self):
        created = self.create(burn_after_reading=True)
        paste_id = created.json["id"]
        info = self.client.get("/api/pastes/" + paste_id + "/info")
        self.assertEqual(info.status_code, 200)
        self.assertEqual(info.json["key_mode"], "fragment")
        self.assertEqual(self.client.get("/api/pastes/" + paste_id).status_code, 200)
        self.assertEqual(self.client.get("/api/pastes/" + paste_id).status_code, 404)

    def test_rate_limit_is_enforced(self):
        binchan.app.config["RATE_LIMIT"] = 1
        self.assertEqual(self.create().status_code, 201)
        self.assertEqual(self.create().status_code, 429)

    def test_page_missing_fragment_is_still_client_side(self):
        response = self.client.get("/" + "a" * 32)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"read.js", response.data)
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("script-src 'self'", response.headers["Content-Security-Policy"])

    def test_not_found_page_uses_bin_chan_404_template(self):
        response = self.client.get("/not-found")
        self.assertEqual(response.status_code, 404)
        self.assertIn(b"404 - Page Not Found", response.data)
        self.assertIn(b"return to the", response.data)
        missing_paste = self.client.get("/api/pastes/" + "f" * 32)
        self.assertEqual(missing_paste.status_code, 404)

    def test_large_request_limit(self):
        response = self.client.post("/api/pastes", data=json.dumps({"x": "z" * 1_200_000}), content_type="application/json")
        self.assertEqual(response.status_code, 413)


if __name__ == "__main__":
    unittest.main()
