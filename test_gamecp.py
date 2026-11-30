import unittest
import tempfile
import sqlite3
import secrets
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import jwt
import pymssql
import pyotp
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

import database
import character_data
import config
import history_api
import sessions
import two_factor_admin
import two_factor_store
from config import Settings, get_settings
from main import app


SETTINGS = Settings(
    db_host="localhost", db_port=1433, db_user="test", db_password="test",
    db_user_database="RF_User", db_world_database="RF_World", db_billing_database="BILLING", db_items_database="NITRO_ITEMS",
    session_secret="s" * 32, totp_encryption_key=Fernet.generate_key().decode("ascii"),
    session_hours=2, free_premium_days=7, session_db_path=Path("unused.sqlite3"),
)
REGISTRATION = {"username": "Player1", "password": "Secret1!", "email": "player@example.com", "pin": "123456"}
TEST_TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = replace(SETTINGS, session_db_path=Path(self.temp.name) / "sessions.sqlite3")
        sessions.initialize(self.settings.session_db_path)
        self.factor = self.make_factor()
        self.factor_patches = [
            patch("two_factor_store.get_factor", side_effect=lambda _settings, _username: self.factor),
            patch("two_factor_store.get_or_create_factor", side_effect=self.get_or_create_factor),
            patch("two_factor_store.accept_step", side_effect=self.accept_step),
        ]
        for factor_patch in self.factor_patches:
            factor_patch.start()
        app.dependency_overrides[get_settings] = lambda: self.settings
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        self.client.close()
        for factor_patch in self.factor_patches:
            factor_patch.stop()
        self.temp.cleanup()

    def make_factor(self, enabled=True):
        return {
            "enrollment_id": secrets.token_hex(16),
            "secret": Fernet(self.settings.totp_encryption_key.encode("ascii")).encrypt(TEST_TOTP_SECRET.encode("ascii")).decode("ascii"),
            "enabled": enabled,
            "last_step": -1,
        }

    def get_or_create_factor(self, _settings, _username):
        if self.factor is None:
            self.factor = self.make_factor(enabled=False)
        return self.factor

    def accept_step(self, _settings, _username, enrollment_id, step):
        if self.factor is None or self.factor["enrollment_id"] != enrollment_id or self.factor["last_step"] >= step:
            return False
        self.factor["enabled"] = True
        self.factor["last_step"] = step
        return True

    def account_headers(self):
        now = datetime.now(timezone.utc)
        token = jwt.encode(
            {"sub": "Player1", "iat": now, "exp": now + timedelta(hours=2), "jti": secrets.token_hex(32),
             "scope": "session", "two_factor_id": self.factor["enrollment_id"]},
            SETTINGS.session_secret, algorithm="HS256",
        )
        return {"Authorization": f"Bearer {token}"}

    @patch("authentication.database.authenticate")
    def test_login_and_protected_dashboard(self, authenticate):
        authenticate.return_value = {"username": "Player1"}
        self.factor = None
        response = self.client.post("/auth/login", json={"username": "Player1", "password": "Secret1!"})
        self.assertEqual(response.status_code, 200)
        challenge = response.json()["challenge"]
        challenge_headers = {"Authorization": f"Bearer {challenge}"}
        self.assertNotIn("token", response.json())
        self.assertEqual(self.client.get("/dashboard", headers=challenge_headers).status_code, 401)
        setup = self.client.get("/auth/two-factor", headers=challenge_headers)
        self.assertEqual(setup.status_code, 200)
        self.assertEqual(setup.headers["cache-control"], "no-store")
        self.assertTrue(setup.json()["setup_required"])
        self.assertEqual(setup.json()["secret"], TEST_TOTP_SECRET)
        self.assertTrue(setup.json()["qr_code"].startswith("data:image/svg+xml;base64,"))
        with patch("authentication.time.time", return_value=1700000000):
            response = self.client.post("/auth/two-factor", headers=challenge_headers, json={"code": pyotp.TOTP(TEST_TOTP_SECRET).at(1700000000)})
        self.assertEqual(response.status_code, 200)
        token = response.json()["token"]
        self.assertEqual(jwt.decode(token, SETTINGS.session_secret, algorithms=["HS256"])["scope"], "session")
        self.assertEqual(response.json()["expires_in"], 7200)
        with patch("dashboard.database.dashboard", return_value={"account": {"username": "Player1"}, "billing": None}) as dashboard:
            response = self.client.get("/dashboard", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(response.status_code, 200)
            dashboard.assert_called_once_with(self.settings, "Player1")
        self.assertEqual(self.client.get("/dashboard").status_code, 401)
        self.assertEqual(self.client.get("/dashboard", headers={"Authorization": "Bearer invalid"}).status_code, 401)

    @patch("authentication.database.authenticate", return_value=None)
    def test_invalid_credentials(self, _authenticate):
        response = self.client.post("/auth/login", json={"username": "Player1", "password": "wrong"})
        self.assertEqual(response.status_code, 401)

    @patch("authentication.database.register")
    def test_registration_validates_before_database(self, register):
        response = self.client.post("/auth/register", json=REGISTRATION)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(register.call_args.args[0], self.settings)
        for field, value in (("username", "a"), ("password", "short"), ("email", "bad"), ("pin", "123")):
            data = {**REGISTRATION, field: value}
            response = self.client.post("/auth/register", json=data)
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json(), {"detail": "Invalid request. Check the submitted fields."})
        self.assertEqual(register.call_count, 1)

    @patch("authentication.database.register", side_effect=database.AccountExists)
    def test_duplicate_account(self, _register):
        self.assertEqual(self.client.post("/auth/register", json=REGISTRATION).status_code, 409)

    @patch("authentication.database.authenticate", side_effect=pymssql.OperationalError("sensitive database detail"))
    def test_database_errors_are_not_exposed(self, _authenticate):
        response = self.client.post("/auth/login", json={"username": "Player1", "password": "Secret1!"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("sensitive", response.text)

    def test_logout_revokes_only_current_session_and_persists(self):
        headers = self.account_headers()
        other_headers = self.account_headers()
        self.assertEqual(self.client.post("/auth/logout", headers=headers).status_code, 200)
        sessions.initialize(self.settings.session_db_path)
        self.assertEqual(self.client.get("/dashboard", headers=headers).status_code, 401)
        with patch("dashboard.database.dashboard", return_value={"account": {"username": "Player1"}, "billing": None}):
            self.assertEqual(self.client.get("/dashboard", headers=other_headers).status_code, 200)
        self.assertEqual(self.client.post("/auth/logout", headers=headers).status_code, 401)

    def test_session_storage_failure_is_reported(self):
        headers = self.account_headers()
        with patch("sessions.is_revoked", side_effect=sqlite3.OperationalError("private detail")):
            response = self.client.post("/auth/logout", headers=headers)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"detail": "Session storage unavailable"})

    @patch("authentication.database.authenticate", return_value={"username": "Player1"})
    def test_codes_cannot_be_replayed_and_challenge_is_single_use(self, _authenticate):
        body = {"username": "Player1", "password": "Secret1!"}
        first = self.client.post("/auth/login", json=body).json()["challenge"]
        second = self.client.post("/auth/login", json=body).json()["challenge"]
        first_headers = {"Authorization": f"Bearer {first}"}
        second_headers = {"Authorization": f"Bearer {second}"}
        self.assertEqual(self.client.get("/auth/two-factor", headers=first_headers).json(), {"setup_required": False})
        with patch("authentication.time.time", return_value=1700000000):
            code = pyotp.TOTP(TEST_TOTP_SECRET).at(1700000000)
            self.assertEqual(self.client.post("/auth/two-factor", headers=first_headers, json={"code": code}).status_code, 200)
            self.assertEqual(self.client.post("/auth/two-factor", headers=second_headers, json={"code": code}).status_code, 400)
            self.assertEqual(self.client.post("/auth/two-factor", headers=first_headers, json={"code": code}).status_code, 401)

    @patch("authentication.database.authenticate", return_value={"username": "Player1"})
    def test_invalid_codes_are_limited_per_account(self, _authenticate):
        challenge = self.client.post("/auth/login", json={"username": "Player1", "password": "Secret1!"}).json()["challenge"]
        headers = {"Authorization": f"Bearer {challenge}"}
        with patch("authentication.time.time", return_value=1700000000):
            valid = {pyotp.TOTP(TEST_TOTP_SECRET).at(1700000000 + offset) for offset in (-30, 0, 30)}
            wrong = next(f"{number:06}" for number in range(4) if f"{number:06}" not in valid)
            for _ in range(5):
                self.assertEqual(self.client.post("/auth/two-factor", headers=headers, json={"code": wrong}).status_code, 400)
            response = self.client.post("/auth/two-factor", headers=headers, json={"code": wrong})
        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers["retry-after"]), 0)

    @patch("authentication.database.authenticate", return_value={"username": "Player1"})
    def test_reset_invalidates_sessions_and_challenges_even_after_reenrollment(self, _authenticate):
        old_headers = self.account_headers()
        challenge = self.client.post("/auth/login", json={"username": "Player1", "password": "Secret1!"}).json()["challenge"]
        self.factor = None
        self.assertEqual(self.client.get("/account/two-factor", headers=old_headers).status_code, 401)
        self.assertEqual(self.client.get("/auth/two-factor", headers={"Authorization": f"Bearer {challenge}"}).status_code, 401)
        self.factor = self.make_factor()
        self.assertEqual(self.client.get("/account/two-factor", headers=old_headers).status_code, 401)
        self.assertEqual(self.client.get("/auth/two-factor", headers={"Authorization": f"Bearer {challenge}"}).status_code, 401)

    def test_old_session_and_expired_challenge_are_rejected(self):
        now = datetime.now(timezone.utc)
        old = jwt.encode({"sub": "Player1", "iat": now, "exp": now + timedelta(hours=1),
                          "jti": secrets.token_hex(32)}, SETTINGS.session_secret, algorithm="HS256")
        expired = jwt.encode({"sub": "Player1", "iat": now - timedelta(minutes=10), "exp": now - timedelta(minutes=5),
                              "jti": secrets.token_hex(32), "scope": "two_factor",
                              "two_factor_id": self.factor["enrollment_id"]}, SETTINGS.session_secret, algorithm="HS256")
        self.assertEqual(self.client.get("/account/two-factor", headers={"Authorization": f"Bearer {old}"}).status_code, 401)
        self.assertEqual(self.client.get("/auth/two-factor", headers={"Authorization": f"Bearer {expired}"}).status_code, 401)

    @patch("authentication.database.authenticate", return_value={"username": "Player1"})
    def test_challenge_expiring_during_verification_cannot_issue_session(self, _authenticate):
        challenge = self.client.post("/auth/login", json={"username": "Player1", "password": "Secret1!"}).json()["challenge"]
        expires = jwt.decode(challenge, SETTINGS.session_secret, algorithms=["HS256"])["exp"]
        with patch("authentication.time.time", return_value=expires + 1), patch("two_factor_store.accept_step") as accept:
            response = self.client.post("/auth/two-factor", headers={"Authorization": f"Bearer {challenge}"},
                                        json={"code": pyotp.TOTP(TEST_TOTP_SECRET).at(expires + 1)})
        self.assertEqual(response.status_code, 401)
        accept.assert_not_called()

    @patch("authentication.database.authenticate", return_value={"username": "Player1"})
    def test_bad_encryption_key_fails_closed(self, _authenticate):
        challenge = self.client.post("/auth/login", json={"username": "Player1", "password": "Secret1!"}).json()["challenge"]
        self.settings = replace(self.settings, totp_encryption_key=Fernet.generate_key().decode("ascii"))
        response = self.client.post("/auth/two-factor", headers={"Authorization": f"Bearer {challenge}"}, json={"code": "123456"})
        self.assertEqual(response.status_code, 503)

    def test_account_changes_require_session_and_valid_inputs(self):
        cases = [
            ("/account/change-pin", {"current_pin": "123456", "current_password": "Secret1!", "new_pin": "654321"}, "account.database.change_pin"),
            ("/account/change-password", {"current_password": "Secret1!", "current_pin": "123456", "new_password": "Better2!"}, "account.database.change_password"),
        ]
        headers = self.account_headers()
        for path, body, target in cases:
            with self.subTest(path=path), patch(target) as update:
                self.assertEqual(self.client.post(path, json=body).status_code, 401)
                same = {**body}
                if path.endswith("change-pin"):
                    same["new_pin"] = same["current_pin"]
                    invalid = {**body, "new_pin": "123"}
                    missing = {key: value for key, value in body.items() if key != "current_password"}
                    invalid_verification = {**body, "current_password": ""}
                else:
                    same["new_password"] = same["current_password"]
                    invalid = {**body, "new_password": "weak"}
                    missing = {key: value for key, value in body.items() if key != "current_pin"}
                    invalid_verification = {**body, "current_pin": "abcdef"}
                self.assertEqual(self.client.post(path, json=same, headers=headers).status_code, 422)
                self.assertEqual(self.client.post(path, json=invalid, headers=headers).status_code, 422)
                self.assertEqual(self.client.post(path, json=missing, headers=headers).status_code, 422)
                self.assertEqual(self.client.post(path, json=invalid_verification, headers=headers).status_code, 422)
                update.assert_not_called()

    @patch("character.character_data.my_characters")
    def test_my_characters_requires_session_and_uses_session_identity(self, fetch):
        fetch.return_value = {"characters": []}
        self.assertEqual(self.client.get("/character/my-characters").status_code, 401)
        fetch.assert_not_called()
        headers = self.account_headers()
        response = self.client.get("/character/my-characters?username=OtherUser", headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"characters": []})
        self.assertEqual(response.headers["cache-control"], "no-store")
        fetch.assert_called_once_with(self.settings, "Player1", None)
        fetch.reset_mock()
        self.assertEqual(self.client.get("/character/my-characters?serial=0", headers=headers).status_code, 422)
        self.assertEqual(self.client.get("/character/my-characters?serial=2147483648", headers=headers).status_code, 422)
        fetch.assert_not_called()
        fetch.return_value = None
        self.assertEqual(self.client.get("/character/my-characters?serial=123", headers=headers).status_code, 404)
        fetch.assert_called_once_with(self.settings, "Player1", 123)

    @patch("character.character_data.search_character")
    def test_character_search_requires_session_and_valid_name(self, fetch):
        fetch.return_value = {"character": {"name": "Hero"}}
        self.assertEqual(self.client.get("/character/search?name=Hero").status_code, 401)
        fetch.assert_not_called()
        headers = self.account_headers()
        for name in ("", "   ", "a" * 18):
            self.assertEqual(self.client.get("/character/search", params={"name": name}, headers=headers).status_code, 422)
        fetch.assert_not_called()
        response = self.client.get("/character/search", params={"name": " Hero "}, headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        fetch.assert_called_once_with(self.settings, "Hero")
        fetch.return_value = None
        self.assertEqual(self.client.get("/character/search?name=Missing", headers=headers).status_code, 404)
        fetch.side_effect = character_data.DuplicateCharacterName
        self.assertEqual(self.client.get("/character/search?name=Hero", headers=headers).status_code, 409)

    @patch("character.history_api.item_history")
    def test_history_requires_session_and_searches_by_name(self, history):
        history.return_value = {"character": "Hero", "date": "2026-11-21", "logs": []}
        url = "/character/history/items?name=Hero&day=2026-11-21"
        self.assertEqual(self.client.get(url).status_code, 401)
        history.assert_not_called()
        response = self.client.get(url + "&username=Other", headers=self.account_headers())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(history.call_args.args[1], "Hero")
        history.reset_mock()
        self.assertEqual(self.client.get("/character/history/items?name=%20%20&day=2026-11-21", headers=self.account_headers()).status_code, 422)
        self.assertEqual(self.client.get("/character/history/items?name=Hero&day=invalid", headers=self.account_headers()).status_code, 422)
        history.assert_not_called()

    @patch("character.history_api.item_history_file")
    def test_history_file_requires_session(self, history):
        url = "/character/history/items/file?name=Hero&day=2026-11-21&file=Item%2F20261121%2F1%2F12_011047.his"
        self.assertEqual(self.client.get(url).status_code, 401)
        history.assert_not_called()
        history.return_value = {"file": "Item/20261121/1/12_011047.his", "content": "example"}
        response = self.client.get(url, headers=self.account_headers())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(history.call_args.args[1], "Hero")

    @patch("character.character_data.history_item_metadata")
    @patch("character.history_api.item_history_file")
    def test_history_file_includes_metadata_and_keeps_raw_log_on_lookup_failure(self, history, metadata):
        url = "/character/history/items/file?name=Hero&day=2026-11-21&file=Item%2F20261121%2F1%2F12_011047.his"
        history.side_effect = lambda *_args: {"file": "Item/20261121/1/12_011047.his", "content": "EQUIP\n\titem_@f[1]"}
        metadata.return_value = {"item": {"item_name": "Example", "item_type": "Weapon", "icon_position": 1, "icon_path": "/images/items/weapon/item-1-1.png"}}
        response = self.client.get(url, headers=self.account_headers())
        self.assertEqual(response.json()["items"]["item"]["item_name"], "Example")
        metadata.side_effect = pymssql.OperationalError("private detail")
        response = self.client.get(url, headers=self.account_headers())
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["items"])
        self.assertEqual(response.json()["content"], "EQUIP\n\titem_@f[1]")
        self.assertNotIn("private", response.text)

    @patch("character.character_data.my_characters", side_effect=pymssql.OperationalError("private detail"))
    def test_character_database_error_is_not_exposed(self, _fetch):
        response = self.client.get("/character/my-characters", headers=self.account_headers())
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private", response.text)

    def test_account_changes_use_session_identity_and_report_current_mismatch(self):
        headers = self.account_headers()
        cases = [
            ("/account/change-pin", {"current_pin": "123456", "current_password": "Secret1!", "new_pin": "654321", "username": "OtherUser"},
             "account.database.change_pin", ("123456", "654321", "Secret1!")),
            ("/account/change-password", {"current_password": "Secret1!", "current_pin": "123456", "new_password": "Better2!", "username": "OtherUser"},
             "account.database.change_password", ("Secret1!", "Better2!", "123456")),
        ]
        for path, body, target, values in cases:
            with self.subTest(path=path), patch(target, side_effect=[False, True]) as update:
                response = self.client.post(path, json=body, headers=headers)
                self.assertEqual(response.status_code, 400)
                self.assertIn("current", response.json()["detail"])
                response = self.client.post(path, json=body, headers=headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(update.call_args.args, (self.settings, "Player1", *values))

    @patch("account.database.change_pin", return_value=False)
    def test_account_attempt_limit_survives_new_sessions(self, update):
        headers = self.account_headers()
        body = {"current_pin": "123456", "current_password": "Secret1!", "new_pin": "654321"}
        for _ in range(5):
            self.assertEqual(self.client.post("/account/change-pin", json=body, headers=headers).status_code, 400)
        response = self.client.post("/account/change-pin", json=body, headers=self.account_headers())
        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers["retry-after"]), 0)
        self.assertEqual(update.call_count, 5)

    @patch("account.database.change_password", side_effect=pymssql.OperationalError("private detail"))
    def test_account_database_failure_is_not_exposed(self, _update):
        response = self.client.post(
            "/account/change-password", headers=self.account_headers(),
            json={"current_password": "Secret1!", "current_pin": "123456", "new_password": "Better2!"},
        )
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private", response.text)


class RegistrationTransactionTests(unittest.TestCase):
    def setUp(self):
        self.conn = MagicMock()
        self.cursor = self.conn.cursor.return_value
        self.cursor.fetchone.return_value = None

    @patch("database.pymssql.connect")
    def test_registration_commits_all_writes_and_configured_premium(self, connect):
        connect.return_value = self.conn
        database.register(SETTINGS, "Player1", "Secret1!", "player@example.com", "123456", "127.0.0.1")
        self.assertEqual(self.cursor.execute.call_count, 4)
        self.assertEqual(self.cursor.execute.call_args_list[-1].args[1], ("Player1", 7))
        self.conn.commit.assert_called_once()
        self.conn.rollback.assert_not_called()
        self.conn.close.assert_called_once()

    @patch("database.pymssql.connect")
    def test_registration_failure_rolls_back(self, connect):
        connect.return_value = self.conn
        self.cursor.execute.side_effect = [None, None, pymssql.OperationalError("failed")]
        with self.assertRaises(pymssql.OperationalError):
            database.register(SETTINGS, "Player1", "Secret1!", "player@example.com", "123456", "127.0.0.1")
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()
        self.conn.close.assert_called_once()

    @patch("database.pymssql.connect")
    def test_existing_account_does_not_insert(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = (b"Player1",)
        with self.assertRaises(database.AccountExists):
            database.register(SETTINGS, "Player1", "Secret1!", "player@example.com", "123456", "127.0.0.1")
        self.assertEqual(self.cursor.execute.call_count, 1)
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()


class CredentialTransactionTests(unittest.TestCase):
    def setUp(self):
        self.conn = MagicMock()
        self.cursor = self.conn.cursor.return_value

    @patch("database.pymssql.connect")
    def test_atomic_updates_commit_only_matching_credential(self, connect):
        connect.return_value = self.conn
        for operation, old, new, verification in ((database.change_pin, "123456", "654321", "Secret1!"),
                                                  (database.change_password, "Secret1!", "Better2!", "123456")):
            with self.subTest(operation=operation.__name__):
                self.conn.reset_mock()
                self.cursor.fetchone.return_value = (1,)
                self.assertTrue(operation(SETTINGS, "Player1", old, new, verification))
                query, params = self.cursor.execute.call_args.args
                self.assertIn("OUTPUT INSERTED.[id] INTO @changed", query)
                self.assertIn("WHERE [id] = CONVERT(binary(13)", query)
                self.assertIn("AND [pin] = %s", query)
                self.assertIn("AND [password] = CONVERT(binary,", query)
                self.assertEqual(params, (new, "Player1", old, verification))
                self.conn.commit.assert_called_once()
                self.conn.rollback.assert_not_called()
                self.conn.close.assert_called_once()

    @patch("database.pymssql.connect")
    def test_unexpected_multiple_updates_are_rolled_back(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = (2,)
        with self.assertRaises(RuntimeError):
            database.change_pin(SETTINGS, "Player1", "123456", "654321", "Secret1!")
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()

    @patch("database.pymssql.connect")
    def test_wrong_credential_or_database_failure_rolls_back(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = (0,)
        self.assertFalse(database.change_pin(SETTINGS, "Player1", "123456", "654321", "Secret1!"))
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()
        self.conn.reset_mock()
        self.cursor.execute.side_effect = pymssql.OperationalError("failed")
        with self.assertRaises(pymssql.OperationalError):
            database.change_password(SETTINGS, "Player1", "Secret1!", "Better2!", "123456")
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()
        self.conn.close.assert_called_once()


class TwoFactorTransactionTests(unittest.TestCase):
    def setUp(self):
        self.conn = MagicMock()
        self.cursor = self.conn.cursor.return_value

    @patch("database.pymssql.connect")
    def test_new_secret_is_encrypted_before_insert(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = None
        factor = two_factor_store.get_or_create_factor(SETTINGS, "Player1")
        query, params = self.cursor.execute.call_args.args
        self.assertIn("INSERT INTO [dbo].[BSectorGameCP_TwoFactor]", query)
        self.assertEqual(params[0], "Player1")
        self.assertEqual(params[1], factor["enrollment_id"])
        secret = Fernet(SETTINGS.totp_encryption_key.encode("ascii")).decrypt(params[2].encode("ascii")).decode("ascii")
        self.assertNotEqual(secret, params[2])
        self.assertEqual(len(secret), 32)
        self.conn.commit.assert_called_once()
        self.conn.rollback.assert_not_called()

    @patch("database.pymssql.connect")
    def test_step_update_rejects_reuse_atomically(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = (0,)
        self.assertFalse(two_factor_store.accept_step(SETTINGS, "Player1", "a" * 32, 123))
        query, params = self.cursor.execute.call_args.args
        self.assertIn("[last_step] < %s", query)
        self.assertEqual(params, (123, "Player1", "a" * 32, 123))
        self.conn.commit.assert_called_once()

    @patch("two_factor_admin.get_settings", return_value=SETTINGS)
    @patch("database.pymssql.connect")
    def test_admin_reset_deletes_only_requested_enrollment(self, connect, _settings):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = (1,)
        with patch("sys.argv", ["two_factor_admin.py", "reset", "Player1", "--confirm"]), patch("builtins.print"):
            two_factor_admin.main()
        query, params = self.cursor.execute.call_args.args
        self.assertIn("DELETE FROM [dbo].[BSectorGameCP_TwoFactor]", query)
        self.assertEqual(params, ("Player1",))
        self.conn.commit.assert_called_once()

    @patch("two_factor_admin.get_settings", return_value=SETTINGS)
    @patch("database.pymssql.connect")
    def test_admin_reset_reports_missing_enrollment(self, connect, _settings):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = (0,)
        with patch("sys.argv", ["two_factor_admin.py", "reset", "Player1", "--confirm"]):
            with self.assertRaisesRegex(SystemExit, "No authenticator enrollment found"):
                two_factor_admin.main()
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()


class CharacterDataTests(unittest.TestCase):
    def setUp(self):
        self.conn = MagicMock()
        self.cursor = self.conn.cursor.return_value

    def storage_row(self):
        return {f"{prefix}{i}": value for i in range(100) for prefix, value in (("K", -1), ("D", 0), ("U", 0))}

    def character_row(self):
        row = {
            "serial": 12, "name": "Hero", "level": 50, "race": 0, "class_code": "01", "guild_name": None,
            "total_play_minutes": 125, "gold": 100, "dalant": 200, "hp": 1, "fp": 2, "sp": 3,
            "certain_points": 4.0, "temporary_points": 5.0, "kills": 6.0, "deaths": 7,
        }
        row.update({f"gear_key_{i}": -1 for i in range(8)})
        row.update({f"gear_upgrade_{i}": -1 for i in range(8)})
        row.update({f"accessory_key_{i}": -1 for i in range(6)})
        return row

    def test_storage_decodes_sentinels_signed_keys_and_last_slot(self):
        row = self.storage_row()
        row.update(K0=255, K1=65535, K2=-1, K3=(23 << 16) | (6 << 8), D3=9007199254740993, U3=11)
        row.update(K99=-2147483648, D99=0)
        items = character_data.storage_items(row)
        self.assertEqual([item["slot"] for item in items], [3, 99])
        self.assertEqual((items[0]["item_id"], items[0]["table_code"], items[0]["quantity"], items[0]["upgrade_data"]),
                         (23, 6, "9007199254740993", 11))
        self.assertEqual((items[1]["item_id"], items[1]["table_code"], items[1]["quantity"]), (32768, 0, "1"))

    @patch("database.pymssql.connect")
    def test_detail_queries_are_scoped_to_account_and_keep_missing_storage_distinct(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.side_effect = [{"account_serial": 77}, None, None]
        self.cursor.fetchall.return_value = [self.character_row()]
        result = character_data.my_characters(SETTINGS, "Player1", 12)
        self.assertIsNotNone(result)
        self.assertIsNone(result["inventory"])
        self.assertIsNone(result["bank"])
        queries = self.cursor.execute.call_args_list
        self.assertEqual(queries[0].args[1], ("Player1",))
        self.assertIn("b.[AccountSerial] = %s", queries[1].args[0])
        self.assertEqual(queries[1].args[1], (77, 12))
        self.assertIn("b.[AccountSerial] = %s", queries[2].args[0])
        self.assertEqual(queries[2].args[1], (12, 77))
        self.assertIn("s.[AccountSerial] = %s", queries[3].args[0])
        self.assertEqual(queries[3].args[1], (77,))

    @patch("database.pymssql.connect")
    def test_unowned_character_never_reads_inventory_or_bank(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchone.return_value = {"account_serial": 77}
        self.cursor.fetchall.return_value = []
        self.assertIsNone(character_data.my_characters(SETTINGS, "Player1", 99))
        self.assertEqual(self.cursor.execute.call_count, 2)

    @patch("database.pymssql.connect")
    def test_search_loads_exact_active_character_and_its_account_storage(self, connect):
        connect.return_value = self.conn
        row = self.character_row()
        row["account_serial"] = 77
        self.cursor.fetchall.return_value = [row]
        inventory = self.storage_row()
        bank = self.storage_row()
        inventory.update(K99=(23 << 16) | (250 << 8), D99=2)
        bank.update(K0=(24 << 16) | (250 << 8), D0=3)
        self.cursor.fetchone.side_effect = [inventory, bank]
        result = character_data.search_character(SETTINGS, "Hero")
        self.assertEqual(result["character"]["name"], "Hero")
        self.assertNotIn("account_serial", result["character"])
        self.assertEqual(result["inventory"][0]["slot"], 99)
        self.assertEqual(result["bank"][0]["slot"], 0)
        queries = self.cursor.execute.call_args_list
        self.assertIn("b.[DCK] = 0 AND b.[Name] = %s", queries[0].args[0])
        self.assertEqual(queries[0].args[1], ("Hero",))
        self.assertEqual(queries[1].args[1], (12, 77))
        self.assertEqual(queries[2].args[1], (77,))

    @patch("database.pymssql.connect")
    def test_search_missing_or_duplicate_names_never_read_storage(self, connect):
        connect.return_value = self.conn
        self.cursor.fetchall.return_value = []
        self.assertIsNone(character_data.search_character(SETTINGS, "Missing"))
        self.cursor.fetchall.return_value = [self.character_row(), self.character_row()]
        with self.assertRaises(character_data.DuplicateCharacterName):
            character_data.search_character(SETTINGS, "Hero")
        self.assertEqual(self.cursor.execute.call_count, 2)

    def test_item_lookup_resolves_known_items_and_retains_unknown_types(self):
        item = character_data.make_item(5, 23, 6, "3", 7)
        unknown = character_data.make_item(6, 55, 250, "1", 0)
        self.cursor.fetchall.return_value = [{"item_id": 23, "item_code": "iw001", "item_name": "Test weapon", "required_level": 5, "icon_position": 3,
                                              **{f"attr_{column}": None for column in character_data.ITEM_ATTRIBUTES}}]
        character_data.resolve_items(self.cursor, SETTINGS, [item, unknown])
        query, params = self.cursor.execute.call_args.args
        self.assertIn("[NITRO_ITEMS].[dbo].[tbl_code_weapon]", query)
        self.assertEqual(params, (23,))
        self.assertEqual(item["item_name"], "Test weapon")
        self.assertEqual(item["icon_path"], "/images/items/weapon/item-1-1.png")
        self.assertIsNone(unknown["item_name"])
        self.assertEqual(unknown["table_code"], 250)
        self.assertEqual(self.cursor.execute.call_count, 1)

    @patch("database.pymssql.connect")
    def test_history_metadata_matches_item_codes_and_rejects_ambiguous_results(self, connect):
        connect.return_value = self.conn
        attributes = {f"attr_{column}": None for column in character_data.ITEM_ATTRIBUTES}
        self.cursor.fetchall.return_value = [
            {**attributes, "source_table": "weapon", "item_id": 42, "item_code": "iwpvp29", "item_name": "Weapon", "required_level": 40, "icon_position": 4, "attr_GAMinAF": "12"},
            {**attributes, "source_table": "resource", "item_id": 20, "item_code": "irtal01", "item_name": "Talic", "required_level": 1, "icon_position": 3},
            {**attributes, "source_table": "weapon", "item_id": 1, "item_code": "duplicate", "item_name": "First", "required_level": None, "icon_position": 2},
            {**attributes, "source_table": "upper", "item_id": 2, "item_code": "duplicate", "item_name": "Second", "required_level": None, "icon_position": 2},
        ]
        content = "EQUIP\n\tiwpvp29_@7f[1]\n\tduplicate_@f[2]\nUPGRADE(SUCC): x\n\t- T irtal01\n"
        result = character_data.history_item_metadata(SETTINGS, content)
        self.assertEqual(result["iwpvp29"]["item_name"], "Weapon")
        self.assertEqual(result["iwpvp29"]["item_id"], 42)
        self.assertEqual(result["iwpvp29"]["required_level"], 40)
        self.assertEqual(result["iwpvp29"]["attributes"]["Minimum attack"], "12")
        self.assertEqual(result["irtal01"]["icon_path"], "/images/items/resource/item-1-9.png")
        self.assertNotIn("duplicate", result)
        query, params = self.cursor.execute.call_args.args
        self.assertIn("[NITRO_ITEMS].[dbo].[tbl_code_weapon]", query)
        self.assertIn("iwpvp29", params)
        self.assertNotIn("iwpvp29", query)

    def test_history_metadata_bounds_distinct_codes(self):
        content = "".join(f"\titem{i}_@f[1]\n" for i in range(1001))
        with self.assertRaises(ValueError):
            character_data.history_item_metadata(SETTINGS, content)


class HistoryApiTests(unittest.TestCase):
    def setUp(self):
        self.day = datetime(2026, 11, 21).date()
        self.file = "Item/20261121/1/12_011047.his"
        self.listing = {"serial": 12, "character": "Hero", "date": "2026-11-21", "logs": [{"file": self.file}]}

    @patch("history_api.desktop_request")
    def test_search_uses_requested_character_name(self, desktop):
        desktop.return_value = self.listing
        result = history_api.item_history(SETTINGS, "Hero", self.day)
        self.assertEqual(result["logs"], [{"file": self.file}])
        desktop.assert_called_once_with(SETTINGS, "/history/items", {"character": "Hero", "date": "2026-11-21"})

    @patch("history_api.desktop_request")
    def test_file_must_appear_in_requested_character_listing(self, desktop):
        desktop.side_effect = [self.listing, {"file": self.file, "content": "example"}]
        result = history_api.item_history_file(SETTINGS, "Hero", self.day, self.file)
        self.assertEqual(result["content"], "example")
        desktop.side_effect = None
        desktop.return_value = self.listing
        desktop.reset_mock()
        with self.assertRaises(history_api.HTTPException) as error:
            history_api.item_history_file(SETTINGS, "Hero", self.day, "Item/20261121/1/99_011047.his")
        self.assertEqual(error.exception.status_code, 404)
        self.assertEqual(desktop.call_count, 1)

    @patch("history_api.desktop_request")
    def test_rejects_mismatched_character_or_file_from_desktop(self, desktop):
        for listing in (
            {**self.listing, "character": "Other"},
            {**self.listing, "serial": True},
            {**self.listing, "serial": -1},
            {**self.listing, "logs": [{"file": "Item/20261121/1/99_011047.his"}]},
            {**self.listing, "logs": [{"file": "Item/20261120/1/12_011047.his"}]},
        ):
            desktop.return_value = listing
            with self.assertRaises(history_api.HTTPException) as error:
                history_api.item_history(SETTINGS, "Hero", self.day)
            self.assertEqual(error.exception.status_code, 502)

    @patch("history_api.build_opener")
    def test_desktop_unavailable_returns_service_error(self, opener):
        opener.return_value.open.side_effect = URLError("unavailable")
        with self.assertRaises(history_api.HTTPException) as error:
            history_api.desktop_request(SETTINGS, "/history/items", {"character": "Hero", "date": "2026-11-21"})
        self.assertEqual(error.exception.status_code, 503)

    def test_remote_history_requires_https_and_token(self):
        for values in (
            {"HISTORY_HOST": "history.example.test"},
            {"HISTORY_HOST": "history.example.test", "HISTORY_HTTPS": "true"},
            {"HISTORY_HOST": "127.0.0.1", "HISTORY_TOKEN": "x" * 32},
            {"HISTORY_HOST": "host/path", "HISTORY_HTTPS": "true", "HISTORY_TOKEN": "x" * 32},
            {"HISTORY_HOST": "history.example.test", "HISTORY_HTTPS": "true", "HISTORY_INSECURE_REMOTE": "true", "HISTORY_TOKEN": "x" * 32},
            {"HISTORY_HOST": "history.example.test", "HISTORY_INSECURE_REMOTE": "invalid"},
        ):
            with self.subTest(values=values), patch.dict("os.environ", values, clear=True):
                with self.assertRaises(ValueError):
                    config._history_settings()
        with patch.dict("os.environ", {"HISTORY_HOST": "history.example.test", "HISTORY_HTTPS": "true",
                                       "HISTORY_TOKEN": "x" * 32}, clear=True):
            self.assertEqual(config._history_settings(), ("history.example.test", True, "x" * 32, ""))

    def test_remote_history_http_requires_explicit_opt_in(self):
        values = {"HISTORY_HOST": "history.example.test", "HISTORY_INSECURE_REMOTE": "true"}
        with patch.dict("os.environ", values, clear=True):
            self.assertEqual(config._history_settings(), ("history.example.test", False, "", ""))

    @patch("history_api.build_opener")
    def test_insecure_history_sends_no_authorization(self, opener):
        response = opener.return_value.open.return_value.__enter__.return_value
        response.read.return_value = b'{"logs": []}'
        settings = replace(SETTINGS, history_host="history.example.test")
        history_api.desktop_request(settings, "/history/items", {"character": "Hero", "date": "2026-11-21"})
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://history.example.test:10999/history/items?character=Hero&date=2026-11-21")
        self.assertIsNone(request.get_header("Authorization"))

    @patch("history_api.build_opener")
    def test_remote_history_uses_https_and_token(self, opener):
        response = opener.return_value.open.return_value.__enter__.return_value
        response.read.return_value = b'{"logs": []}'
        settings = replace(SETTINGS, history_host="history.example.test", history_https=True, history_token="x" * 32)
        history_api.desktop_request(settings, "/history/items", {"character": "Hero", "date": "2026-11-21"})
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://history.example.test:10999/history/items?character=Hero&date=2026-11-21")
        self.assertEqual(request.get_header("Authorization"), "Bearer " + "x" * 32)


class AccountAttemptTests(unittest.TestCase):
    def test_limit_is_per_account_and_action_and_expires(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sessions.sqlite3"
            sessions.initialize(path)
            with patch("sessions.time.time", return_value=1000):
                for _ in range(5):
                    self.assertEqual(sessions.account_attempt(path, "Player1", "pin"), 0)
                self.assertEqual(sessions.account_attempt(path, "Player1", "pin"), 900)
                self.assertEqual(sessions.account_attempt(path, "Player1", "password"), 0)
                self.assertEqual(sessions.account_attempt(path, "Player2", "pin"), 0)
            with patch("sessions.time.time", return_value=1900):
                self.assertEqual(sessions.account_attempt(path, "Player1", "pin"), 0)


if __name__ == "__main__":
    unittest.main()
