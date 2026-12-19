import base64
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import app as api  # noqa: E402


def load_v2():
    path = Path.home() / "workspace/ff-like-v2/ff_like_v2.py"
    spec = importlib.util.spec_from_file_location("ff_like_v2_ref", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_jwt(exp=1999999999, region="BD"):
    def b64(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj, separators=(",", ":")).encode()
        ).decode().rstrip("=")
    return b64({"alg": "HS256", "typ": "JWT"}) + "." + b64(
        {"exp": exp, "lock_region": region, "account_id": 123456}
    ) + ".sig"


def majorlogin_response(token=None):
    token = token or fake_jwt()
    return b"\x00" * 64 + api.enc_msg({
        1: 123456,
        2: "BD",
        8: token,
        10: "clientbp.ppmainecoonghj.com",
    })


def profile_response(likes=2632):
    inner = api.enc_msg({
        1: 5159752466,
        3: "TestName",
        4: "Hello BD",
        5: "BD",
        6: 57,
        21: likes,
    })
    return api.enc_msg({1: inner})


class FakeResponse:
    def __init__(self, status_code=200, content=b"", json_data=None):
        self.status_code = status_code
        self.content = content
        self._json = json_data
        self.text = content.decode(errors="replace") if content else ""

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


class FakeSession:
    """Routes by URL; values may be a response or a list consumed in order."""

    def __init__(self, routes):
        self.routes = {k: list(v) if isinstance(v, list) else [v]
                       for k, v in routes.items()}
        self.calls = []

    def post(self, url, headers=None, data=None, timeout=None):
        self.calls.append({"url": url, "headers": headers or {}, "data": data})
        for marker, responses in self.routes.items():
            if marker in url:
                if len(responses) > 1:
                    return responses.pop(0)
                return responses[0]
        raise AssertionError(f"unexpected URL {url}")


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(api.time, "sleep", lambda *_: None)
    api._info_cache.clear()
    monkeypatch.delenv("API_KEY", raising=False)


@pytest.fixture
def client():
    api.app.config.update(TESTING=True)
    return api.app.test_client()


# ------------------------- protocol vectors -------------------------

def test_payload_vectors_match_ff_like_v2():
    ref = load_v2()
    assert api.like_payload(5159752466, "BD", "V2") == ref.like_payload(5159752466, "BD")
    assert api.profile_payload(5159752466, "V2") == ref.profile_payload(5159752466)

    ts = "2026-12-19 17:33:18"
    ours = api.majorlogin_fields("8543292972", "OPENID", "TOKEN", "BD", "V2", ts)
    theirs = ref.majorlogin_fields("8543292972", "OPENID", "TOKEN", "BD")
    theirs[3] = ts
    assert ours == theirs
    assert api.enc_msg(ours) == ref.enc_msg(theirs)
    assert api.majorlogin_payload(
        "8543292972", "OPENID", "TOKEN", "BD", "V2", ts
    ) == ref.aes_encrypt(ref.enc_msg(theirs))


def test_ob56_variant_only_changes_known_values():
    ts = "2026-12-19 17:33:18"
    v2 = api.majorlogin_fields("8543292972", "OPENID", "TOKEN", "BD", "V2", ts)
    v1 = api.majorlogin_fields("8543292972", "OPENID", "TOKEN", "BD", "V1", ts)
    changed = {k for k in v2 if v2[k] != v1[k]}
    assert changed == {7, 83}
    assert v1[7] == "1.135.3"
    assert v1[83] == "2019121489"
    plain = api.aes_decrypt(
        api.majorlogin_payload("8543292972", "OPENID", "TOKEN", "BD", "V1", ts),
        "V1",
    )
    assert api.dec_msg(plain)[26][1] == b"BD"


def test_parse_majorlogin_and_profile():
    token = fake_jwt()
    parsed = api.parse_majorlogin(majorlogin_response(token))
    assert parsed["token"] == token
    assert parsed["region"] == "BD"
    assert parsed["exp"] == 1999999999

    encrypted = api.aes_encrypt(api.enc_msg({8: token}), "V1")
    assert api.parse_majorlogin(encrypted)["token"] == token

    profile = api.parse_profile(profile_response())
    assert profile == {
        "uid": 5159752466,
        "nickname": "TestName",
        "region": "BD",
        "level": 57,
        "likes": 2632,
        "bio": "Hello BD",
    }


def test_login_variant_order_v1_first(monkeypatch):
    session = FakeSession({
        "MajorLogin": FakeResponse(200, majorlogin_response()),
    })
    monkeypatch.setattr(api, "fetch_datadome_cookie", lambda s: "cookie123")
    monkeypatch.setattr(api, "gop_grant", lambda s, uid, pwd, cookie=None: {
        "open_id": "OPENID", "access_token": "TOKEN",
    })
    login = api.login_existing(session, "8543292972", "secret", "BD")
    assert login["variant"] == "V1"
    assert session.calls[0]["headers"]["ReleaseVersion"] == "OB56"
    assert session.calls[0]["headers"]["Cookie"] == "datadome=cookie123"



def test_antibot_stops_login():
    session = FakeSession({
        "MajorLogin": FakeResponse(200, b"Protection Bypass"),
    })
    with pytest.raises(api.AntiBotError):
        api.login_with_grant(
            session, "8543292972",
            {"open_id": "OPENID", "access_token": "TOKEN"}, "BD",
        )
    assert len(session.calls) == 1


def test_create_guest_full_flow_with_mocked_session(monkeypatch):
    session = FakeSession({
        "api-sdk.datadome.co": FakeResponse(
            200, json_data={"status": 200, "cookie": "datadome=abc; Path=/"}
        ),
        "guest:register": FakeResponse(
            200, json_data={"code": 0, "data": {"uid": 8543292972}}
        ),
        "100067.connect.garena.com/oauth/guest/token/grant": FakeResponse(
            200, json_data={"open_id": "OPENID", "access_token": "TOKEN"}
        ),
        "MajorRegister": FakeResponse(200, b"\x00" * 64 + api.enc_msg({3: 123456})),
        "ChooseNewbieChoice": FakeResponse(200, b"ok"),
        "MajorLogin": FakeResponse(200, majorlogin_response()),
    })
    guest = api.create_guest_account(session, "BD")
    assert guest["uid"] == "8543292972"
    assert guest["password"].startswith("FF")
    assert guest["region"] == "BD"
    assert guest["variant"] == "V1"
    assert guest["grant"] == "legacy"
    urls = [call["url"] for call in session.calls]
    markers = [
        "api-sdk.datadome.co", "guest:register",
        "100067.connect.garena.com/oauth/guest/token/grant",
        "MajorRegister", "ChooseNewbieChoice", "MajorLogin",
    ]
    assert len(urls) == len(markers)
    for url, marker in zip(urls, markers):
        assert marker in url
    # MajorRegister nickname follows auto_gen.py (superscript digits + MasteR)
    reg_fields = api.dec_msg(api.aes_decrypt(session.calls[3]["data"], "V2"))
    assert reg_fields[1][1].decode().endswith("MasteR")
    # ChooseNewbieChoice payload is exactly {1: account_id, 2: 1, 3: 3}
    newbie_fields = api.dec_msg(api.aes_decrypt(session.calls[4]["data"], "V2"))
    assert newbie_fields[1][1] == 123456
    assert newbie_fields[2][1] == 1
    assert newbie_fields[3][1] == 3
    assert session.calls[4]["headers"]["ReleaseVersion"] == "OB55"



def test_root_and_validation(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.get_json()["status"] == "online"
    assert client.get("/info?uid=abc").status_code == 400
    assert client.get("/like?target_uid=abc").status_code == 400


def test_info_endpoint_with_mocked_session(client, monkeypatch):
    monkeypatch.setattr(api, "get_info_token", lambda s, region: {
        "token": fake_jwt(), "exp": 1999999999, "region": "BD",
        "variant": "V2", "cached_until": 9999999999,
    })
    session = FakeSession({
        "GetPlayerPersonalShow": FakeResponse(200, profile_response()),
    })
    monkeypatch.setattr(api, "get_session", lambda: session)
    response = client.get("/info?uid=5159752466&region=BD")
    assert response.status_code == 200
    profile = response.get_json()["profile"]
    assert profile["nickname"] == "TestName"
    assert profile["likes"] == 2632


def test_gen_endpoint_and_api_key_gate(client, monkeypatch):
    monkeypatch.setenv("API_KEY", "test-key")
    assert client.get("/gen?count=1").status_code == 401

    monkeypatch.setattr(api, "create_guest_account", lambda s, region: {
        "uid": "8543292972", "password": "FFTEST", "region": "BD",
        "jwt_token": fake_jwt(), "exp": 1999999999, "variant": "V2",
    })
    response = client.get(
        "/gen?count=1&region=BD", headers={"X-API-Key": "test-key"}
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["created"] == 1
    assert data["accounts"][0]["uid"] == "8543292972"


def test_like_endpoint_honest_empty_200(client, monkeypatch):
    guests = iter([
        {"uid": "1111111111", "password": "FF1", "region": "BD",
         "jwt_token": fake_jwt(), "exp": 1999999999, "variant": "V2"},
    ])
    monkeypatch.setattr(api, "create_guest_account", lambda s, region: next(guests))
    session = FakeSession({
        "GetPlayerPersonalShow": [
            FakeResponse(200, profile_response(2632)),
            FakeResponse(200, profile_response(2632)),
            FakeResponse(200, profile_response(2632)),
            FakeResponse(200, profile_response(2632)),
        ],
        "LikeProfile": FakeResponse(200, b""),
    })
    monkeypatch.setattr(api, "get_session", lambda: session)
    response = client.get("/like?target_uid=5159752466&count=1&region=BD")
    assert response.status_code == 200
    data = response.get_json()
    assert data["before"] == 2632
    assert data["after"] == 2632
    assert data["added"] == 0
    assert data["attempts"][0]["len"] == 0
    assert "count হয়নি" in data["attempts"][0]["note"]


def test_jwt_post_endpoint(client, monkeypatch):
    monkeypatch.setattr(api, "login_existing", lambda s, uid, pwd, region: {
        "token": fake_jwt(), "exp": 1999999999, "region": "BD", "variant": "V2",
    })
    response = client.post("/jwt", json={
        "uid": "8543292972", "pass": "secret", "region": "BD",
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data["jwt_token"] == fake_jwt()
    assert data["exp"] == 1999999999


def test_antibot_error_json(client, monkeypatch):
    def blocked(session, region):
        raise api.AntiBotError(
            "Garena anti-bot protection এই সার্ভারের IP থেকে request আটকেছে"
        )
    monkeypatch.setattr(api, "create_guest_account", blocked)
    response = client.get("/gen?count=1&region=BD")
    assert response.status_code == 503
    assert "anti-bot" in response.get_json()["error"]


# ------------------------- fix round: V3 / diagnostics -------------------------

def test_header_exactness_vs_references(monkeypatch):
    ref = load_v2()
    assert api.login_headers("V2") == ref.login_headers()
    monkeypatch.setattr(api.time, "time", lambda: 1797680793)
    expected_ob56 = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "X-GA-SV": "1797680793",
        "X-Forwarded-For": "103.109.214.211",
        "X-Real-IP": "103.109.214.211",
        "ReleaseVersion": "OB56",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Host": "loginbp.ppmainecoonghj.com",
        "PlAy_VeR": "1.135.3",
        "Ob_VeR": "OB56",
    }
    assert api.login_headers("V1") == expected_ob56
    assert api.login_headers("V3") == expected_ob56
    assert list(api.login_headers("V3")) == list(expected_ob56)


def test_v3_minimal_payload_fields():
    fields = api.majorlogin_fields("8543292972", "OPENID", "TOKEN", "BD", "V3")
    assert fields == {
        7: "1.135.3", 22: "OPENID", 23: "4", 29: "TOKEN",
        57: "7428b253defc164018c604a1ebbfebdf", 83: "2019121489",
        93: "android", 99: "4",
    }
    plain = api.aes_decrypt(
        api.majorlogin_payload("8543292972", "OPENID", "TOKEN", "BD", "V3"), "V3")
    assert api.dec_msg(plain)[22][1] == b"OPENID"


def test_503_retry_then_success_same_variant(monkeypatch):
    sleeps = []
    monkeypatch.setattr(api.time, "sleep", lambda seconds: sleeps.append(seconds))
    session = FakeSession({
        "MajorLogin": [
            FakeResponse(503, b"<html>503 Service Unavailable</html>"),
            FakeResponse(200, majorlogin_response()),
        ],
    })
    login = api.login_with_grant(
        session, "8543292972",
        {"open_id": "OPENID", "access_token": "TOKEN"}, "BD",
    )
    assert login["variant"] == "V1"
    assert len(session.calls) == 2
    assert api.RETRY_503_DELAY_SECONDS in sleeps



def test_503_twice_moves_to_next_variant():
    session = FakeSession({
        "MajorLogin": [
            FakeResponse(503, b"lb down"),
            FakeResponse(503, b"lb down again"),
            FakeResponse(200, majorlogin_response()),
        ],
    })
    login = api.login_with_grant(
        session, "8543292972",
        {"open_id": "OPENID", "access_token": "TOKEN"}, "BD",
    )
    assert login["variant"] == "V2"
    assert len(session.calls) == 3



def test_404_body_preview_in_error():
    body = b'{"error":"route not found for MajorLogin"}' + b"x" * 109
    assert len(body) == 151
    session = FakeSession({
        "MajorLogin": [
            FakeResponse(503, b"lb down"),
            FakeResponse(503, b"lb down"),
            FakeResponse(404, body),
        ],
        "oauth/guest/token/grant": FakeResponse(
            404, b'{"error":"grant route missing"}'),
    })
    with pytest.raises(api.ProtocolError) as excinfo:
        api._login_all_variants(
            session, "8543292972", "secret", "BD", None,
            gop_grant_data={"open_id": "OPENID", "access_token": "TOKEN"},
        )
    message = str(excinfo.value)
    assert "MajorLogin HTTP 404" in message
    assert "151 bytes" in message
    assert "variant V1" in message
    assert "grant GOP v2" in message
    assert "route not found for MajorLogin" in message
    assert "form grant HTTP 404" in message
    assert "variant V3" in message
    assert "grant form" in message
    assert "grant route missing" in message
    assert "secret" not in message
    assert "TOKEN" not in message


def test_cross_matrix_v1_form_after_gop_variants_fail(monkeypatch):
    monkeypatch.setattr(api, "fetch_datadome_cookie", lambda s: None)
    session = FakeSession({
        "guest/token:grant": FakeResponse(
            200, json_data={"code": 0, "data": {
                "open_id": "OID1", "access_token": "AT1",
            }}),
        "ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant": FakeResponse(
            200, json_data={"open_id": "OID3", "access_token": "AT3"}),
        "MajorLogin": [
            FakeResponse(404, b"not here"),         # V1(gop)
            FakeResponse(200, majorlogin_response()),  # V1(form)
        ],
    })
    login = api.login_existing(session, "8543292972", "secret", "BD")
    assert login["variant"] == "V1"
    assert login["grant"] == "form"
    urls = [call["url"] for call in session.calls]
    assert urls[0].endswith("/api/v2/oauth/guest/token:grant")
    assert urls[1].endswith("/MajorLogin")   # V1(gop)
    assert urls[2] == "https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant"
    assert urls[3].endswith("/MajorLogin")   # V1(form)
    form_call = session.calls[2]
    assert form_call["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert form_call["headers"]["X-Forwarded-For"] == "103.109.214.211"
    assert form_call["data"].startswith(
        "uid=8543292972&password=secret&response_type=token&client_type=2")
    assert form_call["data"].endswith("&client_id=100067")
    v1_form_login = session.calls[3]
    assert v1_form_login["headers"]["Ob_VeR"] == "OB56"
    assert v1_form_login["headers"]["Host"] == "loginbp.ppmainecoonghj.com"
    plain = api.aes_decrypt(v1_form_login["data"], "V1")
    fields = api.dec_msg(plain)
    assert fields[22][1] == b"OID3"
    assert fields[29][1] == b"AT3"



def test_cross_matrix_reaches_v2_gop_last(monkeypatch):
    monkeypatch.setattr(api, "fetch_datadome_cookie", lambda s: None)
    session = FakeSession({
        "guest/token:grant": FakeResponse(
            200, json_data={"code": 0, "data": {
                "open_id": "OID1", "access_token": "AT1",
            }}),
        "ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant": FakeResponse(
            200, json_data={"open_id": "OID3", "access_token": "AT3"}),
        "MajorLogin": [
            FakeResponse(404, b"no"),        # V1(gop)
            FakeResponse(404, b"no"),        # V1(form)
            FakeResponse(404, b"no"),        # V3(form)
            FakeResponse(404, b"no"),        # V3(gop)
            FakeResponse(503, b"lb down"),   # V2(gop)
            FakeResponse(200, majorlogin_response()),  # V2 retry
        ],
    })
    login = api.login_existing(session, "8543292972", "secret", "BD")
    assert login["variant"] == "V2"
    assert login["grant"] == "GOP v2"
    login_calls = [c for c in session.calls if c["url"].endswith("/MajorLogin")]
    assert len(login_calls) == 6
    assert login_calls[-1]["headers"]["ReleaseVersion"] == "OB55"



def test_grant_without_token_error_has_diag_and_masked_preview():
    session = FakeSession({
        "guest/token:grant": FakeResponse(
            200,
            content=b'{"code":0,"data":{"open_id":"OID9"}}',
            json_data={"code": 0, "data": {"open_id": "OID9"}},
        ),
    })
    with pytest.raises(api.ProtocolError) as excinfo:
        api.gop_grant(session, "8543292972", "secret", None)
    message = str(excinfo.value)
    assert "open_id/access_token missing" in message
    assert "GOP grant HTTP 200" in message
    assert "has_token=no" in message
    assert "has_open_id=yes" in message
    assert "secret" not in message


def test_body_preview_extracts_printable_strings_and_masks():
    body = (
        b"\x0f\x3d\x6b\x3c\x43\xfa\x1c\x2d\x78\x68\xc8\xca\x64\x49\x8f\x0b\x2f"
        b'{"type":"access_found","access_code":"access_token",'
        b'"access_token":"LEAKEDTOKEN123","password":"hunter2"}'
        + b"\x00\x01\x02" * 10
    )
    preview = api.body_preview(body, secrets=("LEAKEDTOKEN123",))
    assert "access_found" in preview
    assert "access_code" in preview
    assert "strings:" in preview
    assert "hex:" in preview
    assert "LEAKEDTOKEN123" not in preview
    assert "hunter2" not in preview


def test_error_chain_includes_grant_diag_lines(monkeypatch):
    monkeypatch.setattr(api, "fetch_datadome_cookie", lambda s: None)
    access_body = (
        b"\x0f\x3d\x6b\x3c" * 8
        + b'{"type":"access_found","access_code":"access_token"}'
        + b"\x00" * 60
    )
    session = FakeSession({
        "guest/token:grant": FakeResponse(
            200, content=b'{"code":0,"data":{"open_id":"OID1","access_token":"AT1"}}',
            json_data={"code": 0, "data": {"open_id": "OID1", "access_token": "AT1"}}),
        "oauth/guest/token/grant": FakeResponse(
            200, content=b'{"open_id":"OID3","access_token":"AT3"}',
            json_data={"open_id": "OID3", "access_token": "AT3"}),
        "MajorRegister": FakeResponse(200, b"\x00" * 64 + api.enc_msg({3: 777})),
        "MajorLogin": [
            FakeResponse(503, b"lb down"),
            FakeResponse(503, b"lb down"),
            FakeResponse(404, access_body),
            FakeResponse(404, access_body),
            FakeResponse(404, access_body),
            FakeResponse(404, access_body),
        ],
    })
    with pytest.raises(api.ProtocolError) as excinfo:
        api.login_existing(session, "8543292972", "secret", "BD")
    message = str(excinfo.value)
    assert "GOP grant HTTP 200" in message
    assert "form grant HTTP 200" in message
    assert "has_token=yes" in message
    assert "access_found" in message
    assert "variant V3" in message
    assert "grant GOP v2" in message
    assert "secret" not in message
    assert "AT1" not in message
    assert "AT3" not in message


# ------------------------- fix round 3: fresh sequence -------------------------

ACCOUNT_NOT_FOUND_BODY = (
    b"\x0f\x3d\x6b\x3c" * 8
    + b'{"type":"account_not_found","msg":"account not found","server_time":1797681700}'
    + b"\x00" * 40
)


def test_existing_account_not_found_registers_then_retries(monkeypatch):
    monkeypatch.setattr(api, "fetch_datadome_cookie", lambda s: None)
    session = FakeSession({
        "guest/token:grant": FakeResponse(
            200, json_data={"code": 0, "data": {
                "open_id": "OID1", "access_token": "AT1",
            }}),
        "100067.connect.garena.com/oauth/guest/token/grant": FakeResponse(
            200, json_data={"open_id": "OIDL", "access_token": "ATL"}),
        "MajorRegister": FakeResponse(200, b"\x00" * 64 + api.enc_msg({3: 777})),
        "ChooseNewbieChoice": FakeResponse(200, b"ok"),
        "MajorLogin": [
            FakeResponse(404, ACCOUNT_NOT_FOUND_BODY),  # V1(gop) before register
            FakeResponse(200, majorlogin_response()),    # V1(gop) retry
        ],
    })
    login = api.login_existing(session, "8543292972", "secret", "BD")
    assert login["variant"] == "V1"
    urls = [call["url"] for call in session.calls]
    assert urls[0].endswith("/api/v2/oauth/guest/token:grant")
    assert urls[1].endswith("/MajorLogin")
    assert "100067.connect.garena.com/oauth/guest/token/grant" in urls[2]
    assert urls[3].endswith("/MajorRegister")
    assert urls[4].endswith("/ChooseNewbieChoice")
    assert urls[5].endswith("/MajorLogin")
    newbie_fields = api.dec_msg(api.aes_decrypt(session.calls[4]["data"], "V2"))
    assert newbie_fields[1][1] == 777
    assert newbie_fields[3][1] == 3


def test_fresh_flow_error_chain_has_register_and_newbie_diags():
    session = FakeSession({
        "api-sdk.datadome.co": FakeResponse(
            200, json_data={"status": 200, "cookie": "datadome=abc; Path=/"}
        ),
        "guest:register": FakeResponse(
            200, json_data={"code": 0, "data": {"uid": 8543292972}}
        ),
        "100067.connect.garena.com/oauth/guest/token/grant": FakeResponse(
            200, json_data={"open_id": "OIDL", "access_token": "ATL"}),
        "guest/token:grant": FakeResponse(
            200, json_data={"code": 0, "data": {
                "open_id": "OID1", "access_token": "AT1",
            }}),
        "ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant": FakeResponse(
            200, json_data={"open_id": "OID3", "access_token": "AT3"}),
        "MajorRegister": FakeResponse(200, b"\x00" * 64 + api.enc_msg({3: 123456})),
        "ChooseNewbieChoice": FakeResponse(200, b"newbie-ok"),
        "MajorLogin": FakeResponse(404, ACCOUNT_NOT_FOUND_BODY),
    })
    with pytest.raises(api.ProtocolError) as excinfo:
        api.create_guest_account(session, "BD")
    message = str(excinfo.value)
    assert "Guest register HTTP 200" in message
    assert "legacy grant HTTP 200" in message
    assert "has_token=yes" in message
    assert "MajorRegister HTTP 200" in message
    assert "has_account_id=yes" in message
    assert "ChooseNewbieChoice HTTP 200" in message
    assert "account_not_found" in message
    assert "variant V1" in message
    assert "grant legacy" in message
    for secret in ("ATL", "AT1", "AT3", "OIDL", "OID1", "OID3"):
        assert secret not in message
    urls = [call["url"] for call in session.calls]
    assert urls[1].endswith("guest:register")
    assert "100067.connect.garena.com/oauth/guest/token/grant" in urls[2]
    assert urls[3].endswith("/MajorRegister")
    assert urls[4].endswith("/ChooseNewbieChoice")
    assert urls[5].endswith("/MajorLogin")
