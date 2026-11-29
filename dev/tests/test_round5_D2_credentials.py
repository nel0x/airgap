"""Values masked as credentials that are shortened displays, identifiers, type names, lockfile hashes or page
nonces. All values are invented."""
from __future__ import annotations

from airgap import io as aio
from airgap import pipeline, profile, rules

from test_core_locality import _mask


def _verdicts(rel: str, text: str) -> dict[str, tuple[str, str]]:
    fi = aio.make_fileinfo(rel, text.encode())
    cands = pipeline.gather([fi])
    rules.classify(cands, {fi.rel: fi}, profile.build([fi]))
    return {c.value: (c.tier, (c.features or {}).get("rule") or "") for c in cands}


def test_value_cut_before_an_ellipsis_is_kept():
    text = '{\n  "ResumeToken": "Zm9vYmFyQmF6UXV4ZXhhbXBs...",\n  "Marker": "Qk7mZ2xRp9LwT4vB…"\n}\n'
    assert _mask("docs/api/sample.json", text) == text
    md = "export SERVICE_SECRET_KEY=Qk7m/ZxR[...]p9Lw/T4vB\n"
    assert _mask("docs/setup.md", md) == md


def test_word_before_an_ellipsis_does_not_unmask_the_same_value_elsewhere():
    secret = "Rk7vPq2LmZ9xWc4T"
    text = f'db_password = "{secret}"\n# rotate {secret}... after the release\n'
    out = _mask("config/settings.py", text)
    assert secret not in out


def test_spread_of_a_field_list_is_not_a_password():
    text = "const opts = { attributes: { exclude: ['password', ...Defaults.hidden.fields] } };\n"
    assert _mask("src/models/account.ts", text) == text


def test_windows_sid_and_policy_statement_id_are_kept():
    text = ("Run the tool with /domain:lab.example /sid:S-1-5-21-310987654-220198765-417654321 /id:500\n"
            "Get-Account -Sid 'S-1-5-32-545'\n")
    assert _mask("docs/kerberos.md", text) == text
    pol = '{"Statement": [{"Sid": "Stmt170000000001", "Effect": "Allow", "Action": "s3:GetObject"}]}\n'
    assert _mask("deploy/policy.json", pol) == pol


def test_base_type_of_a_class_is_a_type_name():
    text = ("namespace Demo\n{\n"
            "    public sealed class ReadSessionTokenCmdlet : PSXBaseCmd\n    {\n    }\n"
            "    public class TokenStore extends QzAbstractStore {}\n}\n")
    v = _verdicts("src/ReadSessionToken.cs", text)
    assert v.get("PSXBaseCmd", ("N", ""))[0] == "N"
    assert _mask("src/ReadSessionToken.cs", text) == text


def test_content_hashes_in_a_lockfile_are_kept():
    text = ("PODS:\n  - SessionAuth (1.4.0)\n\nSPEC CHECKSUMS:\n"
            "  SessionAuth: 3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f01\n"
            "  TokenKit: 9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d\n")
    assert _mask("ios/Podfile.lock", text) == text


def test_csrf_token_rendered_into_a_page_is_kept():
    nonce = "Zq8vXkP3mN2rT7wLcY5hB9dF4gJ6sA1eU0oI3uQ7xR8="
    text = (f'<meta content="{nonce}" name="csrf-token" />\n'
            f'<input name="authenticity_token" type="hidden" value="{nonce}" />\n')
    assert _mask("test/fixtures/page.html", text) == text


def test_csrf_secret_in_configuration_is_still_masked():
    value = "Zq8vXkP3mN2rT7wLcY5hB9dF4gJ6sA1e"
    text = f'CSRF_SECRET_KEY = "{value}"\n'
    assert value not in _mask("app/settings.py", text)


def test_hex_under_a_sha_name_is_a_digest():
    hexv = "4b1f0c9e8d7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c"
    text = f'password_sha := "{hexv}"\n'
    assert _mask("internal/auth_test.go", text) == text


def test_positional_password_form_does_not_fire_on_an_example_call():
    text = ("describe 'plugins' do\n"
            "  it 'removes one' do\n"
            "    expect(@client.remove_plugin('example', 'gizmo7')).to be_nil\n"
            "  end\nend\n")
    v = _verdicts("spec/client/plugins_spec.rb", text)
    assert v["gizmo7"][0] != "S"


def test_markdown_link_definition_to_an_anchor_is_kept():
    text = ("See [token lifetime][token-ttl].\n\n"
            "[token-ttl]: settings.md#credentialtokenlifetime\n"
            "[auth-modes]: #credentialauthModes-preview\n")
    assert _mask("docs/reference.md", text) == text


def test_markdown_link_definition_with_a_query_key_is_still_judged():
    key = "Hq7ZtW2mXv9LpR4cKd8sNb3F"
    text = f"[form]: https://forms.example.org/view?access={key}&lang=en\n"
    v = _verdicts("docs/links.md", text)
    assert any(key in val and tier != "N" for val, (tier, _) in v.items())


def test_oracle_instance_name_is_not_a_session_id():
    text = "export ORACLE_SID=QZPRDB1\nDB_SID=QZPRDB1\n"
    assert _mask("docker/setup.sh", text) == text
