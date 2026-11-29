"""Tests for the shadow-workspace ACP agent. Run: python3 -B -m unittest integrations.test_air_acp -v"""

from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from shadow import ShadowWorkspace  # noqa: E402

FIXTURE = HERE.parent / "demo" / "fixture" / "config.py"
SECRETS = ("Fjord7", "Moos!", "g7N2kT5qP9sL4mX8")
# Synthetic GitHub-style token, assembled at runtime so secret scanners and push protection do not flag
# this file.
TOKEN = "gh" + "p_" + "R4nd0mT0k3nV4lu3Xy9Zq2Lm8Np5Kd7Hs3Bc"

FAKE_CLAUDE = textwrap.dedent("""\
    import json, os, sys
    from pathlib import Path
    record = Path(os.environ["FAKE_CLAUDE_RECORD"])
    prompt = sys.stdin.read()
    seen = {p.relative_to(Path.cwd()).as_posix(): p.read_text(errors="replace")
            for p in Path.cwd().rglob("*") if p.is_file()}
    with record.open("a") as out:
        out.write(json.dumps({"argv": sys.argv[1:], "cwd": os.getcwd(), "prompt": prompt, "files": seen,
                              "mellum_env": sorted(k for k in os.environ if k.startswith("MELLUM"))}) + "\\n")
    config = Path("config.py")
    text = config.read_text()
    config.write_text(text.replace("retries = 2", "retries = 3"))
    print(json.dumps({"type": "system", "subtype": "init", "session_id": "x"}))
    print(json.dumps({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "toolu_1", "name": "Edit", "input": {"file_path": str(config.resolve())}}]}}))
    print(json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "toolu_1"}]}}))
    print(json.dumps({"type": "assistant", "message": {"content": [
        {"type": "text", "text": "Done. " + text.splitlines()[0]}]}}))
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "Done."}))
""")


def workspace() -> Path:
    root = Path(tempfile.mkdtemp(prefix="airgap-test-ws-"))
    shutil.copy(FIXTURE, root / "config.py")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text(f'[remote]\n  token = "{TOKEN}"\n')
    (root / "logo.png").write_bytes(b"\x89PNG\0\0secret-in-binary")
    return root


class Acp:
    """Drive air_acp.py over stdio like Air does."""

    def __init__(self, *args: str, env: dict | None = None) -> None:
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(HERE / "air_acp.py"), *args], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={**os.environ, **(env or {})},
        )
        self.lines: queue.Queue = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.next_id = 0

    def _read(self) -> None:
        for line in self.process.stdout:
            self.lines.put(json.loads(line))

    def call(self, method: str, **params):
        self.next_id += 1
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                                             "params": params}) + "\n")
        self.process.stdin.flush()
        updates = []
        while True:
            message = self.lines.get(timeout=60)
            if message.get("id") == self.next_id:
                return message, updates
            updates.append(message["params"]["update"])

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(timeout=30)
        self.process.stdout.close()


def text_of(updates) -> str:
    return "".join(u["content"]["text"] for u in updates if u["sessionUpdate"] == "agent_message_chunk")


class ShadowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = workspace()
        self.ws = ShadowWorkspace(self.root)

    def tearDown(self) -> None:
        self.ws.close()
        shutil.rmtree(self.root)

    def shadow_text(self) -> str:
        return "\n".join(p.read_text(errors="replace") for p in self.ws.path.rglob("*") if p.is_file())

    def test_whole_workspace_is_masked_and_non_text_is_left_out(self) -> None:
        stats = self.ws.start()
        text = self.shadow_text()
        for value in SECRETS:
            self.assertNotIn(value, text)
        self.assertIn("c51f9b72e8d604af36b1d2a97f0e83549c2a617b", text)
        self.assertFalse((self.ws.path / ".git").exists())
        self.assertFalse((self.ws.path / "logo.png").exists())
        self.assertEqual((stats.files, stats.skipped), (1, 2))

    def test_agent_edit_is_restored_byte_exact_except_the_edit(self) -> None:
        self.ws.start()
        original = (self.root / "config.py").read_bytes()
        shadow = self.ws.path / "config.py"
        shadow.write_text(shadow.read_text().replace("retries = 2", "retries = 3"))
        (self.ws.path / "extra.py").write_text(shadow.read_text().splitlines()[0] + "\n")
        changes = self.ws.sync_back()
        self.assertEqual([(c.rel, c.status) for c in changes], [("config.py", "applied"), ("extra.py", "applied")])
        self.assertEqual((self.root / "config.py").read_bytes(), original.replace(b"retries = 2", b"retries = 3"))
        self.assertEqual((self.root / "extra.py").read_text(), 'a = "Fjord7"\n')
        self.assertEqual(self.ws.sync_back(), [])

    def test_user_edits_are_remasked_with_the_same_surrogates(self) -> None:
        self.ws.start()
        surrogate = next(s for s, raw in self.ws.mapping.items() if raw == "Fjord7")
        (self.root / "later.py").write_text(f'x = "Fjord7"\napi_token = "{TOKEN}"\n')
        self.assertEqual(self.ws.resync(), ["later.py"])
        later = (self.ws.path / "later.py").read_text()
        self.assertIn(f'x = "{surrogate}"', later)
        self.assertNotIn(TOKEN, later)
        self.assertNotIn("Moos!", self.ws.mask_prompt("Keep Moos! as it is."))

    def test_agent_edit_to_a_file_the_user_changed_meanwhile_is_not_written(self) -> None:
        self.ws.start()
        shadow = self.ws.path / "config.py"
        shadow.write_text(shadow.read_text().replace("retries = 2", "retries = 3"))
        (self.root / "config.py").write_text("retries = 5\n")
        change, = self.ws.sync_back()
        self.assertEqual(change.status, "conflict")
        self.assertEqual((self.root / "config.py").read_text(), "retries = 5\n")
        self.assertEqual(self.ws.resync(), ["config.py"])
        self.assertEqual(shadow.read_text(), "retries = 5\n")

    def test_agent_writes_into_skipped_directories_are_ignored(self) -> None:
        self.ws.start()
        (self.ws.path / ".git").mkdir()
        (self.ws.path / ".git" / "hooks").write_text("evil")
        (self.ws.path / ".claude").mkdir()
        (self.ws.path / ".claude" / "settings.json").write_text("{}")
        self.assertEqual(self.ws.sync_back(), [])
        self.assertFalse((self.root / ".claude").exists())
        self.assertEqual((self.root / ".git" / "config").read_text().count(TOKEN), 1)


class AcpTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = workspace()

    def tearDown(self) -> None:
        shutil.rmtree(self.root)

    def session(self, acp: Acp) -> str:
        reply, _ = acp.call("initialize", protocolVersion=1, clientCapabilities={})
        self.assertEqual(reply["result"]["protocolVersion"], 1)
        reply, _ = acp.call("session/new", cwd=str(self.root), mcpServers=[])
        return reply["result"]["sessionId"]

    def test_mock_turn_masks_workspace_streams_tools_and_applies_restored_diff(self) -> None:
        acp = Acp("--agent", "mock", "--show-request")
        try:
            sid = self.session(acp)
            prompt = [{"type": "text", "text": "Increase retries. The password part is Moos!."}]
            reply, updates = acp.call("session/prompt", sessionId=sid, prompt=prompt)
            self.assertEqual(reply["result"]["stopReason"], "end_turn")
            kinds = [(u["sessionUpdate"], u.get("title", "")) for u in updates]
            self.assertIn(("tool_call", "AirGap: mask workspace"), kinds)
            self.assertIn(("tool_call", "Edit config.py"), kinds)
            diff = next(u for u in updates if u.get("title") == "AirGap: restored config.py")
            content, = diff["content"]
            self.assertEqual(content["type"], "diff")
            self.assertEqual(content["path"], str(self.root / "config.py"))
            self.assertIn("retries = 3", content["newText"])
            self.assertIn("Fjord7", content["newText"])
            self.assertIn("retries = 3", (self.root / "config.py").read_text())
            shown = text_of(updates)
            masked_prompt = shown.split("```text\n", 1)[1].split("\n```", 1)[0]
            self.assertNotIn("Moos!", masked_prompt)
            self.assertIn('a = "Fjord7"', shown)           # reply restored for the user
            self.assertIn(str(self.root), shown)            # shadow path shown as the real path
            proof = next(u for u in updates if "placeholder(s) in the reply" in u.get("title", ""))
            model_saw = proof["content"][0]["content"]["text"]
            self.assertIn('The file starts with `a = "', model_saw)
            self.assertNotIn("Fjord7", model_saw)           # the model's own reply had only placeholders

            (self.root / "config.py").write_text((self.root / "config.py").read_text() + "timeout = 2\n")
            reply, updates = acp.call("session/prompt", sessionId=sid, prompt=[{"type": "text", "text": "Again"}])
            self.assertEqual(reply["result"]["stopReason"], "end_turn")
            self.assertIn("AirGap: re-mask 1 changed file(s)", [u.get("title") for u in updates])
        finally:
            acp.close()

    def test_show_placeholders_keeps_the_values_the_agent_saw(self) -> None:
        acp = Acp("--agent", "mock", "--show-placeholders")
        try:
            sid = self.session(acp)
            _, updates = acp.call("session/prompt", sessionId=sid, prompt=[{"type": "text", "text": "Go"}])
            shown = text_of(updates)
            self.assertIn('The file starts with `a = "', shown)
            self.assertNotIn("Fjord7", shown)
        finally:
            acp.close()

    def test_claude_runs_restricted_in_the_shadow_copy_and_never_sees_a_secret(self) -> None:
        tools = Path(tempfile.mkdtemp(prefix="airgap-test-bin-"))
        try:
            binary = tools / "claude"
            binary.write_text(f"#!{sys.executable}\n" + FAKE_CLAUDE)
            binary.chmod(0o755)
            record = tools / "record.jsonl"
            acp = Acp("--agent", "claude", "--binary", str(binary), "--mellum", "off",
                      env={"FAKE_CLAUDE_RECORD": str(record), "MELLUM_KEY": "synthetic-key", "MELLUM_URL": "http://x"})
            try:
                sid = self.session(acp)
                for text in ("Raise retries; the token is " + TOKEN, "Thanks"):
                    reply, updates = acp.call("session/prompt", sessionId=sid, prompt=[{"type": "text", "text": text}])
                    self.assertEqual(reply["result"]["stopReason"], "end_turn")
            finally:
                acp.close()
            first, second = map(json.loads, record.read_text().splitlines())
            everything = json.dumps([first, second])
            for value in (*SECRETS, TOKEN):
                self.assertNotIn(value, everything)
            self.assertNotEqual(Path(first["cwd"]).resolve(), self.root.resolve())
            self.assertEqual(sorted(first["files"]), ["config.py"])
            for flag in ("--restricted", "--strict-mcp-config", "--print"):
                self.assertIn(flag, first["argv"])
            self.assertEqual(first["argv"][first["argv"].index("--tools") + 1], "Read,Edit,Write,Glob,Grep")
            session = first["argv"][first["argv"].index("--session-id") + 1]
            self.assertEqual(second["argv"][second["argv"].index("--resume") + 1], session)
            self.assertIn("retries = 3", (self.root / "config.py").read_text())
            self.assertIn("Fjord7", (self.root / "config.py").read_text())
            self.assertEqual(first["mellum_env"], [])   # the Mellum key never reaches the coding agent
            self.assertNotIn("synthetic-key", everything)
        finally:
            shutil.rmtree(tools)

    def test_pinned_workspace_wins_over_the_project_air_sends(self) -> None:
        acp = Acp("--agent", "mock", "--workspace", str(self.root))
        try:
            acp.call("initialize", protocolVersion=1, clientCapabilities={})
            reply, _ = acp.call("session/new", cwd=str(HERE.parent), mcpServers=[])
            sid = reply["result"]["sessionId"]
            reply, updates = acp.call("session/prompt", sessionId=sid, prompt=[{"type": "text", "text": "Go"}])
            self.assertEqual(reply["result"]["stopReason"], "end_turn")
            mask = next(u for u in updates if u.get("toolCallId") == "t1-mask" and u["status"] == "completed")
            self.assertIn(f"Workspace: {self.root}", mask["content"][0]["content"]["text"])
            self.assertIn("retries = 3", (self.root / "config.py").read_text())
        finally:
            acp.close()

    def test_cancel_and_unknown_sessions_answer_cleanly(self) -> None:
        acp = Acp("--agent", "mock")
        try:
            self.session(acp)
            reply, _ = acp.call("session/prompt", sessionId="nope", prompt=[{"type": "text", "text": "x"}])
            self.assertEqual(reply["error"]["code"], -32602)
            reply, _ = acp.call("session/load", sessionId="nope")
            self.assertEqual(reply["error"]["code"], -32601)
        finally:
            acp.close()


class MellumKeyTest(unittest.TestCase):
    def setUp(self) -> None:
        import runtime
        self.runtime = runtime
        self.tmp = Path(tempfile.mkdtemp(prefix="airgap-test-env-"))
        self.env_file = self.tmp / ".env"
        self.clean = {k: v for k, v in os.environ.items() if not k.startswith("MELLUM")}

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def test_env_file_is_parsed_and_the_environment_wins(self) -> None:
        from unittest.mock import patch
        self.env_file.write_text("# team key\nexport MELLUM_KEY='abc 123'\nMELLUM_URL=https://m.example # note\nOTHER=1\n")
        with patch.dict(os.environ, self.clean, clear=True):
            self.assertEqual(self.runtime.mellum_settings(self.env_file),
                             {"MELLUM_KEY": "abc 123", "MELLUM_URL": "https://m.example"})
            with patch.dict(os.environ, {"MELLUM_KEY": "from-env"}):
                self.assertEqual(self.runtime.mellum_settings(self.env_file), {"MELLUM_KEY": "from-env"})
            self.assertEqual(self.runtime.mellum_settings(self.tmp / "missing"), {})

    def test_gateway_receives_the_key_only_in_its_own_process_environment(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        self.env_file.write_text("MELLUM_KEY=file-key\n")
        seen = []

        def fake_command(argv, *, cwd, env, timeout, data=None, cancel=None):
            seen.append(env)
            target = Path(argv[argv.index("--out") + 1])
            target.mkdir(parents=True, exist_ok=True)
            Path(argv[argv.index("--map") + 1]).write_text("{}")
            return SimpleNamespace(returncode=0, stderr="")

        with patch.dict(os.environ, {**self.clean, "MELLUM_URL": "http://stale"}, clear=True), \
                patch.object(self.runtime, "ENV_FILE", self.env_file), \
                patch.object(self.runtime, "command", fake_command):
            self.runtime.gateway("sanitize", self.tmp, self.tmp / "out1", self.tmp / "m1.json", mellum=True)
            self.runtime.gateway("sanitize", self.tmp, self.tmp / "out2", self.tmp / "m2.json", mellum=False)
            self.assertNotIn("MELLUM_KEY", os.environ)
        self.assertEqual(seen[0]["MELLUM_KEY"], "file-key")
        self.assertNotIn("MELLUM_KEY", seen[1])
        self.assertNotIn("MELLUM_URL", seen[1])

    def test_auto_mode_follows_the_key(self) -> None:
        from unittest.mock import patch
        import air_acp
        with patch.dict(os.environ, self.clean, clear=True), patch.object(self.runtime, "ENV_FILE", self.tmp / "none"):
            self.assertFalse(air_acp.use_mellum("auto"))
            self.assertTrue(air_acp.use_mellum("on"))
            with patch.dict(os.environ, {"MELLUM_KEY": "k"}):
                self.assertTrue(air_acp.use_mellum("auto"))
                self.assertFalse(air_acp.use_mellum("off"))


class InstallTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="airgap-test-install-"))
        self.config = self.tmp / "jetbrains" / "acp.json"
        self.workspace = self.tmp / "ws"
        self.workspace.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def run_config(self, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MELLUM")}
        return subprocess.run([sys.executable, "-B", str(HERE / "air_config.py"), *args],
                              capture_output=True, text=True, env=env, timeout=60)

    def test_install_merges_keeps_other_agents_and_backs_up(self) -> None:
        self.config.parent.mkdir()
        self.config.write_text(json.dumps({"agent_servers": {"Other": {"command": "x"}}, "keep": 1}))
        result = self.run_config("--install", "--config", str(self.config), "--agent", "mock",
                                 "--workspace", str(self.workspace))
        self.assertEqual(result.returncode, 0, result.stderr)
        written = json.loads(self.config.read_text())
        self.assertEqual(written["keep"], 1)
        self.assertEqual(written["agent_servers"]["Other"], {"command": "x"})
        args = written["agent_servers"]["AirGap (offline rehearsal)"]["args"]
        self.assertIn("--show-request", args)
        self.assertNotIn("--show-placeholders", args)   # default: the user reads real values
        self.assertEqual(args[args.index("--workspace") + 1], str(self.workspace.resolve()))
        self.assertNotIn("--mellum", args)   # auto: follows the key at run time
        self.assertTrue((self.config.parent / "acp.json.airgap-backup").is_file())
        self.assertIn("Next steps", result.stdout)
        self.assertIn("Mellum2 inside AirGap: off for now", result.stdout)

        again = self.run_config("--install", "--config", str(self.config), "--agent", "mock",
                                "--workspace", str(self.workspace), "--show-placeholders")
        self.assertEqual(again.returncode, 0, again.stderr)
        args = json.loads(self.config.read_text())["agent_servers"]["AirGap (offline rehearsal)"]["args"]
        self.assertIn("--show-placeholders", args)

    def test_install_uses_the_open_project_unless_demo_is_asked_for(self) -> None:
        result = self.run_config("--install", "--config", str(self.config), "--agent", "mock")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.config.read_text())["agent_servers"]["AirGap (offline rehearsal)"]["args"]
        self.assertNotIn("--workspace", args)   # the project folder Air has open
        self.assertIn("the project folder Air has open", result.stdout)

        result = self.run_config("--install", "--config", str(self.config), "--agent", "mock", "--demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(self.config.read_text())["agent_servers"]["AirGap (offline rehearsal)"]["args"]
        self.assertEqual(Path(args[args.index("--workspace") + 1]).parts[-2:], ("demo", "live"))

    def test_install_refuses_a_broken_config_and_a_missing_folder(self) -> None:
        self.config.parent.mkdir()
        self.config.write_text("{not json")
        result = self.run_config("--install", "--config", str(self.config), "--agent", "mock",
                                 "--workspace", str(self.workspace))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.config.read_text(), "{not json")
        result = self.run_config("--install", "--config", str(self.tmp / "new.json"), "--agent", "mock",
                                 "--workspace", str(self.tmp / "missing"))
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.tmp / "new.json").exists())

    def test_print_mode_is_unchanged(self) -> None:
        result = self.run_config("--agent", "mock")
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(result.stdout)["agent_servers"]["AirGap (offline rehearsal)"]["args"]
        self.assertNotIn("--show-request", args)
        self.assertNotIn("--workspace", args)


if __name__ == "__main__":
    unittest.main()
