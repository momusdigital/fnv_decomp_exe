"""Tests for the first-run GPU gate hint, using synthetic smoke results."""
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import custom_exe
import quiet_exit
import run


class QuietExitNoteTests(unittest.TestCase):
    def result(self, **over):
        result = dict(launched=True, exit_code_hex='0x00000000', windows=[], exceptions=[],
                      timed_out=False, stopped_for_RAM=False)
        result.update(over)
        return result

    def test_note_for_first_run_gate(self):
        note = quiet_exit.quiet_exit_note(self.result(), 15)
        self.assertIsNotNone(note)
        assert note is not None
        self.assertIn('GPU', note)
        self.assertIn('FalloutNV_src.exe', note)
        self.assertIn('full path', note)
        self.assertIn('GpuPreference=2;', note)
        self.assertIn('sD3DDevice', note)

    def test_message_does_not_name_the_original_executable(self):
        note = quiet_exit.quiet_exit_note(self.result(), 15)
        self.assertIsNotNone(note)
        assert note is not None
        self.assertNotIn('add FalloutNV.exe', note)

    def test_no_note_when_process_seconds_is_missing(self):
        self.assertIsNone(quiet_exit.quiet_exit_note(self.result(), None))

    def test_no_note_when_a_window_appeared(self):
        self.assertIsNone(quiet_exit.quiet_exit_note(self.result(windows=['0x1']), 15))

    def test_no_note_when_an_exception_was_recorded(self):
        self.assertIsNone(quiet_exit.quiet_exit_note(self.result(exceptions=[{'code': '0xc0000005'}]), 15))

    def test_no_note_when_it_timed_out(self):
        self.assertIsNone(quiet_exit.quiet_exit_note(self.result(timed_out=True), 15))

    def test_no_note_when_it_was_slow(self):
        self.assertIsNone(quiet_exit.quiet_exit_note(self.result(), quiet_exit.QUIET_EXIT_SECONDS))

    def test_no_note_when_it_did_not_launch(self):
        self.assertIsNone(quiet_exit.quiet_exit_note(self.result(launched=False), 15))


class RunHintIntegrationTests(unittest.TestCase):
    def quiet(self):
        return dict(launched=True, exit_code_hex='0x00000000', windows=[], exceptions=[],
                    timed_out=False, stopped_for_RAM=False, process_seconds=15)

    def _run_quiet(self, quiet, monotonic=None):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            game = root / 'game'
            game.mkdir()
            (game / 'FalloutNV.exe').write_bytes(b'game')
            (game / 'Data').mkdir()
            documents = root / 'Documents' / 'My Games' / 'FalloutNV'
            (documents / 'Saves').mkdir(parents=True)
            (documents / 'Fallout.ini').write_text('[General]\nSLocalSavePath=Saves\\\n')
            local = root / 'local'
            local.mkdir()
            (local / 'static_checks.json').write_text('{"passed": true}')
            (local / 'FalloutNV_src.exe').write_bytes(b'build')
            (local / 'build_result.json').write_text(json.dumps(dict(
                passed=True, source_digest='digest',
                exe_sha256=hashlib.sha256(b'build').hexdigest())))
            patches = [
                patch.object(run, 'LOCAL', local),
                patch.object(run, 'documents_folder', return_value=root / 'Documents'),
                patch.object(run, 'guarded_launch', return_value=quiet),
                patch('custom_exe.source_digest', return_value='digest'),
            ]
            if monotonic is not None:
                patches.append(patch.object(run.time, 'monotonic', side_effect=monotonic))
            with contextlib.ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                out = io.StringIO()
                with redirect_stdout(out):
                    result = run.run(game, timeout=5)
            return result, out.getvalue()

    def test_run_prints_note_for_quiet_exit(self):
        result, out = self._run_quiet(self.quiet())
        self.assertTrue(result['launched'])
        self.assertIn('GPU', out)

    def test_run_uses_process_time_not_launcher_time(self):
        # A slow pre-launch reserve (65 s total) must not suppress the note for a 15 s game.
        result, out = self._run_quiet(self.quiet(), monotonic=[0.0, 65.0])
        self.assertTrue(result['launched'])
        self.assertIn('GPU', out)


if __name__ == '__main__':
    unittest.main()