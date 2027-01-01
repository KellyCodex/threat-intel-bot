"""The timer and health check used by the container."""
import datetime as dt
import os
import tempfile
import time
import unittest
from unittest import mock

from threatbot import cli, serve

MONDAY = dt.datetime(2027, 1, 4, 7, 30)


class Serve(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)

    def test_due_once_each_weekday(self):
        self.assertTrue(serve.due(MONDAY, "07:30", "2027-01-01"))
        self.assertFalse(serve.due(MONDAY, "07:30", "2027-01-04"), "already posted")
        self.assertFalse(serve.due(MONDAY.replace(minute=29), "07:30", "2027-01-01"), "too early")
        self.assertFalse(serve.due(MONDAY - dt.timedelta(days=1), "07:30", "2027-01-01"), "Sunday")

    def test_it_catches_up_after_being_off(self):
        self.assertTrue(serve.due(MONDAY.replace(hour=11), "07:30", "2027-01-01"))

    def test_health(self):
        self.assertFalse(serve.health()[0], "never started")
        serve.save({"beat": time.time(), "last": "2027-01-04", "failed": False})
        self.assertTrue(serve.health()[0])
        self.assertFalse(serve.health(time.time() + 600)[0], "stuck")
        serve.save({"beat": time.time(), "last": "2027-01-04", "failed": True})
        self.assertFalse(serve.health()[0], "a failed alert isn't healthy")

    def run_once(self, returncode, state=None):
        """Runs one trip around the loop and returns the commands it started."""
        if state:
            serve.save(state)
        child = mock.Mock(returncode=returncode)
        child.poll.return_value = returncode
        clock = mock.Mock(wraps=dt.datetime)
        clock.now.return_value = MONDAY
        with mock.patch.object(serve, "start", return_value=child) as start, mock.patch.object(serve.dt, "datetime", clock), \
                mock.patch.object(serve.time, "sleep", side_effect=KeyboardInterrupt), mock.patch("builtins.print"):
            with self.assertRaises(KeyboardInterrupt):
                serve.serve("07:30", True, False)
        return [c.args[0] for c in start.call_args_list]

    def test_it_posts_and_remembers(self):
        self.assertEqual(self.run_once(0, {"last": "2027-01-01"}), [["run", "--slack", "--demo"]])
        self.assertEqual(serve.read()["last"], "2027-01-04")
        self.assertEqual(self.run_once(0), [], "a restart doesn't post twice")

    def test_a_failed_alert_shows_in_health(self):
        self.run_once(1, {"last": "2027-01-01"})
        self.assertIn("failed", serve.health()[1])

    def test_a_first_start_waits_for_the_next_morning(self):
        self.assertEqual(self.run_once(0), [])

    def test_it_needs_slack_and_a_real_time(self):
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaises(SystemExit) as stop:
            cli.main(["serve"])
        self.assertIn("Slack isn't set up", str(stop.exception))
        with self.assertRaises(SystemExit):
            serve.serve("7am", False, False)


if __name__ == "__main__":
    unittest.main()
