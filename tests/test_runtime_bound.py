import contextlib
import io
import signal
import unittest
from unittest.mock import patch
import check_domain_dns as plugin

class RuntimeTests(unittest.TestCase):
    def test_deadline_returns_unknown_and_restores_handler(self):
        previous = signal.getsignal(signal.SIGALRM)
        def expired(argv):
            signal.raise_signal(signal.SIGALRM)
        with patch.object(plugin, 'run_check', side_effect=expired), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(plugin.main([]), 3)
        self.assertIn('deadline exceeded', out.getvalue())
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)
