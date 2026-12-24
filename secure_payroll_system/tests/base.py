"""Base classes for tests that need a running laboratory server."""
from __future__ import annotations

import unittest

from tests.helpers import LabEnvironment, ServerError


class LabTestCase(unittest.TestCase):
    """One laboratory (database, keys, server) shared by a test class."""

    lab_options: dict = {}
    lab: LabEnvironment

    @classmethod
    def _options(cls) -> dict:
        # All test clients share 127.0.0.1, so the per-IP rate limit is raised
        # here; IpRateLimitTests lowers it again to test that mechanism.
        return {"ip_max_failed_attempts": 1000, **cls.lab_options}

    @classmethod
    def setUpClass(cls) -> None:
        cls.lab = LabEnvironment(**cls._options())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.lab.stop()

    def assertRefused(self, expected_code: str, function, *args, **kwargs) -> ServerError:
        """The server must refuse the request with exactly ``expected_code``."""
        with self.assertRaises(ServerError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, expected_code, caught.exception.message)
        return caught.exception


class FreshLabTestCase(LabTestCase):
    """A brand-new laboratory for every test (used where tests lock accounts
    or tamper with the database)."""

    @classmethod
    def setUpClass(cls) -> None:
        pass

    @classmethod
    def tearDownClass(cls) -> None:
        pass

    def setUp(self) -> None:
        self.lab = LabEnvironment(**self._options())

    def tearDown(self) -> None:
        self.lab.stop()
