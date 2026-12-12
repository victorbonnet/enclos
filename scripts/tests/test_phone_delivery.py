import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_phone_delivery import notification_keys, observe, PACKAGE

OLD = f"0|{PACKAGE}|1|null|123"
NEW = f"0|{PACKAGE}|2|null|123"


class Delivery(unittest.TestCase):
    def test_exact_package_only(self):
        other = NEW.replace(PACKAGE, PACKAGE + ".other")
        self.assertEqual(notification_keys(OLD + "\n" + other), {OLD})
        with self.assertRaises(ValueError):
            notification_keys("unsupported")

    def test_idle_must_precede_the_event(self):
        read = Mock(side_effect=[OLD, "IDLE", OLD, "ACTIVE", NEW])
        self.assertIs(observe(read, 5, Mock(), lambda: 0), True)
        read = Mock(side_effect=[OLD, "IDLE", NEW])
        self.assertIs(observe(read, 5, Mock(), lambda: 0), False)

    def test_no_new_key_is_inconclusive(self):
        read = Mock(side_effect=[OLD, "IDLE", OLD])
        self.assertIsNone(observe(read, 5, Mock(), Mock(side_effect=[0, 6])))
