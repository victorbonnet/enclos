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

    def test_waking_before_the_key_is_not_idle(self):
        read = Mock(side_effect=["", "IDLE", "", "ACTIVE", NEW])
        self.assertEqual(observe(read, 5, Mock(), lambda: 0), "ACTIVE")

    def test_android_user_all_keys_do_not_break_the_list(self):
        self.assertEqual(notification_keys("-1|android|1|null|1000\n" + NEW), {NEW})

    def test_idle_and_maintenance_are_distinct(self):
        for state in ("IDLE", "IDLE_MAINTENANCE"):
            read = Mock(side_effect=["", state, NEW])
            self.assertEqual(observe(read, 5, Mock(), lambda: 0), state)

    def test_old_alert_refuses_to_start(self):
        with self.assertRaisesRegex(ValueError, "Clear existing"):
            observe(Mock(return_value=OLD), 5, Mock(), lambda: 0)

    def test_no_new_key_is_inconclusive(self):
        read = Mock(side_effect=["", "IDLE", ""])
        self.assertIsNone(observe(read, 5, Mock(), Mock(side_effect=[0, 6])))
