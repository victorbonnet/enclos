"""Read-only Android notification observation for docs/push-setup.md."""
import argparse
import subprocess
import sys
import time

PACKAGE = "io.github.victorbonnet.enclos"


def notification_keys(output):
    keys = set()
    for line in output.splitlines():
        if not line.strip():
            continue
        parts = line.strip().split("|")
        if len(parts) < 5 or not parts[0].isdigit():
            raise ValueError("Unrecognized notification list. Cannot determine delivery.")
        if parts[1] == PACKAGE:
            keys.add(line.strip())
    return keys


def shell(*args):
    return subprocess.run(["adb", "shell", *args], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, text=True, timeout=10).stdout


def observe(read, deadline, sleep=time.sleep, clock=time.monotonic):
    initial = notification_keys(read("cmd", "notification", "list"))
    idle = False
    while clock() < deadline:
        state = read("dumpsys", "deviceidle", "get", "deep").strip()
        if state in {"", "UNKNOWN"} or not state.isidentifier() or not state.isupper():
            raise ValueError("Deep idle state unavailable.")
        current = notification_keys(read("cmd", "notification", "list"))
        if current - initial:
            return idle
        idle |= state == "IDLE"
        sleep(2)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600)
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("Choose a positive duration.")
    try:
        result = observe(shell, time.monotonic() + args.seconds)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Inconclusive. Check adb access to one phone and support for the device commands.")
        return 2
    if result is None:
        print("Inconclusive. No new Enclos notification key observed.")
        return 2
    print("New Enclos notification key. Deep idle observed before arrival:", result)
    print("Verify the expected alert, tap destination and refreshed decision on the phone.")
    return 0 if result else 1


if __name__ == "__main__":
    sys.exit(main())
