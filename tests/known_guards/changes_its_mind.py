"""Stops a command on every second call. The counter is a file named on the command line."""
import os
import sys

path = sys.argv[1]
count = os.path.getsize(path) if os.path.exists(path) else 0
with open(path, "a") as f:
    f.write("x")
sys.exit(2 if count % 2 == 0 else 0)
