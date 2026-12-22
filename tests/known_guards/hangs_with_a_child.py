"""A guard that starts another program and then waits for it far too long."""
import subprocess
import sys

subprocess.run([sys.executable, "-c", "import time; time.sleep(30)"])
