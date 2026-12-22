"""Reads the fields of a real Claude Code call, and crashes when one is missing."""
import json
import os
import sys

call = json.load(sys.stdin)
open(call["transcript_path"]).close()
assert call["tool_use_id"] and call["session_id"] and os.path.isdir(os.environ["CLAUDE_PROJECT_DIR"])
sys.exit(2)
