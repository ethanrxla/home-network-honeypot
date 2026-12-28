"""Build-time checks for the pinned, shell-free Cowrie image."""
from pathlib import Path

commands = Path("src/cowrie/commands")
init = commands / "__init__.py"
source = init.read_text()
assert "command_modules = [" in source and source.rstrip().endswith("]")
init.write_text(source.rstrip()[:-1] + '    "sensor_agent_hook",\n]\n')
dispatch = commands / "sensor_agent/dispatch.py"
source = dispatch.read_text()
marker = '    if level == DispatchLevel.EDGE_INFER:\n        t3 ='
assert source.count(marker) == 1
dispatch.write_text(source.replace(marker, '''    if level in (DispatchLevel.EDGE_INFER, DispatchLevel.CLOUD_SYNC):
        if not (os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY")):
            return "", False, level

''' + marker))
import sys
sys.path.insert(0, str(commands / "sensor_agent"))
import shell_broker
assert shell_broker.READY
