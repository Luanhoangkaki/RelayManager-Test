import time
import traceback
from pathlib import Path

from app.main import monitor_cycle

LOG = Path("/opt/relay-manager/logs/monitor.log")

while True:
    try:
        monitor_cycle()
    except Exception:
        try:
            LOG.parent.mkdir(parents=True, exist_ok=True)
            with LOG.open("a", encoding="utf-8") as f:
                f.write(time.strftime("[%Y-%m-%d %H:%M:%S] "))
                f.write(traceback.format_exc())
                f.write("\n")
        except Exception:
            pass
    time.sleep(10)
