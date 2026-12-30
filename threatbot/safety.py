"""Safety checks shared by every part of this bot."""
import getpass
import os
import subprocess
import urllib.request
from pathlib import Path

STOP = Path("PAUSED")  # while this file exists, the bot refuses to work


def paused():
    return STOP.exists()


def private(path):
    """Lets only the current user open a file that holds keys."""
    try:
        if os.name == "nt":
            subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"], capture_output=True, check=True)
            try:
                with open(path, "rb"):
                    pass
            except OSError:  # never lock the owner out
                subprocess.run(["icacls", str(path), "/reset"], capture_output=True)
                return False
        else:
            os.chmod(path, 0o600)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry our keys to wherever it points."""
    def redirect_request(self, *args):
        return None


direct = urllib.request.build_opener(NoRedirect)
CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; "
       "script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">")
