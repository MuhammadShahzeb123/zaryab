"""Importing this package registers every available solver backend.

Add a new backend by creating a module here with an @register("name") ChallengeSolver
subclass and importing it below. Select the active one in config/settings.json.
"""
from . import camoufox_solver        # noqa: F401  own solve, browser (full page + in-browser harvest)
from . import btrimmed_solver        # noqa: F401  B_TRIMMED: browser-mint jar + HTTP login (PRIMARY)
from . import thirdparty_solver      # noqa: F401  3rd-party Akamai solver + HTTP login (FALLBACK)
from . import request_based_solver   # noqa: F401  fully request-based own solve (FUTURE)
from . import mock_solver            # noqa: F401  local network-free stand-in (tests + pipeline validation)
