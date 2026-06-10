import os
import time
import logging
import threading
from os import environ, path
from dotenv import load_dotenv
from msal import PublicClientApplication

from microsoft_agents.copilotstudio.client import ConnectionSettings, CopilotClient

from msal_cache_plugin import get_msal_token_cache
from config import McsConnectionSettings
from copilot_service import CopilotService

load_dotenv(path.join(path.dirname(__file__), ".env"))

logger = logging.getLogger(__name__)

mcs_connection_settings = McsConnectionSettings()

_service_lock = threading.RLock()
_service_cache = {}


def _env_flag(name: str, default: str = "false") -> bool:
    return environ.get(name, default).lower() in ("1", "true", "yes")


def _get_cache_path() -> str:
    """
    Azure App Service recommended value:
    TOKEN_CACHE_PATH=/home/chatbot/bin

    This function creates:
    /home/chatbot/bin/token_cache.bin
    """
    cache_dir = environ.get("TOKEN_CACHE_PATH") or path.join(path.dirname(__file__), "bin")
    os.makedirs(cache_dir, exist_ok=True)
    return path.join(cache_dir, "token_cache.bin")


def _get_client_ttl_seconds() -> int:
    """
    Recreate the Copilot client periodically so a fresh access token is acquired
    silently from MSAL cache before the old token becomes a problem.
    """
    minutes = int(environ.get("CLIENT_TTL_MINUTES", "45"))
    return minutes * 60


def acquire_token(
    mcs_settings: McsConnectionSettings,
    cache_path: str,
    allow_interactive_login: bool = False,
) -> str:
    cache = get_msal_token_cache(cache_path)

    app = PublicClientApplication(
        mcs_settings.app_client_id,
        authority=f"https://login.microsoftonline.com/{mcs_settings.tenant_id}",
        token_cache=cache,
    )

    token_scopes = ["https://api.powerplatform.com/.default"]

    accounts = app.get_accounts()

    if accounts:
        logger.info("[Auth] Cached account found. Trying silent acquisition...")

        for account in accounts:
            result = app.acquire_token_silent(
                scopes=token_scopes,
                account=account,
            )

            if result and "access_token" in result:
                logger.info("[Auth] Silent authentication succeeded.")
                return result["access_token"]

        logger.warning("[Auth] Cached account exists, but silent authentication failed.")

    if not allow_interactive_login:
        raise RuntimeError(
            "No valid cached MSAL token found. "
            "Run one-time Azure SSH warm-up with: "
            "ALLOW_INTERACTIVE_LOGIN=true python service.py"
        )

    logger.info("[Auth] Starting one-time Device Flow Login...")

    flow = app.initiate_device_flow(scopes=token_scopes)

    if "user_code" not in flow:
        raise RuntimeError("Failed to initiate device code flow.")

    print("\n" + "=" * 70)
    print("[Device Login] Open this URL:")
    print(flow["verification_uri"])
    print("\n[Device Login] Enter this code:")
    print(flow["user_code"])
    print("=" * 70 + "\n")

    result = app.acquire_token_by_device_flow(flow)

    if "access_token" in result:
        logger.info("[Auth] Manual authentication successful. Token cache saved.")
        return result["access_token"]

    logger.error("[Auth] Device login failed: %s", result.get("error_description"))
    raise RuntimeError("Authentication failed during device-code login.")


def create_mcs_client(
    connection_settings: ConnectionSettings,
    allow_interactive_login: bool = False,
) -> CopilotClient:
    token = acquire_token(
        connection_settings,
        _get_cache_path(),
        allow_interactive_login=allow_interactive_login,
    )

    return CopilotClient(connection_settings, token)


def create_copilot_service(
    allow_interactive_login: bool = False,
) -> CopilotService:
    client = create_mcs_client(
        mcs_connection_settings,
        allow_interactive_login=allow_interactive_login,
    )

    return CopilotService(client)


def get_copilot_service(
    cache_key: str = "default",
    allow_interactive_login: bool = None,
) -> CopilotService:
    """
    Lazy auth:
    - Does not run during Flask startup.
    - Runs only when /init or /chat needs the bot.
    - Uses cached token silently.
    - Recreates service after TTL to refresh token silently.
    """
    if allow_interactive_login is None:
        allow_interactive_login = _env_flag("ALLOW_INTERACTIVE_LOGIN", "false")

    now = time.time()
    ttl_seconds = _get_client_ttl_seconds()

    with _service_lock:
        cached = _service_cache.get(cache_key)

        if cached:
            created_at, service = cached
            if now - created_at < ttl_seconds:
                return service

            logger.info("[Setup] Cached Copilot service expired. Recreating...")

        logger.info("[Setup] Creating Copilot service lazily...")
        service = create_copilot_service(
            allow_interactive_login=allow_interactive_login,
        )
        _service_cache[cache_key] = (now, service)
        logger.info("[Setup] Copilot service created successfully.")

        return service


def clear_copilot_service(cache_key: str = "default") -> None:
    """
    Clears the in-memory Copilot conversation/service for a user.
    Useful when user clicks Clear Chat or Close.
    """
    with _service_lock:
        if cache_key in _service_cache:
            del _service_cache[cache_key]
            logger.info("[Setup] Cleared Copilot service for cache key: %s", cache_key)


if __name__ == "__main__":
    """
    One-time Azure warm-up command:
    ALLOW_INTERACTIVE_LOGIN=true python service.py
    """
    get_copilot_service(
        cache_key="warmup",
        allow_interactive_login=True,
    )
    print("Token cache created successfully.")