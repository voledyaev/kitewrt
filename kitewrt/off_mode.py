from pathlib import Path

FULL_STOP_MARKER = Path("/etc/kitewrt/full-stop-on-off")


def full_stop_on_off() -> bool:
    """Opt in to releasing LAN forwarding and DNS on explicit VPN-off."""
    return FULL_STOP_MARKER.is_file()
