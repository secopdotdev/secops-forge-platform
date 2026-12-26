import httpx  # platform-boundary: allow vendor probe target, no bearer
from falconpy import Hosts  # platform-boundary: allow documented exception

HEADERS = {
    "Authorization": "x",  # platform-boundary: allow pre-authenticated upload URL
}
BEARER = "Bearer x"  # platform-boundary: allow redaction test literal

