import requests
import aiohttp
from urllib3 import PoolManager

SESSION = (requests, aiohttp, PoolManager)
