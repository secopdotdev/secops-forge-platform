"""A file that touches none of the G1 rules (near misses included)."""
import http
import importlib
import os
import urllib.parse
from http import HTTPStatus
from urllib import parse

from .requests import local_helper

BARE = "Bearer"
LOWER = "authorization"
NEARLINK = "nextLinkX"
OTHER_LINK = "odata.nextLinkage"
SAFE_ENV = os.environ["HOME"]
SAFE_GET = os.environ.get("X_SECRET")
SAFE_GET_LONGER = os.environ.get("X_API_KEY_NAME")
SAFE_GETALL = os.environ.getall("X_CLIENT_SECRET")
LOWER_KEY = {"authorization": "x"}["authorization"]
NO_AT_LINK = "odata.nextLink"
SAFE_NAME = os.getenv("X_CLIENT_ID")
MID_BEARER = f"{os.sep}Bearer "
PRAGMA_TEXT = "# platform-boundary: allow in a string is not a pragma"
STDLIB = importlib.import_module("json")


def dynamic(name):
    return importlib.import_module(name)


def merge(env, p):
    return env.get(f"{p}_CLIENT_ID"), {"Content-Type": "x"}, (http, HTTPStatus, parse, local_helper)

