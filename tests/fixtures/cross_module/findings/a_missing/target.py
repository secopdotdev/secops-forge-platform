import os
import json as js
from collections import OrderedDict as OD

try:
    import tomllib
except ImportError:
    tomllib = None

if os.sep:
    cond_name = 1

with open(__file__) as fh_name:
    pass

CONST = 1
ANN: int = 2


class Klass:
    pass


def func(a, b=1):
    return a


async def async_func():
    return 1
