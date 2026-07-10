import base64
import hashlib
import time
import hmac
import uuid
from conf import *


def get_base64_hmac_sha256(key, value):
    key = key.encode('utf-8')
    message = value.encode('utf-8')
    sign = base64.b64encode(hmac.new(key, message, digestmod=hashlib.sha256).digest()).decode()
    base64sha256 = str(sign)
    return base64sha256


def get_base64_sha256(value):
    hash = hashlib.sha256(value.encode())
    return base64.b64encode(hash.digest()).decode()


def get_Sign(message,t):
    sg = get_base64_sha256(message)
    a = "x-date: " + t + '\n' + "digest: SHA-256=" + sg
    sign = get_base64_hmac_sha256(rand, a)
    return sign
