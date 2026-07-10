import requests
import random
import json
import time
import ddddocr
import uuid
from Sign import *
from rsa import *
import kcm_change
from kcm_change import *


def getVerify(url):  # 获取验证码
    timestamp = str(int(time.time()))
    uuuid = str(uuid.uuid4())
    data = {}
    message = '{"reqCheckUrl":"/api/cms/captcha"}' + uuuid
    xsign = get_Sign(message, timestamp)
    Headers = {
        "Host": get_kcmip(kcm_change.kcm_chosen),
        "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
        "X-Appkey": "frontend",
        # "Cookie": kcm_change.session,
        "Content-Length": "2",
        "Sec-Ch-Ua-Mobile": "?0",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.5414.75 Safari/537.36",
        "Content-Type": "application/json; charset=utf-8",
        "Umi_locale": "null",
        "Accept": "application/json",
        "X-Timestamp": timestamp,
        "X-Sign": xsign,
        "X-Nonce": uuuid,
        "Sec-Ch-Ua-Platform": "&quotWindows&quot",
        "Origin": "https://" + get_kcmip(kcm_change.kcm_chosen),
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/user/login",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    session1 = response.headers['Set-Cookie'].split(';')[0]
    set_session(kcm_change.kcm_chosen, session1)

    src = res.get('data').get('img')

    image = base64.b64decode(src)
    with open("code/code.jpg", 'wb') as f:
        f.write(image)

    ocr = ddddocr.DdddOcr(show_ad=False)
    with open("code/code.jpg", 'rb') as f:
        img_bytes = f.read()
    res = ocr.classification(img_bytes)

    return res


def login(url, uname, pwd):  # 登录过程
    coderight = 0  # 验证码是否正确，为0表示错误
    while coderight == 0:
        imagecode = ""
        while len(imagecode) != 4:
            imagecode = getVerify(kcm_change.url_verif)

        timestamp = str(int(time.time()))
        uuuid = str(uuid.uuid4())

        m = '{"username":"' + uname + '","password":"' + pwd + '","code":"' + imagecode + '","type":"account"}'
        message = encrypt_data(m)
        messagex = '{"message":"' + message + '","reqCheckUrl":"/api/cms/user/login"}' + uuuid

        xsign = get_Sign(messagex, timestamp)
        Headers = {
            "Host": get_kcmip(kcm_change.kcm_chosen),
            "Cookie": get_session(kcm_change.kcm_chosen),
            "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
            "X-Appkey": "frontend",
            "Sec-Ch-Ua-Mobile": "?0",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.5414.75 Safari/537.36",
            "Content-Type": "application/json; charset=utf-8",
            "Umi_locale": "null",
            "Accept": "application/json",
            "X-Timestamp": timestamp,
            "X-Sign": xsign,
            "X-Nonce": uuuid,
            "Sec-Ch-Ua-Platform": "&quotWindows&quot",
            "Origin": "https://" + get_kcmip(kcm_change.kcm_chosen),
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
            "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/user/login",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Connection": "close"
        }
        data = {"message": message}
        response = requests.post(url, json=data, headers=Headers, verify=False)
        response.encoding = response.apparent_encoding

        res = json.loads(response.text)
        hed = response.headers
        if res.get('msg') != "验证码错误":
            # if 'Set-Cookie' in hed:
            cookies = hed['Set-Cookie'].split(';')
            access_token_cookie = cookies[0]
            csrf_access_token = cookies[3].split(',')[1].split('=')[1]
            csrf_refresh_token = cookies[8].split(',')[1].split('=')[1]
            cookie = access_token_cookie + "; " + session + "; " + csrf_access_token + "; " + csrf_refresh_token
            coderight = 1

    print("用户 " + uname + " 登录成功！")
    return cookie, csrf_access_token, csrf_refresh_token

