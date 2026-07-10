import urllib3
from kcm_change import *
from login import *


def device_check(url, target, cookie, AccessToken, RefreshToken):  # 设备转场检测（获取最近在线时间、设备IP）
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":100,"page":1,"device_number":[' + str(
        targetnum) + '],"device_sn":"","device_ip":"","device_status":[],"intelligence_file_name":"","license_status":"","reqCheckUrl":"/api/v1/device/query"}' + uuuid
    xsign = get_Sign(message, timestamp)
    Headers = {
        "Host": get_kcmip(kcm_change.kcm_chosen),
        "Cookie": cookie,
        "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
        "X-Appkey": "frontend",
        "X-Csrf-Refresh-Token": RefreshToken,
        "Sec-Ch-Ua-Mobile": "?0",
        "X-Csrf-Access-Token": AccessToken,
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
        "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/device/management/devicemanagement",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 100,
        "page": 1,
        "device_number": [targetnum],
        "device_sn": "",
        "device_ip": "",
        "device_status": [],
        "intelligence_file_name": "",
        "license_status": ""
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    mclist = res.get('data').get('list')

    for machine in mclist:
        device_name = machine.get('device_name')
        if device_name == target:
            last_online_time = machine.get('last_online_time')
            device_ip = machine.get('device_ip')
            return last_online_time, device_ip


def get_machinelist(url, cookie, AccessToken, RefreshToken):  # 获取设备列表
    timestamp = str(int(time.time()))
    uuuid = str(uuid.uuid4())
    i = 1
    mlist = []
    while True:
        message, data = get_data(i, kcm_change.kcm_chosen)
        message = message + uuuid
        xsign = get_Sign(message, timestamp)
        Headers = {
            "Host": get_kcmip(kcm_change.kcm_chosen),
            "Cookie": cookie,
            "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
            "X-Appkey": "frontend",
            "X-Csrf-Refresh-Token": RefreshToken,
            "Sec-Ch-Ua-Mobile": "?0",
            "X-Csrf-Access-Token": AccessToken,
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
            "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/device/management/devicemanagement",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Connection": "close"
        }
        response = requests.post(url, json=data, headers=Headers, verify=False)
        response.encoding = response.apparent_encoding

        res = json.loads(response.text)
        mclist = res.get('data').get('list')

        for machine in mclist:
            device_name = machine.get('device_name')
            mlist.append(device_name)

        i = i + 1
        if i == 3:
            break

    return mlist


def get_device(machinelist):  # 获取设备转场检测标识并记录
    for target in machinelist:
        last_online_time, device_ip = device_check()
    with open(lasttime_file, 'a', encoding='utf-8') as f:
        f.write(target + '最近在线时间：' + last_online_time + ' 当前管理IP：' + device_ip + '\n')
        f.close()


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

choosekcm('kcm2')
cookie2, act2, rft2 = login(kcm_change.url_login_api, username_2, passwd_2)  # 登录
machinelist2 = get_machinelist(kcm_change.url_mc_api, cookie2, act2, rft2)  # 获取设备列表

choosekcm('kcm1')
cookie, act, rft = login(kcm_change.url_login_api, username_2, passwd_2)  # 登录
machinelist = get_machinelist(kcm_change.url_mc_api, cookie, act, rft)  # 获取设备列表

with open(lasttime_file, 'a', encoding='utf-8') as f:
    f.write(str(datetime.datetime.now()) + '\n')
    f.close()

choosekcm('kcm2')
get_device(machinelist2)
choosekcm('kcm1')
get_device(machinelist)
