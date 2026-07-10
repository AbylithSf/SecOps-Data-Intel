import kcm_change
from kcm_change import *
from Sign import *
import requests
import json
import time


def wl_test(url, target, cookie, AccessToken, RefreshToken):  # 获取外联日志数量及阻断情况
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":10,"page":1,"filter":{"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","hit_way":["0"],"type_mask":[],"action_mask":"","category_mask":[],"r_sip":"","url_key":"","r_dip":"","cmsn":"' + str(
        targetnum) + '"},"reqCheckUrl":"/api/v1/logsystem/outgoing/log/query"}' + uuuid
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
        "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/outgoing/log",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 10,
        "page": 1,
        "filter": {
            "r_s_time": starttime,
            "r_e_time": endtime,
            "hit_way": ["0"],
            "type_mask": [],
            "action_mask": "",
            "category_mask": [],
            "r_sip": "",
            "url_key": "",
            "r_dip": "",
            "cmsn": str(targetnum)
        }
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    sum = res.get('data').get('total')  # 总记录数量

    if sum == 0:
        action = "无告警，无法判断"
    else:
        dlist = res.get('data').get('list')
        action = dlist[0].get('action')

    return sum, action


def gj_test(url, target, cookie, AccessToken, RefreshToken):  # 获取攻击告警数量及阻断情况
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":10,"page":1,"filename":"Attack_monitoring_log","action_mask":[],"party_3rd_mask":[],"type_mask":[],"severity_mask":[],"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","r_sip":"","r_dip":"","country":255,"province":255,"cmsn":"' + str(
        targetnum) + '","reqCheckUrl":"/api/v1/logsystem/atkmntlog/query"}' + uuuid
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
        "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/atkmonitoring/atklog",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 10,
        "page": 1,
        "filename": "Attack_monitoring_log",
        "action_mask": [],
        "party_3rd_mask": [],
        "type_mask": [],
        "severity_mask": [],
        "r_s_time": starttime,
        "r_e_time": endtime,
        "r_sip": "",
        "r_dip": "",
        "country": 255,
        "province": 255,
        "cmsn": str(targetnum)
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)

    sum = res.get('data').get('total')

    if sum == 0:
        action = "无告警，无法判断"
    else:
        dlist = res.get('data').get('list')
        action = dlist[0].get('action')

    return sum, action


def bp_test(url, target, cookie, AccessToken, RefreshToken):  # 获取弱口令告警数量及阻断情况
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":10,"page":1,"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","r_sip":"","url":"","svr_group_id":"","account":"","cmsn":"' + str(
        targetnum) + '","action_mask":[],"reqCheckUrl":"/api/v1/logsystem/wkplog/query"}' + uuuid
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
        "Referer": "https://" + get_kcmip(kcm_change.kcm_chosen) + "/weakpassword/loginwarning",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 10,
        "page": 1,
        "r_s_time": starttime,
        "r_e_time": endtime,
        "r_sip": "",
        "url": "",
        "svr_group_id": "",
        "account": "",
        "cmsn": str(targetnum),
        "action_mask": []
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)

    sum = res.get('data').get('total')

    if sum == 0:
        action = "无告警，无法判断"
    else:
        dlist = res.get('data').get('list')
        action = dlist[0].get('action')
        if action == 1:
            action = "监控"
        else:  # 不知道阻断的具体编号，没有例子
            action == "阻断"

    return sum, action


def machine_status(url, target, cookie, AccessToken, RefreshToken):  # 获取设备状态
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
        if device_name == target:  # 1正常
            status = machine.get('device_status')
            license_end_date = machine.get('license_end_date')
            return status, license_end_date

