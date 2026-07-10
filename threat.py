import datetime
from report import *
import requests
import json
import uuid
import os
import pymysql
from json_to_csv import *
from csv_insert import *
import re
import kcm_change
from kcm_change import *
from login import *
from login_k01 import *


def threatsearch_k01(url, target, type, cookie, AccessToken, RefreshToken):  # 单个情报威胁查询，用K01
    timestamp = str(int(time.time()))
    uuuid = str(uuid.uuid4())
    data = {
        "count": 10,
        "page": 1,
        "host": target,
        "isFirst": 0,
        "type": type  # 0攻击1外联
    }
    message = '{"count":10,"page":1,"host":"' + target + '","isFirst":0,"type":' + str(
        type) + ',"reqCheckUrl":"/api/v1/threatintelligence/ip/search"}' + uuuid
    xsign = get_Sign(message, timestamp)
    Headers = {
        "Host": k01_ip,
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
        "Origin": "https://"+k01_ip,
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Referer": "https://"+k01_ip+"/threat/infosearch",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    error = dict(res).get('error_code')  # 错误码
    msg = dict(res).get('msg')  # 返回信息

    return error, res, msg


def threatsearch(url, target, type, cookie, AccessToken, RefreshToken):  # 单个情报威胁查询
    timestamp = str(int(time.time()))
    uuuid = str(uuid.uuid4())
    data = {
        "count": 10,
        "page": 1,
        "host": target,
        "isFirst": 0,
        "type": type  # 0攻击1外联
    }
    message = '{"count":10,"page":1,"host":"' + target + '","isFirst":0,"type":' + str(
        type) + ',"reqCheckUrl":"/api/v1/threatintelligence/ip/search"}' + uuuid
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
        "Origin": "https://"+get_kcmip(kcm_change.kcm_chosen),
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Referer": "https://"+get_kcmip(kcm_change.kcm_chosen)+"/threat/infosearch",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    error = dict(res).get('error_code')  # 错误码
    msg = dict(res).get('msg')  # 返回信息

    return error, res, msg


def top5000ip(url, cookie, AccessToken, RefreshToken):  # 查询昨日攻击IP聚合TOP5000的情报，去重，并存储为文件，存入数据库
    if not os.path.exists(threatpath):  # 避免重复执行
        timestamp = str(int(time.time()))
        uuuid = str(uuid.uuid4())
        for i in range(1, 201):
            data = {
                "count": 100,
                "page": i,
                "standard": "atk",
                "filename": "Attack_IP_log",
                "r_s_time": starttime,
                "r_e_time": endtime,
                "r_sip": "",
                "country": 255,
                "province": 255,
                "sortField": "cet_atk_num",
                "sortOrder": "descend",
                "cmsn": ""
            }
            message = '{"count":100,"page":' + str(
                i) + ',"standard":"atk","filename":"Attack_IP_log","r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","r_sip":"","country":255,"province":255,"sortField":"cet_atk_num","sortOrder":"descend","cmsn":"","reqCheckUrl":"/api/v1/logsystem/atkmntlog/atkip/atkedip/query"}' + uuuid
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
                "Origin": "https://"+get_kcmip(kcm_change.kcm_chosen),
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Dest": "empty",
                "Referer": "https://"+get_kcmip(kcm_change.kcm_chosen)+"/atkmonitoring/atkip",
                "Accept-Encoding": "gzip, deflate",
                "Accept-Language": "zh-CN,zh;q=0.9",
                "Connection": "close"
            }
            response = requests.post(url, json=data, headers=Headers, verify=False)
            response.encoding = response.apparent_encoding

            res = json.loads(response.text, strict=False)
            # res = json.load(response.text) # TODO:待测，语法是否正确
            r = dict(res).get('data').get('list')

            if r == [] or r == None:
                print(res)
                break

            connection = pymysql.connect(
                host=db_host,  # 数据库主机名
                port=db_port,  # 数据库端口号，默认为3306
                user=db_user,  # 数据库用户名
                passwd=db_password,  # 数据库密码
                db=db,  # 数据库名称
                # charset=charset  # 字符编码
            )

            # 创建游标对象
            cursor = connection.cursor()

            # 登录K01 如果使用K01进行威胁查询的话
            cookie_k01, act_k01, rft_k01 = login_k01(url_login_api_k01, username_k01_2, passwd_k01_2)

            for t_ip in r:  # 查询IP情报
                if checkdb(cursor, t_ip.get('sip'), 1):    # 数据库查询去重
                # if 1 == 1:
                    error = 999
                    threat_j = ''
                    msg = '查询失败，原因：网络错误'
                    while msg == '查询失败，原因：读取超时' or msg == '查询失败，原因：网络错误':
                        # 原有代码，因kcm过期，改用K01查询
                        # error, threat_j, msg = threatsearch(kcm_change.url_search, t_ip.get('sip'), 0, cookie, AccessToken, RefreshToken)
                        # K01查询
                        error, threat_j, msg = threatsearch_k01(url_threatsearch_k01, t_ip.get('sip'), 0, cookie_k01, act_k01, rft_k01)
                        # if msg == '成功' or '查询失败，原因：不支持的ip查询':  # 处理不成功的情况（IPV6）
                        #     break

                    print(threat_j)
                    print(datetime.datetime.now())  # 打印时间

                    if error == 0:
                        with open(threatpath, "a", encoding='utf-8') as f:
                            f.write(str(threat_j) + "\n")

            # i += 1

    # 把拉取的json转为csv存储
    j2c(0)

    # 把csv入库
    csv_write(0)

    print('入库完成\n')
    # cursor.close()
    # connection.close()


def top5000url(url, cookie, AccessToken, RefreshToken):  # 查询昨日外联IP聚合TOP5000的情报，去重，并存储为文件，存入数据库
    if not os.path.exists(threatpath_out):  # 避免重复执行
        timestamp = str(int(time.time()))
        uuuid = str(uuid.uuid4())
        for i in range(1, 101):
            data = {
                "count": 100,
                "page": i,
                "sortField": "request_count",
                "sortOrder": "descend",
                "filter": {
                    "r_s_time": starttime,
                    "r_e_time": endtime,
                    "hit_way": ["0"],
                    "type_mask": [],
                    "category_mask": [],
                    "url_key": "",
                    "r_dip": "",
                    "cmsn": ""
                }
            }
            message = '{"count":100,"page":' + str(
                i) + ',"sortField":"request_count","sortOrder":"descend","filter":{"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","hit_way":["0"],"type_mask":[],"category_mask":[],"url_key":"","r_dip":"","cmsn":""},"reqCheckUrl":"/api/v1/logsystem/outgoing/domain/query"}' + uuuid
            print(message)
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
                "Origin": "https://"+get_kcmip(kcm_change.kcm_chosen),
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Dest": "empty",
                "Referer": "https://"+get_kcmip(kcm_change.kcm_chosen)+"/outgoing/domain",
                "Accept-Encoding": "gzip, deflate",
                "Accept-Language": "zh-CN,zh;q=0.9",
                "Connection": "close"
            }
            response = requests.post(url, json=data, headers=Headers, verify=False)
            response.encoding = response.apparent_encoding

            res = json.loads(response.text)
            r = dict(res).get('data').get('list')

            connection = pymysql.connect(
                host=db_host,  # 数据库主机名
                port=db_port,  # 数据库端口号，默认为3306
                user=db_user,  # 数据库用户名
                passwd=db_password,  # 数据库密码
                db=db,  # 数据库名称
                # charset=charset  # 字符编码
            )

            # 创建游标对象
            cursor = connection.cursor()

            # 登录K01 如果使用K01进行威胁查询的话
            cookie_k01, act_k01, rft_k01 = login_k01(url_login_api_k01, username_k01_2, passwd_k01_2)

            for t_ip in r:  # 查询域名情报
                if t_ip.get('type') == 'IP情报':
                    target = t_ip.get('dip')
                elif t_ip.get('type') == '域名情报':
                    target = t_ip.get('url_key')
                # elif t_ip.get('type') == 'URL情报':
                #     target = getdomain(t_ip.get('url_key'))

                # if 1 == 1:
                if checkdb(cursor, target, 0):  # 数据库查询去重
                    error = 999
                    threat_j = ''
                    msg = '查询失败，原因：网络错误'
                    # while threat_j == 999:
                    while msg == '查询失败，原因：读取超时' or msg == '查询失败，原因：网络错误':
                        # 原有代码，因kcm过期，改用K01查询
                        # error, threat_j, msg = threatsearch(kcm_change.url_search, target, 1, cookie, AccessToken, RefreshToken)
                        # K01查询
                        error, threat_j, msg = threatsearch_k01(url_threatsearch_k01, t_ip.get('sip'), 1, cookie_k01, act_k01, rft_k01)
                        # if msg == '成功' or '请输入正确的IP地址':  # 处理异常情况
                        #     break
                        if msg != '成功':  # 处理IPV6的情况
                            break

                    print(threat_j)
                    print(datetime.datetime.now())  # 打印时间

                    if error == 0:  # 仅在成功时写入
                        with open(threatpath_out, "a", encoding='utf-8') as f:
                            f.write(str(threat_j) + "\n")

    # 把拉取的json转为csv存储
    j2c(1)

    # 把csv入库
    csv_write(1)

    print('入库完成\n')
    # cursor.close()
    # connection.close()


def checkdb(cursor, ip, type):  # 在数据库里查询，排除重复/更新时间不足30天的IP
    if type:  # type=1 攻击
        sql = 'select recentAttackTime from ' + table_threat + ' where atkflag = 0 and address = "' + ip + '"'
    else:  # type=0 外联
        sql = 'select recentAttackTime from ' + table_threat + ' where atkflag = 1 and address = "' + ip + '"'
    r = cursor.execute(sql)

    if r > 0:
        recent = cursor.fetchall()[0][0]
        if not isinstance(recent, datetime.datetime):  # 处理最近更新时间为--的情况
            print('--date')
            return 0
        else:
            recent = recent.date()
        if (recent - today).days < 30:  # 更新不足30天
            print('old')
            return 0  # 0为重复数据
        else:
            print('refresh')
            return 1
    else:
        print('new')
        return 1  # 1表示数据库内无该条信息，或更新时间大于30天，是新IP需要入库


def getdomain(url):
    pattern = r"([^/]+)"
    domain = re.search(pattern, url)
    return domain[0]


