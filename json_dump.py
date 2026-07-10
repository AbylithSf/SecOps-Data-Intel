from Sign import *
import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.dates as mdate
import warnings
from report import *
import requests
import json
import uuid
import dataframe_image as dfi
from pandas.plotting import table
import kcm_change
from kcm_change import *

def ifdump(target, name):
    return os.path.exists("../data/json/" + target + "/" + day + "-" + target + name + ".json")


def wl_log(url, target, cookie, AccessToken, RefreshToken):  # 导出外联日志到本地
    logpath = "../data/json/" + target + "/" + day + "-" + target + "外联日志.json"
    listj = []
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    i = 1
    while True:
        data = {
            "count": 100,
            "page": i,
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
        message = '{"count":100,"page":' + str(
            i) + ',"filter":{"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","hit_way":["0"],"type_mask":[],"action_mask":"","category_mask":[],"r_sip":"","url_key":"","r_dip":"","cmsn":"' + str(
            targetnum) + '"},"reqCheckUrl":"/api/v1/logsystem/outgoing/log/query"}' + uuuid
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
            "Referer": "https://"+get_kcmip(kcm_change.kcm_chosen)+"/outgoing/log",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Connection": "close"
        }
        response = requests.post(url, json=data, headers=Headers, verify=False)
        response.encoding = response.apparent_encoding

        res = json.loads(response.text)
        r = dict(res).get('data').get('list')

        if r == [] or r == None:
            print(res)
            break

        sum = res.get('data').get('total')
        if sum > 100000:
            break

        listj.append(r)
        i += 1
    list_j = [x for item in listj for x in item]
    with open(logpath, 'w', encoding="utf8") as f:
        json.dump(list_j, f, indent=4, ensure_ascii=False)


def gj_log(url, target, cookie, AccessToken, RefreshToken):  # 导出攻击日志到本地
    logpath = "../data/json/" + target + "/" + day + "-" + target + "攻击日志.json"
    listj = []
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    i = 1
    while True:
        data = {
            "count": 100,
            "page": i,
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
        message = '{"count":100,"page":' + str(
            i) + ',"filename":"Attack_monitoring_log","action_mask":[],"party_3rd_mask":[],"type_mask":[],"severity_mask":[],"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","r_sip":"","r_dip":"","country":255,"province":255,"cmsn":"' + str(
            targetnum) + '","reqCheckUrl":"/api/v1/logsystem/atkmntlog/query"}' + uuuid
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
            "Referer": "https://"+get_kcmip(kcm_change.kcm_chosen)+"/atkmonitoring/atklog",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Connection": "close"
        }
        response = requests.post(url, json=data, headers=Headers, verify=False)
        response.encoding = response.apparent_encoding

        res = json.loads(response.text)
        r = dict(res).get('data').get('list')

        if r == [] or r == None:
            break

        sum = res.get('data').get('total')
        if sum > 100000:
            break

        listj.append(r)
        i += 1
    list_j = [x for item in listj for x in item]
    with open(logpath, 'w', encoding="utf8") as f:
        json.dump(list_j, f, indent=4, ensure_ascii=False)


def bp_log(url, target, cookie, AccessToken, RefreshToken):  # 导出弱口令日志到本地
    logpath = "../data/json/" + target + "/" + day + "-" + target + "弱口令日志.json"
    listj = []
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    i = 1
    while True:
        data = {
            "count": 100,
            "page": i,
            "r_s_time": starttime,
            "r_e_time": endtime,
            "r_sip": "",
            "url": "",
            "svr_group_id": "",
            "account": "",
            "cmsn": str(targetnum),
            "action_mask": []
        }
        message = '{"count":100,"page":' + str(
            i) + ',"r_s_time":"' + starttime + '","r_e_time":"' + endtime + '","r_sip":"","url":"","svr_group_id":"","account":"","cmsn":"' + str(
            targetnum) + '","action_mask":[],"reqCheckUrl":"/api/v1/logsystem/wkplog/query"}' + uuuid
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
            "Referer": "https://"+get_kcmip(kcm_change.kcm_chosen)+"/weakpassword/loginwarning",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Connection": "close"
        }
        response = requests.post(url, json=data, headers=Headers, verify=False)
        response.encoding = response.apparent_encoding

        res = json.loads(response.text)
        r = dict(res).get('data').get('list')

        if r == [] or r == None:
            break

        sum = res.get('data').get('total')
        if sum > 100000:
            break

        listj.append(r)
        i += 1
    list_j = [x for item in listj for x in item]
    with open(logpath, 'w', encoding="utf8") as f:
        json.dump(list_j, f, indent=4, ensure_ascii=False)


def readjson_top10ip(path, col):
    with open(path, 'r', encoding='utf-8') as f:
        data = json.loads(f.read())

    # df = pd.json_normalize(data, record_path=['rows'])
    df = pd.json_normalize(data)

    if not df.empty:
        ip_list = df[col].value_counts()
        ip_top = ip_list.head(10)

        x = np.array(list(ip_top.index))
        y = np.array(list(ip_top))

    else:
        x = []
        y = []

    return x, y


def barh(jpath, figpath, name):
    if name in ('wl', 'gj'):  # 攻击源IP、受控主机
        col = 'sip'
    elif name in ('wl2', 'gj2', 'bp2'):  # 被攻击IP、外联目标、被爆破IP
        col = 'dip'
    elif name == 'bp':  # 爆破攻击IP
        col = 'r_sip'

    x, y = readjson_top10ip(jpath, col)

    # 设置图框的大小
    plt.figure(dpi=300, figsize=(16, 8))
    plt.barh(x, y)
    for a, b in enumerate(y):
        plt.text(b, a, '%s' % b)
    plt.savefig(figpath + "barh_" + name + "-" + day + ".png")
    plt.cla()


def pie(jpath, figpath, name):
    if name in ('wl', 'gj'):  # 攻击源IP、受控主机
        col = 'sip'
    elif name in ('wl2', 'gj2', 'bp2'):  # 被攻击IP、外联目标、被爆破IP
        col = 'dip'
    elif name == 'bp':  # 爆破攻击IP
        col = 'r_sip'

    x, y = readjson_top10ip(jpath, col)

    if x == [] and y == []:
        x = ["无"]
        y = [1]

    plt.pie(y, labels=x, autopct='%1.1f%%')
    plt.savefig(figpath + "pie_" + name + "-" + day + ".png")
    plt.cla()


def plot_dispose(path, name):
    df = pd.read_json(path)
    if not df.empty:
        df = df[['action', 'time']]  # action拦截状态，为1未拦截，2拦截
        df['time'] = pd.to_datetime(df['time'])
        if name == 'bp':
            df['action'].replace(1, '监控', inplace=True)
            df['action'].replace(2, '阻断', inplace=True)

        df = df.set_index(['time'])
        warning_time = df.index.value_counts().sort_index()
        block_list = df.drop(index=df[(df['action'] == '监控')].index.tolist())

        block_time = block_list.index.value_counts().sort_index()

        # 取折线图横纵坐标
        x_w = np.array(list(warning_time.index.value_counts().sort_index().index))
        y_w = np.array(list(warning_time))
        x_b = np.array(list(block_time.index.value_counts().sort_index().index))
        y_b = np.array(list(block_time))

    else:
        x_w = pd.date_range(day + " 00:00:00", day + " 23:59:59", freq='2h')
        y_w = [0] * 12
        x_b = pd.date_range(day + " 00:00:00", day + " 23:59:59", freq='2h')
        y_b = [0] * 12
    return x_w, y_w, x_b, y_b


def plot(jpath, figpath, name):
    x_w, y_w, x_b, y_b = plot_dispose(jpath, name)

    if name == 'gj':
        title = '攻击趋势'
    elif name == 'wl':
        title = '外联趋势'
    elif name == 'bp':
        title = '弱口令趋势'

    fig = plt.figure(dpi=300, figsize=(16, 8))
    # 告警趋势
    plt.plot(x_w,  # x轴数据
             y_w,  # y轴数据
             linestyle='-',  # 折线类型
             linewidth=2,  # 折线宽度
             marker='o',  # 点的形状
             markersize=0,  # 点的大小
             label='告警')  # 添加标签

    # 拦截趋势
    plt.plot(x_b,  # x轴数据
             y_b,  # y轴数据
             linestyle='-',  # 折线类型
             linewidth=2,  # 折线宽度
             marker='o',  # 点的形状
             markersize=0,  # 点的大小
             label='拦截')  # 添加标签

    # 添加标题和坐标轴标签
    plt.title(title)
    plt.xlabel('时间')
    plt.ylabel('次数')

    # 剔除图框上边界和右边界的刻度
    plt.tick_params(top='off', right='off')

    # 获取图的坐标信息
    ax = plt.gca()
    # 设置日期的显示格式
    date_format = mdate.DateFormatter('%Y-%m-%d %H:%M:%S')
    ax.xaxis.set_major_formatter(date_format)

    # 设置x轴显示多少个日期刻度和间隔
    plt.xticks(pd.date_range(day + " 00:00:00", day + " 23:59:59", freq='2h'))

    fig.autofmt_xdate(rotation=45)

    # 显示图例
    plt.legend()
    plt.savefig(figpath + "plot_" + name + "-" + day + ".png")
    plt.cla()


def form(path, figpath, name):
    if name in ('gj', 'wl2','bp'):  # 攻击归属地，外联目标
        if name == 'gj':
            col = 'location'
            colname = '归属地'
            count = '攻击次数'
        elif name == 'wl2':
            col = 'dip'
            colname = '外联目的'
            count = '外联次数'
        elif name == 'bp':
            col = 'url'
            colname = '目的URL'
            count = '告警次数'

        with open(path, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())

        df = pd.json_normalize(data)
        if df.empty:
            df = pd.DataFrame(columns=[col])
        sum = len(df)

        def countper(num):
            return num / sum

        ip_list = df[col].value_counts()
        ip_top = ip_list.head(10)
        top = pd.DataFrame([ip_top.to_dict()]).T
        top.insert(loc=1, column='百分比', value=1)
        top.reset_index(inplace=True)
        top.index = top.index + 1
        top.rename(columns={"index": colname, 0: count}, inplace=True)

        for indexs in top.index:
            top.loc[indexs, "百分比"] = format(countper(top.loc[indexs, count]), '.2%')

        desc = top.style.background_gradient(subset=[count])

        dfi.export(desc, figpath + "form_" + name + "-" + day + ".png", dpi=300, fontsize=8,chrome_path='/root/chrome-linux64/chrome')
    elif name == 'wl':  # 受控主机
        col1 = 'sip'
        col2 = 'assets_group'
        df = pd.read_json(path)
        if df.empty:
            df = pd.DataFrame(columns=[col1,col2])
        df = pd.DataFrame(df, columns=[col1, col2])
        sum = len(df)

        def countper(num):
            return num / sum

        top = df
        top = top[col1].value_counts()
        df1 = df.drop_duplicates()

        top = pd.merge(df1, top, how='outer', on='sip')
        top.sort_values(by='count', inplace=True, ascending=False)
        top = top.head(10)

        top.insert(loc=3, column='百分比', value=1)
        top.index = range(len(top))
        top.index = top.index + 1
        top.reset_index(inplace=True)
        top.rename(
            columns={"sip": "受控主机", "count": "外联次数", "index": "序号", "assets_group": "所属资产分组"},
            inplace=True)

        for indexs in top.index:
            top.loc[indexs, "百分比"] = format(countper(top.loc[indexs, '外联次数']), '.2%')

        desc = top.style.background_gradient(subset=['外联次数'])

        dfi.export(desc, figpath + "form_" + name + "-" + day + ".png", dpi=300, fontsize=8,chrome_path='/root/chrome-linux64/chrome')


def draw(target, cookie, AccessToken, RefreshToken):  # 直接在main中调用
    warnings.filterwarnings('ignore')
    # 取消行列的省略vcxc
    pd.set_option('display.width', None)
    pd.set_option('display.max_rows', None)

    # 解决中文显示问题
    plt.rcParams['font.sans-serif'] = ['SimHei']
    plt.rcParams['axes.unicode_minus'] = False

    if not ifdump(target, "攻击日志"):
        gj_log(kcm_change.url_gj_api, target, cookie, AccessToken, RefreshToken)
    if not ifdump(target, "外联日志"):
        wl_log(kcm_change.url_wl_api, target, cookie, AccessToken, RefreshToken)
    if not ifdump(target, "弱口令日志"):
        bp_log(kcm_change.url_bp_api, target, cookie, AccessToken, RefreshToken)

    figpath = "../data/figs/" + target + "/"
    jpath1 = "../data/json/" + target + "/" + day + "-" + target + "攻击日志.json"
    jpath2 = "../data/json/" + target + "/" + day + "-" + target + "外联日志.json"
    jpath3 = "../data/json/" + target + "/" + day + "-" + target + "弱口令日志.json"


    form(jpath1, figpath, 'gj')
    form(jpath2, figpath, 'wl')
    form(jpath2, figpath, 'wl2')
    form(jpath3, figpath, 'bp')

    plot(jpath1, figpath, 'gj')
    pie(jpath1, figpath, 'gj2')
    barh(jpath1, figpath, 'gj2')
    barh(jpath1, figpath, 'gj')
    plot(jpath2, figpath, 'wl')
    pie(jpath2, figpath, 'wl')
    barh(jpath2, figpath, 'wl2')
    plot(jpath3, figpath, 'bp')
    barh(jpath3, figpath, 'bp')

    get_report(target, cookie, AccessToken, RefreshToken)
