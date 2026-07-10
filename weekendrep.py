import urllib3
from conf import *
from Sign import *
from login import *
import os
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.dates as mdate
import warnings
import requests
import json
import uuid
from dominate.tags import *
import dominate
import pandas as pd
import glob
import docx
from docx import Document
from docx.shared import Inches
from docx.oxml.ns import qn
import pdfkit
import dataframe_image as dfi

HOST_PLACEHOLDER = 'HOST_PLACEHOLDER'
BASE_URL = 'https://' + HOST_PLACEHOLDER


def wl_test_wek(url, target, cookie, AccessToken, RefreshToken):  # 获取外联日志数量
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":100,"page":1,"filter":{"r_s_time":"' + weekbegintime + '","r_e_time":"' + endtime + '","hit_way":["0"],"type_mask":[],"action_mask":"","category_mask":[],"r_sip":"","url_key":"","r_dip":"","cmsn":"' + str(
        targetnum) + '"},"reqCheckUrl":"/api/v1/logsystem/outgoing/log/query"}' + uuuid
    xsign = get_Sign(message, timestamp)
    Headers = {
        "Host": HOST_PLACEHOLDER,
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
        "Origin": BASE_URL,
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Referer": BASE_URL + "/outgoing/log",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 100,
        "page": 1,
        "filter": {
            "r_s_time": weekbegintime,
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

    return sum


def gj_test_wek(url, target, cookie, AccessToken, RefreshToken):  # 获取攻击告警数量
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":100,"page":1,"filename":"Attack_monitoring_log","action_mask":[],"party_3rd_mask":[],"type_mask":[],"severity_mask":[],"r_s_time":"' + weekbegintime + '","r_e_time":"' + endtime + '","r_sip":"","r_dip":"","country":255,"province":255,"cmsn":"' + str(
        targetnum) + '","reqCheckUrl":"/api/v1/logsystem/atkmntlog/query"}' + uuuid
    xsign = get_Sign(message, timestamp)
    Headers = {
        "Host": HOST_PLACEHOLDER,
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
        "Origin": BASE_URL,
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Referer": BASE_URL + "/atkmonitoring/atklog",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 100,
        "page": 1,
        "filename": "Attack_monitoring_log",
        "action_mask": [],
        "party_3rd_mask": [],
        "type_mask": [],
        "severity_mask": [],
        "r_s_time": weekbegintime,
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

    return sum


def bp_test_wek(url, target, cookie, AccessToken, RefreshToken):  # 获取弱口令告警数量
    timestamp = str(int(time.time()))
    targetnum = get_targetnum(target)
    uuuid = str(uuid.uuid4())
    message = '{"count":100,"page":1,"r_s_time":"' + weekbegintime + '","r_e_time":"' + endtime + '","r_sip":"","url":"","svr_group_id":"","account":"","cmsn":"' + str(
        targetnum) + '","action_mask":[],"reqCheckUrl":"/api/v1/logsystem/wkplog/query"}' + uuuid
    xsign = get_Sign(message, timestamp)
    Headers = {
        "Host": HOST_PLACEHOLDER,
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
        "Origin": BASE_URL,
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Referer": BASE_URL + "/weakpassword/loginwarning",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close"
    }
    data = {
        "count": 100,
        "page": 1,
        "r_s_time": weekbegintime,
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

    return sum


def readjson_top10ip_wek(pathlist, col):
    dfs = []
    for file in pathlist:
        with open(file, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())
            dfs.extend(data)

    df = pd.json_normalize(dfs)

    if not df.empty:
        ip_list = df[col].value_counts()
        ip_top = ip_list.head(10)

        x = np.array(list(ip_top.index))
        y = np.array(list(ip_top))

    else:
        x = []
        y = []

    return x, y


def barh_wek(jpath, figpath, name):
    if name in ('wl', 'gj'):  # 攻击源IP、受控主机
        col = 'sip'
    elif name in ('wl2', 'gj2', 'bp2'):  # 被攻击IP、外联目标、被爆破IP
        col = 'dip'
    elif name == 'bp':  # 爆破攻击IP
        col = 'r_sip'

    x, y = readjson_top10ip_wek(jpath, col)

    # 设置图框的大小
    plt.figure(dpi=300, figsize=(16, 8))
    plt.barh(x, y)
    for a, b in enumerate(y):
        plt.text(b, a, '%s' % b)
    plt.savefig(figpath + "barh_" + name + "-" + weekbeginday + "~" + day + ".png")
    plt.cla()


def pie_wek(jpath, figpath, name):
    if name in ('wl', 'gj'):  # 攻击源IP、受控主机
        col = 'sip'
    elif name in ('wl2', 'gj2', 'bp2'):  # 被攻击IP、外联目标、被爆破IP
        col = 'dip'
    elif name == 'bp':  # 爆破攻击IP
        col = 'r_sip'

    x, y = readjson_top10ip_wek(jpath, col)

    if x == [] and y == []:
        x = ["无"]
        y = [1]

    plt.pie(y, labels=x, autopct='%1.1f%%')
    plt.savefig(figpath + "pie_" + name + "-" + weekbeginday + "~" + day + ".png")
    plt.cla()


def plot_dispose_wek(pathlist, name):
    dfs = []
    for file in pathlist:
        with open(file, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())
            dfs.extend(data)

    df = pd.json_normalize(dfs)
    if not df.empty:
        # if name == 'gj':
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
        x_w = pd.date_range(weekbeginday + " 00:00:00", day + " 23:59:59", freq='12h')
        y_w = [0] * 14
        x_b = pd.date_range(weekbeginday + " 00:00:00", day + " 23:59:59", freq='12h')
        y_b = [0] * 14

    return x_w, y_w, x_b, y_b


def plot_wek(jpath, figpath, name):
    x_w, y_w, x_b, y_b = plot_dispose_wek(jpath, name)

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
    plt.xticks(pd.date_range(weekbeginday + " 00:00:00", day + " 23:59:59", freq='12h'))

    fig.autofmt_xdate(rotation=45)

    # 显示图例
    plt.legend()
    plt.savefig(figpath + "plot_" + name + "-" + weekbeginday + "~" + day + ".png")
    plt.cla()



def form_wek(pathlist, figpath, name):
    dfs = []
    for file in pathlist:
        with open(file, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())
            dfs.extend(data)
    df = pd.json_normalize(dfs)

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

        dfi.export(desc, figpath + "form_" + name + "-" + weekbeginday + "~" + day + ".png", dpi=300, fontsize=8)
    elif name == 'wl':  # 受控主机
        col1 = 'sip'
        col2 = 'assets_group'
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

        dfi.export(desc, figpath + "form_" + name + "-" + weekbeginday + "~" + day + ".png", dpi=300, fontsize=8)


def draw_wek(target, cookie, AccessToken, RefreshToken):  # 直接在main中调用
    warnings.filterwarnings('ignore')
    # 取消行列的省略vcxc
    pd.set_option('display.width', None)
    pd.set_option('display.max_rows', None)

    # 解决中文显示问题
    plt.rcParams['font.sans-serif'] = ['SimHei']
    plt.rcParams['axes.unicode_minus'] = False

    figpath = "../data/figs/" + target + "/"
    json_dir = "../data/json/" + target + "/"
    json_pattern_gj = []
    json_pattern_wl = []
    json_pattern_bp = []
    for i in range(1, 8):
        date = str(today - i * oneday)
        json_pattern_gj.append(json_dir + date + "-" + target + "攻击日志.json")
        json_pattern_wl.append(json_dir + date + "-" + target + "外联日志.json")
        json_pattern_bp.append(json_dir + date + "-" + target + "弱口令日志.json")

    jpath1 = json_pattern_gj
    jpath2 = json_pattern_wl
    jpath3 = json_pattern_bp

    form_wek(jpath1, figpath, 'gj')
    form_wek(jpath2, figpath, 'wl')
    form_wek(jpath2, figpath, 'wl2')
    form_wek(jpath3, figpath, 'bp')

    plot_wek(jpath1, figpath, 'gj')
    pie_wek(jpath1, figpath, 'gj2')
    barh_wek(jpath1, figpath, 'gj2')
    barh_wek(jpath1, figpath, 'gj')
    plot_wek(jpath2, figpath, 'wl')
    pie_wek(jpath2, figpath, 'wl')
    barh_wek(jpath2, figpath, 'wl2')
    plot_wek(jpath3, figpath, 'bp')
    barh_wek(jpath3, figpath, 'bp')

    get_report_wek(target, cookie, AccessToken, RefreshToken)


def summary_wek(target, cookie, AccessToken, RefreshToken):
    json_dir = "../data/json/" + target + "/"
    json_pattern_gj = []
    json_pattern_wl = []
    json_pattern_bp = []
    for i in range(1, 8):
        date = str(today - i * oneday)
        json_pattern_gj.append(json_dir + date + "-" + target + "攻击日志.json")
        json_pattern_wl.append(json_dir + date + "-" + target + "外联日志.json")
        json_pattern_bp.append(json_dir + date + "-" + target + "弱口令日志.json")

    dfs = []
    for file in json_pattern_gj:
        with open(file, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())
            dfs.extend(data)
    json_gj = pd.json_normalize(dfs)

    dfs = []
    for file in json_pattern_wl:
        with open(file, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())
            dfs.extend(data)
    json_wl = pd.json_normalize(dfs)

    dfs = []
    for file in json_pattern_bp:
        with open(file, 'r', encoding='utf-8') as f:
            data = json.loads(f.read())
            dfs.extend(data)
    json_bp = pd.json_normalize(dfs)

    # sum_gj = gj_test_wek(url_gj_api, target, cookie, AccessToken, RefreshToken)  # 攻击次数
    # sum_wl = wl_test_wek(url_wl_api, target, cookie, AccessToken, RefreshToken)  # 外联次数
    # sum_bp = bp_test_wek(url_bp_api, target, cookie, AccessToken, RefreshToken)  # 爆破次数

    sum_gj = len(json_gj)
    sum_wl = len(json_wl)
    sum_bp = len(json_bp)
    if json_gj.empty:
        block_gj = 0
        gjip = 0
        bgjip = 0
        loca = 0
    else:
        block_gj = len(json_gj['action'].drop(
            index=json_gj[(json_gj['action'] == '监控')].index.tolist()).value_counts())  # 攻击阻断次数
        gjip = len(json_gj['sip'].value_counts())  # 攻击IP数量
        bgjip = len(json_gj['dip'].value_counts()) # 被攻击IP数量
        loca = len(json_gj['location'].value_counts()) # 归属地数量

    if json_wl.empty:
        block_wl = 0
        wlip = 0
        wl2ip = 0
    else:
        block_wl = len(json_wl['action'].drop(
            index=json_wl[(json_wl['action'] == '监控')].index.tolist()).value_counts())  # 外联阻断次数
        wlip = len(json_wl['sip'].value_counts())  # 受控IP数量
        wl2ip = len(json_wl['dip'].value_counts())  # 外联目标数量

    if json_bp.empty:
        bpurl = 0
        bpip = 0
    else:
        bpurl = len(json_bp['url'].value_counts()) # 弱口令URL数量
        bpip = len(json_bp['dip'].value_counts()) # 弱口令IP数量

    sumlist = "%s 监测外部攻击行为 %d 次，其中阻断攻击 %d 次，涉及攻击IP %d 个；受控外联行为 %d 次，其中拦截 %d 次，涉及受控主机 %d 个，外联目标 %d 个；弱口令登录行为 %d 次。" % (
        day, sum_gj, block_gj, gjip, sum_wl, block_wl, wlip, wl2ip, sum_bp)

    return sumlist,gjip,bgjip,loca,wlip,wl2ip,bpurl,bpip


def get_report_wek(target, cookie, AccessToken, RefreshToken):
    sumlist,gjip,bgjip,loca,wlip,wl2ip,bpurl,bpip = summary_wek(target, cookie, AccessToken, RefreshToken)
    doc = dominate.document(title='安全报表')
    repopath = "../data/reports/" + target + "/" + weekbeginday + "~" + day + " " + target + "安全状态报表.html"
    repopath_p = "../data/reports/" + target + "/" + weekbeginday + "~" + day + " " + target + "安全状态报表.pdf"
    path_plot_gj = "../../figs/" + target + "/plot_gj-" + weekbeginday + "~" + day + ".png"
    path_pie_gj2 = "../../figs/" + target + "/pie_gj2-" + weekbeginday + "~" + day + ".png"
    path_barh_gj2 = "../../figs/" + target + "/barh_gj2-" + weekbeginday + "~" + day + ".png"
    path_barh_gj = "../../figs/" + target + "/barh_gj-" + weekbeginday + "~" + day + ".png"
    path_plot_wl = "../../figs/" + target + "/plot_wl-" + weekbeginday + "~" + day + ".png"
    path_pie_wl = "../../figs/" + target + "/pie_wl-" + weekbeginday + "~" + day + ".png"
    path_barh_wl2 = "../../figs/" + target + "/barh_wl2-" + weekbeginday + "~" + day + ".png"
    path_plot_bp = "../../figs/" + target + "/plot_bp-" + weekbeginday + "~" + day + ".png"
    path_barh_bp = "../../figs/" + target + "/barh_bp-" + weekbeginday + "~" + day + ".png"
    path_form_gj = "../../figs/" + target + "/form_gj-" + weekbeginday + "~" + day + ".png"
    path_form_wl = "../../figs/" + target + "/form_wl-" + weekbeginday + "~" + day + ".png"
    path_form_wl2 = "../../figs/" + target + "/form_wl2-" + weekbeginday + "~" + day + ".png"
    path_form_bp = "../../figs/" + target + "/form_bp-" + weekbeginday + "~" + day + ".png"


    with doc.add(body()).add(div(id='content')):
        h1(target + " " + weekbeginday + "至" + day + " 安全状态报表")
        p("报表日期：" + weekbegintime + "至" + endtime)
        with div():
            p("每周总结")
            p(sumlist)
            br()

            h2("报表摘要")
            p("本报表针对各种安全业务从多个维度对全网资产进行安全状况分析。帮助用户定位风险资产组，风险业务，明确主要攻击源。针对存在的各种风险提供有针对性的建议，协助用户对其业务进行加固。")

            h2("1.攻击监测分析")
            p("攻击检测是指通过监控和分析网络流量、系统日志以及其他相关数据，以识别和检测网络中的安全攻击行为。攻击检测旨在及时发现和响应潜在的威胁，以保护网络和系统的安全。")
            p("面对攻击检测检测出的异常结果应予以重视，首先确认是否存在攻击行为，后对攻击行为进行分类并立刻阻断攻击。后可对攻击进行溯源，并对存在的漏洞进行修复。")

            p(weekbeginday + "~" + day + " 整体攻击趋势如下图")
            img(src=path_plot_gj, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 被攻击IP top10统计")
            p("按照被攻击IP维度统计，共有"+str(bgjip)+"个IP遭到攻击，其中TOP10统计如下：")
            img(src=path_pie_gj2, style="max-width:100%;overflow:hidden")
            img(src=path_barh_gj2, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 攻击IP top10统计")
            p("按照攻击IP维度统计，共检测到来自" + str(gjip) + "个IP的攻击，其中TOP10统计如下：")
            img(src=path_barh_gj, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 攻击IP 归属地统计")
            p("按照攻击IP归属地统计，共检测到来自" + str(loca) + "个国家或地区的攻击，其中TOP10统计如下")
            img(src=path_form_gj, style="max-width:100%;overflow:hidden")

            br()
            h2("2.受控外联检测分析")
            p("受控外联检测是一种安全措施，用于监测和控制网络内部主机与外部网络的通信。它旨在识别和限制恶意软件、恶意活动或未经授权的数据传输。")

            p(weekbeginday + "~" + day + " 整体外联趋势如下图")
            img(src=path_plot_wl, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 受控IP top10统计")
            p("按照受控主机维度统计，共有" + str(wlip) + "个主机存在受控外联行为，其中TOP10统计如下：")
            img(src=path_pie_wl, style="max-width:100%;overflow:hidden")
            img(src=path_form_wl, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 外联目标 top10统计")
            p("按照外联目的IP维度统计，共检测到" + str(wl2ip) + "个外联目的IP，其中TOP10统计如下：")
            img(src=path_barh_wl2, style="max-width:100%;overflow:hidden")
            img(src=path_form_wl2, style="max-width:100%;overflow:hidden")

            br()
            h2("3.登录密码爆破告警分析")
            p("部分网站认证登录环节存在弱口令，攻击者可使用自己的用户名和密码字典尝试登录管理后台，对网站造成一定的影响,轻则造成信息泄露，重则操作敏感数据，甚至上传webshell，从而控制服务器。是高危的安全风险。")
            p("需要采取的措施：")
            p("1)强密码策略")
            p("2)账户锁定和限制登录尝试次数")
            p("3)增加登录验证层级")
            p("4)使用验证码和延迟")

            p(weekbeginday + "~" + day + " 整体登录密码爆破行为趋势如下图")
            img(src=path_plot_bp, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 爆破目标URL top10统计")
            p("按照目的URL维度统计，涉及" + str(bpurl) + "个目的URL，其中 TOP10 统计如下，建议重点关注TOP10目的URL，及时加固，以防暴力破解攻击。")
            img(src=path_form_bp, style="max-width:100%;overflow:hidden")

            p(weekbeginday + "~" + day + " 爆破目标IP top10统计")
            p("按照源IP维度统计，共有" + str(bpip) + "个源IP存在弱口令登录行为，其中 TOP10 统计如下，建议重点关注TOP10源IP，是否存在暴力破解攻击行为。")
            img(src=path_barh_bp, style="max-width:100%;overflow:hidden")

    with open(repopath, "w", encoding='utf-8') as f:
        f.write(str(doc))

    # html转pdf
    path_wkthmltopdf = r'wkhtmltopdf/bin/wkhtmltopdf.exe'
    config = pdfkit.configuration(wkhtmltopdf=path_wkthmltopdf)
    options = {
        'encoding': "UTF-8",
        "enable-local-file-access": None
    }
    pdfkit.from_file(repopath,repopath_p,configuration=config,options=options)

    # word版
    doc = docx.Document()
    doc.styles['Normal'].font.name = 'Times New Roman'
    doc.styles['Normal']._element.rPr.rFonts.set(qn('w:eastAsia'), u'宋体')

    repopath = "../data/reports/" + target + "/" + weekbeginday + "~" + day + " " + target + "安全状态报表.docx"

    path_plot_gj = "../data/figs/" + target + "/plot_gj-" + weekbeginday + "~" + day + ".png"
    path_pie_gj2 = "../data/figs/" + target + "/pie_gj2-" + weekbeginday + "~" + day + ".png"
    path_barh_gj2 = "../data/figs/" + target + "/barh_gj2-" + weekbeginday + "~" + day + ".png"
    path_barh_gj = "../data/figs/" + target + "/barh_gj-" + weekbeginday + "~" + day + ".png"
    path_plot_wl = "../data/figs/" + target + "/plot_wl-" + weekbeginday + "~" + day + ".png"
    path_pie_wl = "../data/figs/" + target + "/pie_wl-" + weekbeginday + "~" + day + ".png"
    path_barh_wl2 = "../data/figs/" + target + "/barh_wl2-" + weekbeginday + "~" + day + ".png"
    path_plot_bp = "../data/figs/" + target + "/plot_bp-" + weekbeginday + "~" + day + ".png"
    path_barh_bp = "../data/figs/" + target + "/barh_bp-" + weekbeginday + "~" + day + ".png"
    path_form_gj = "../data/figs/" + target + "/form_gj-" + weekbeginday + "~" + day + ".png"
    path_form_wl = "../data/figs/" + target + "/form_wl-" + weekbeginday + "~" + day + ".png"
    path_form_wl2 = "../data/figs/" + target + "/form_wl2-" + weekbeginday + "~" + day + ".png"
    path_form_bp = "../data/figs/" + target + "/form_bp-" + weekbeginday + "~" + day + ".png"

    doc.add_heading(target + " " + weekbeginday + "至" + day + "安全状态报表", 1)
    doc.add_paragraph("报表日期：" + weekbegintime + "至" + endtime)

    # 日总结
    doc.add_paragraph('每周总结')
    doc.add_paragraph(sumlist)

    doc.add_heading("报表摘要",2)
    doc.add_paragraph("本报表针对各种安全业务从多个维度对全网资产进行安全状况分析。帮助用户定位风险资产组，风险业务，明确主要攻击源。针对存在的各种风险提供有针对性的建议，协助用户对其业务进行加固。")

    doc.add_heading("1.攻击监测分析",2)
    doc.add_paragraph("攻击检测是指通过监控和分析网络流量、系统日志以及其他相关数据，以识别和检测网络中的安全攻击行为。攻击检测旨在及时发现和响应潜在的威胁，以保护网络和系统的安全。")
    doc.add_paragraph("面对攻击检测检测出的异常结果应予以重视，首先确认是否存在攻击行为，后对攻击行为进行分类并立刻阻断攻击。后可对攻击进行溯源，并对存在的漏洞进行修复。")

    doc.add_paragraph(weekbeginday + "~" + day + " 整体攻击趋势如下图")
    doc.add_picture(path_plot_gj, width=Inches(7))
    doc.add_paragraph(weekbeginday + "~" + day + " 被攻击IP top10统计")
    doc.add_paragraph("按照被攻击IP维度统计，共有"+str(bgjip)+"个IP遭到攻击，其中TOP10统计如下：")
    doc.add_picture(path_pie_gj2, width=Inches(7))
    doc.add_picture(path_barh_gj2, width=Inches(7))
    doc.add_paragraph(weekbeginday + "~" + day + " 攻击IP top10统计")
    doc.add_paragraph("按照攻击IP维度统计，共检测到来自"+str(gjip)+"个IP的攻击，其中TOP10统计如下：")
    doc.add_picture(path_barh_gj, width=Inches(7))
    doc.add_paragraph(weekbeginday + "~" + day + " 攻击IP 归属地统计")
    doc.add_paragraph("按照攻击IP归属地统计，共检测到来自"+str(loca)+"个国家或地区的攻击，其中TOP10统计如下")
    doc.add_picture(path_form_gj, width=Inches(7))

    doc.add_heading("2.受控外联检测分析",2)
    doc.add_paragraph("受控外联检测是一种安全措施，用于监测和控制网络内部主机与外部网络的通信。它旨在识别和限制恶意软件、恶意活动或未经授权的数据传输。")

    doc.add_paragraph(weekbeginday + "~" + day + " 整体外联趋势如下图")
    doc.add_picture(path_plot_wl, width=Inches(7))
    doc.add_paragraph(weekbeginday + "~" + day + " 受控IP top10统计")
    doc.add_paragraph("按照受控主机维度统计，共有"+str(wlip)+"个主机存在受控外联行为，其中TOP10统计如下：")
    doc.add_picture(path_pie_wl, width=Inches(7))
    doc.add_picture(path_form_wl, width=Inches(7))
    doc.add_paragraph(weekbeginday + "~" + day + " 外联目标 top10统计")
    doc.add_paragraph("按照外联目的IP维度统计，共检测到"+str(wl2ip)+"个外联目的IP，其中TOP10统计如下：")
    doc.add_picture(path_barh_wl2, width=Inches(7))
    doc.add_picture(path_form_wl2, width=Inches(7))

    doc.add_heading("3.登录密码爆破告警分析",2)
    doc.add_paragraph("部分网站认证登录环节存在弱口令，攻击者可使用自己的用户名和密码字典尝试登录管理后台，对网站造成一定的影响,轻则造成信息泄露，重则操作敏感数据，甚至上传webshell，从而控制服务器。是高危的安全风险。")
    doc.add_paragraph("需要采取的措施：\n1)强密码策略\n2)账户锁定和限制登录尝试次数\n3)增加登录验证层级\n4)使用验证码和延迟")

    doc.add_paragraph(weekbeginday + "~" + day + " 整体弱口令登录行为趋势如下图")
    doc.add_picture(path_plot_bp, width=Inches(7))
    doc.add_paragraph(weekbeginday + "~" + day + " 爆破目标URL top10统计")
    doc.add_paragraph("按照目的URL维度统计，涉及"+str(bpurl)+"个目的URL，其中 TOP10 统计如下，建议重点关注TOP10目的URL，及时加固，以防暴力破解攻击。")
    doc.add_picture(path_form_bp, width=Inches(7))

    doc.add_paragraph(weekbeginday + "~" + day + " 爆破目标TOP top10统计")
    doc.add_paragraph("按照源IP维度统计，共有"+str(bpip)+"个源IP存在弱口令登录行为，其中 TOP10 统计如下，建议重点关注TOP10源IP，是否存在暴力破解攻击行为。")
    doc.add_picture(path_barh_bp, width=Inches(7))

    doc.save(repopath)


if __name__ == '__main__':
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    cookie, act, rft = login(url_login_api, username, passwd)
    target = input("输入生成周报的设备名:")

    draw_wek(target, cookie, act, rft)
