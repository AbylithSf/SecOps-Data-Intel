from conf import *
from dominate.tags import *
import dominate
import pandas as pd
from status_check import *
import docx
from docx import Document
from docx.shared import Inches
from docx.oxml.ns import qn


def summary(target, cookie, AccessToken, RefreshToken):
    json_gj = pd.read_json("../data/json/" + target + "/" + day + "-" + target + "攻击日志.json")
    json_wl = pd.read_json("../data/json/" + target + "/" + day + "-" + target + "外联日志.json")
    json_bp = pd.read_json("../data/json/" + target + "/" + day + "-" + target + "弱口令日志.json")
    # sum_gj = gj_test(url_gj_api, target, cookie, AccessToken, RefreshToken)  # 攻击次数
    # sum_wl = wl_test(url_wl_api, target, cookie, AccessToken, RefreshToken)  # 外联次数
    # sum_bp = bp_test(url_bp_api, target, cookie, AccessToken, RefreshToken)  # 爆破次数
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
        bgjip = len(json_gj['dip'].value_counts())  # 被攻击IP数量
        loca = len(json_gj['location'].value_counts())  # 归属地数量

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
        bpurl = len(json_bp['url'].value_counts())  # 弱口令URL数量
        bpip = len(json_bp['dip'].value_counts())  # 弱口令IP数量

    sumlist = "%s 监测外部攻击行为 %d 次，其中阻断攻击 %d 次，涉及攻击IP %d 个；受控外联行为 %d 次，其中拦截 %d 次，涉及受控主机 %d 个，外联目标 %d 个；弱口令登录行为 %d 次。" % (
        day, sum_gj, block_gj, gjip, sum_wl, block_wl, wlip, wl2ip, sum_bp)

    return sumlist, gjip, bgjip, loca, wlip, wl2ip, bpurl, bpip


def get_report(target, cookie, AccessToken, RefreshToken):
    sumlist, gjip, bgjip, loca, wlip, wl2ip, bpurl, bpip = summary(target, cookie, AccessToken, RefreshToken)
    doc = dominate.document(title='安全报表')
    repopath = "../data/reports/02-各设备报告/" + target + "/" + day + " " + target + "安全状态报表.html"
    path_plot_gj = "../../../figs/" + target + "/plot_gj-" + day + ".png"
    path_pie_gj2 = "../../figs/" + target + "/pie_gj2-" + day + ".png"
    path_barh_gj2 = "../../figs/" + target + "/barh_gj2-" + day + ".png"
    path_barh_gj = "../../figs/" + target + "/barh_gj-" + day + ".png"
    path_plot_wl = "../../figs/" + target + "/plot_wl-" + day + ".png"
    path_pie_wl = "../../figs/" + target + "/pie_wl-" + day + ".png"
    path_barh_wl2 = "../../figs/" + target + "/barh_wl2-" + day + ".png"
    path_plot_bp = "../../figs/" + target + "/plot_bp-" + day + ".png"
    path_barh_bp = "../../figs/" + target + "/barh_bp-" + day + ".png"
    path_form_gj = "../../figs/" + target + "/form_gj-" + day + ".png"
    path_form_wl = "../../figs/" + target + "/form_wl-" + day + ".png"
    path_form_wl2 = "../../figs/" + target + "/form_wl2-" + day + ".png"
    path_form_bp = "../../figs/" + target + "/form_bp-" + day + ".png"

    with doc.head:
        meta(charset='utf-8')

    with doc.add(body()).add(div(id='content')):
        h1(target + " " + day + " 安全状态报表")
        p("报表日期：" + starttime + "至" + endtime)
        with div():
            p("每日总结")
            p(sumlist)
            br()

            h2("报表摘要")
            p("本报表针对各种安全业务从多个维度对全网资产进行安全状况分析。帮助用户定位风险资产组，风险业务，明确主要攻击源。针对存在的各种风险提供有针对性的建议，协助用户对其业务进行加固。")

            h2("1.攻击监测分析")
            p("攻击检测是指通过监控和分析网络流量、系统日志以及其他相关数据，以识别和检测网络中的安全攻击行为。攻击检测旨在及时发现和响应潜在的威胁，以保护网络和系统的安全。")
            p("面对攻击检测检测出的异常结果应予以重视，首先确认是否存在攻击行为，后对攻击行为进行分类并立刻阻断攻击。后可对攻击进行溯源，并对存在的漏洞进行修复。")

            p(day + " 整体攻击趋势如下图")
            img(src=path_plot_gj, style="max-width:100%;overflow:hidden")

            p(" 被攻击IP top10统计")
            p("按照被攻击IP维度统计，共有" + str(bgjip) + "个IP遭到攻击，其中TOP10统计如下：")
            img(src=path_pie_gj2, style="max-width:100%;overflow:hidden")
            img(src=path_barh_gj2, style="max-width:100%;overflow:hidden")

            p(" 攻击IP top10统计")
            p("按照攻击IP维度统计，共检测到来自" + str(gjip) + "个IP的攻击，其中TOP10统计如下：")
            img(src=path_barh_gj, style="max-width:100%;overflow:hidden")

            p(" 攻击IP 归属地统计")
            p("按照攻击IP归属地统计，共检测到来自" + str(loca) + "个国家或地区的攻击，其中TOP10统计如下")
            img(src=path_form_gj, style="max-width:100%;overflow:hidden")

            br()
            h2("2.受控外联检测分析")
            p("受控外联检测是一种安全措施，用于监测和控制网络内部主机与外部网络的通信。它旨在识别和限制恶意软件、恶意活动或未经授权的数据传输。")

            p(day + " 整体外联趋势如下图")
            img(src=path_plot_wl, style="max-width:100%;overflow:hidden")

            p(day + " 受控IP top10统计")
            p("按照受控主机维度统计，共有" + str(wlip) + "个主机存在受控外联行为，其中TOP10统计如下：")
            img(src=path_pie_wl, style="max-width:100%;overflow:hidden")
            img(src=path_form_wl, style="max-width:100%;overflow:hidden")

            p(day + " 外联目标 top10统计")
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

            p(day + " 整体登录密码爆破行为趋势如下图")
            img(src=path_plot_bp, style="max-width:100%;overflow:hidden")

            p(day + " 爆破目标URL top10统计")
            p("按照目的URL维度统计，涉及" + str(
                bpurl) + "个目的URL，其中 TOP10 统计如下，建议重点关注TOP10目的URL，及时加固，以防暴力破解攻击。")
            img(src=path_form_bp, style="max-width:100%;overflow:hidden")

            p(day + " 爆破目标IP top10统计")
            p("按照源IP维度统计，共有" + str(
                bpip) + "个源IP存在弱口令登录行为，其中 TOP10 统计如下，建议重点关注TOP10源IP，是否存在暴力破解攻击行为。")
            img(src=path_barh_bp, style="max-width:100%;overflow:hidden")

    with open(repopath, "w", encoding='utf-8') as f:
        f.write(str(doc))


def get_statusreport(lists):
    doc = dominate.document(title='昨日设备运行情况表', )
    with doc.head:
        meta(charset='utf-8')
    with doc.add(body()).add(div(id='content')):
        with div():
            p(lists)
            br()

    with open(statuspath, "a", encoding='utf-8') as f:
        f.write(str(doc) + "\n\t")


def get_threatreport(new_atk, new_out):
    doc = dominate.document()
    lists = day + '  新增攻击情报' + str(new_atk) + '条  新增外联情报' + str(new_out) + '条\n'
    with doc.head:
        meta(charset='utf-8')
    with doc.add(body()).add(div(id='content')):
        with div():
            p(lists)
            br()

    with open(newthreat_num_path, "a", encoding='utf-8') as f:
        f.write(str(doc) + "\n\t")
    print('新增情报已记录。\n')
