from login import *
from status_check import *
from json_dump import *
import urllib3
# from weekendrep import *
from threat import *
from email_alert import *
import kcm_change
from kcm_change import *


def get_status(lisense_list, alerterr_list, machinelist, cookie, act, rft):  # 每日获取设备运行状态，生成html报告，并把设备的异常情况发送邮件提醒
    # if os.path.exists(statuspath):
    #     os.remove(statuspath)

    # 状态字典
    statdit = {
        0: "离线",
        1: "在线"
    }
    get_statusreport(yesterday + "设备运行情况：")

    # 设备状态监测
    for target in machinelist:
        flag_wl, zuduan_wl = wl_test(kcm_change.url_wl_api, target, cookie, act, rft)  # 外联数据及阻断情况
        flag_gj, zuduan_gj = gj_test(kcm_change.url_gj_api, target, cookie, act, rft)  # 攻击数据及阻断情况
        flag_bp, zuduan_bp = bp_test(kcm_change.url_bp_api, target, cookie, act, rft)  # 弱口令数据及阻断情况
        flag_mc, license_end_date = machine_status(kcm_change.url_mc_api, target, cookie, act, rft)  # 设备情况是否正常

        get_statusreport(target)
        print(target)
        list_s = "攻击告警数量:" + str(flag_gj) + ", 外联告警数量:" + str(flag_wl) + ", 弱口令告警数量:" + str(
            flag_bp) + ", 设备状态:" + statdit[flag_mc] + "  \n阻断情况：\n攻击处理动作：" + str(
            zuduan_gj) + "  外联处理动作：" + str(zuduan_wl) + "  弱口令处理动作：" + str(zuduan_bp) + "\n"
        get_statusreport(list_s)
        get_statusreport("")
        print(list_s)
        print()


        if license_end_date != '--':  # 处理看不见授权的情况
            timeArray = datetime.datetime.strptime(license_end_date, "%Y-%m-%d %H:%M:%S").date()
            remaintime = timeArray - today
            if remaintime.days < 7:
                flag_lc = 0  # 授权剩余不足7天的算异常
            else:
                flag_lc = 1
        else:
            flag_lc = -1  # 授权情况未知的算异常

        if target in downlist:
            continue

        if flag_wl == 0 or flag_gj == 0:
            s = ''
            if flag_gj == 0:
                s = s + '攻击告警为0  '
            if flag_wl == 0:
                s = s + '外联告警为0  '
            if flag_mc == 0:
                s = s + '设备离线  '
            alerterr_list[target] = s

        if flag_lc == 0:
            lisense_list[target] = '剩余授权' + str(remaintime.days) + '天  '
        elif flag_lc == -1:
            lisense_list[target] = '授权情况未知'

    return lisense_list, alerterr_list


def get_status_allkcm(machinelist, machinelist2):
    lisense_list = {}  # 学校：授权剩余时间
    alerterr_list = {}  # 学校：告警异常情况
    choosekcm('kcm2')
    lisense_list, alerterr_list = get_status(lisense_list, alerterr_list, machinelist2, cookie2, act2, rft2)
    choosekcm('kcm1')
    lisense_list, alerterr_list = get_status(lisense_list, alerterr_list, machinelist, cookie, act, rft)

    importantstr = day + ' 设备异常列表：\n落单用户授权异常情况列表：\n'  # 告警邮件内容
    alertstr = '\n其他设备授权异常列表：\n'
    for customname, stat in lisense_list.items():
        if customname in importantlist:
            importantstr = importantstr + '\n' + customname + '：  ' + stat
        else:
            alertstr = alertstr + '\n' + customname + '：  ' + stat

    alertstr = alertstr + '\n------------------------------------------\n'
    importantstr = importantstr + '\n------------------------------------------\n'
    alertstr = alertstr + '\n其他设备告警异常列表：\n'
    importantstr = importantstr + '\n落单用户告警异常列表：\n'
    for customname, stat in alerterr_list.items():
        if customname in importantlist:
            importantstr = importantstr + '\n' + customname + '：  ' + stat
        else:
            alertstr = alertstr + '\n' + customname + '：  ' + stat

    mailtext = importantstr + '\n------------------------------------------\n' + alertstr
    erroralert(mailtext)  # 发送邮件提醒
    print(alerterr_list)
    print(lisense_list)
    print(mailtext)


def k01_outgoing_alert(flag_wl):    # 检测自有K01是否有外联，如果有则邮件提醒
    mailtext = '昨日K01存在 ' + str(flag_wl) + ' 条外联！'
    erroralert_k01(mailtext)


def get_report(machinelist):  # 每日拉取各个设备的日志，并生成对应报告
    for target in machinelist:
        draw(target, cookie, act, rft)
        print(target + " 今日安全状态报告已生成")
    print("报告生成完毕！")


def get_machinelist(url, cookie, AccessToken, RefreshToken):  # 获取设备列表
    timestamp = str(int(time.time()))
    uuuid = str(uuid.uuid4())
    i = 1
    mlist = []
    while True:
        # message = '{"count":100,"page":' + str(
        #     i) + ',"device_number":[],"device_sn":"","device_ip":"","device_status":[],"intelligence_file_name":"","license_status":"","reqCheckUrl":"/api/v1/device/query"}' + uuuid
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


def newthreat():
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

    # sql1 = 'select count(*) from threat_attack'
    # sql2 = 'select count(*) from threat_outgoing'
    sql1 = 'select count(*) from threat_intelligence where atkflag = 0'  # 攻击
    sql2 = 'select count(*) from threat_intelligence where atkflag = 1'  # 外联

    cursor.execute(sql1)
    num_atk = cursor.fetchall()[0][0]

    cursor.execute(sql2)
    num_out = cursor.fetchall()[0][0]

    return num_atk, num_out


if __name__ == '__main__':
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    choosekcm('kcm2')
    cookie2, act2, rft2 = login(kcm_change.url_login_api, username, passwd)  # 登录
    machinelist2 = get_machinelist(kcm_change.url_mc_api, cookie2, act2, rft2)  # 获取设备列表

    choosekcm('kcm1')
    cookie, act, rft = login(kcm_change.url_login_api, username, passwd)  # 登录
    machinelist = get_machinelist(kcm_change.url_mc_api, cookie, act, rft)  # 获取设备列表

    choosekcm('kcm2')

    # 将设备昨日状态写入文件
    get_status_allkcm(machinelist, machinelist2)

    # 记录原有情报数量
    num_atk, num_out = newthreat()

    # 导出昨日攻击IP-TOP5000的情报，并入库
    choosekcm('kcm2')
    top5000ip(kcm_change.url_gj_akip, cookie2, act2, rft2)
    top5000url(kcm_change.url_wl_dip, cookie2, act2, rft2)

    choosekcm('kcm1')
    top5000ip(kcm_change.url_gj_akip, cookie, act, rft)
    top5000url(kcm_change.url_wl_dip, cookie, act, rft)

    # 记录每日新增情报数量
    num_atk_new, num_out_new = newthreat()

    # 将新增数量打入html
    get_threatreport(num_atk_new - num_atk, num_out_new - num_out)

    # 生成所有设备昨天的报表
    choosekcm('kcm2')
    get_report(machinelist2)
    choosekcm('kcm1')
    get_report(machinelist)

